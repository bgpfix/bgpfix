// Package rtr implements a minimal RPKI-to-Router (RTR) protocol client.
// It supports protocol versions 0 (draft-ietf-sidr-rpki-rtr), 1 (RFC 8210),
// and 2 (draft-ietf-sidrops-8210bis, which adds ASPA).
//
// Usage:
//
//	c := rtr.NewClient(&rtr.Options{
//	    OnROA:       func(...) { /* handle ROA */ },
//	    OnASPA:      func(...) { /* handle ASPA */ },
//	    OnEndOfData: func(...) { /* cache consistent */ },
//	})
//	err := c.Run(ctx, conn)  // blocks; call from reconnection loop
package rtr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// ErrDowngrade is returned by Run after the server rejected our protocol version:
// the caller should reconnect immediately, the next Run will use a lower version.
// NB: per RFC 8210 section 7, the cache closes the connection on version mismatch,
// so version negotiation must happen across reconnections.
var ErrDowngrade = errors.New("RTR protocol version downgraded, reconnect")

// Client is a single-endpoint RTR protocol client.
// It can be reused across multiple connections (reconnections).
// All fields except Options must not be modified after the first call to Run.
type Client struct {
	*zerolog.Logger
	Options Options

	mu        sync.Mutex
	wmu       sync.Mutex // protects conn writes and reset/query transitions
	conn      net.Conn   // current connection (nil when Run is not active)
	version   byte       // negotiated protocol version (0 until first CacheResponse)
	sessid    uint16     // current session ID (from CacheResponse)
	serial    uint32     // last serial number received (from EndOfData)
	hasSerial bool       // true once the first EndOfData has been received
	nextVer   byte       // protocol version for the next connection (auto-negotiation state)
	verInit   bool       // nextVer has been initialized
	verOK     bool       // version confirmed by a CacheResponse (stops silent-close downgrades)
	verEOFs   byte       // consecutive pre-PDU EOFs on a previously confirmed version

	resetPending bool // a Reset Query was sent; flush stale cache on the next CacheResponse

	expire  time.Duration // Expire Interval from the last EndOfData (or ExpireDefault)
	lastEOD time.Time     // when the last EndOfData was received
}

// RFC 8210 section 6: the default and allowed range of the Expire Interval
const (
	ExpireDefault = 7200 * time.Second
	ExpireMin     = 600 * time.Second
	ExpireMax     = 172800 * time.Second
)

// Expired returns true iff the data from the last EndOfData is older than its
// Expire Interval (RFC 8210 section 6): the caller should stop using it.
// Safe to call concurrently with Run.
func (c *Client) Expired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.lastEOD.IsZero() && time.Since(c.lastEOD) > c.expire
}

// NewClient returns a new Client with the given options.
// If opts is nil, DefaultOptions is used (VersionAuto + default logger).
// When opts is non-nil, all fields are used as-is, including Version:
//   - VersionAuto (255): auto-negotiate v2 -> v1 -> v0 across reconnections (see ErrDowngrade)
//   - VersionV0/V1/V2: use that version with no fallback
func NewClient(opts *Options) *Client {
	c := &Client{expire: ExpireDefault}
	if opts != nil {
		c.Options = *opts
	} else {
		c.Options = DefaultOptions
	}
	if c.Options.Logger != nil {
		c.Logger = c.Options.Logger
	} else {
		l := zerolog.Nop()
		c.Logger = &l
	}
	return c
}

// Run starts an RTR session over conn, processing PDUs until conn closes or ctx is done.
// It sends a Reset Query immediately on connect. Run always closes conn before returning.
// Returns ctx.Err() if ctx is cancelled; ErrDowngrade if the protocol version was
// downgraded (VersionAuto) and the caller should reconnect immediately;
// otherwise the connection error. The caller is responsible for reconnection.
//
// Run sends a Serial Query when the data gets older than half the Expire Interval
// (RFC 8210 section 6), and fails with a timeout if no EndOfData arrives in time.
// The caller may query more often with SendSerial.
//
// NB: Run starts one internal goroutine that exits when Run returns.
func (c *Client) Run(ctx context.Context, conn net.Conn) error {
	runDone := make(chan struct{})
	defer func() {
		conn.Close()
		close(runDone)
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
	}()

	// interrupt blocking reads when ctx is cancelled; refresh aging data
	go func() {
		ticker := time.NewTicker(ExpireMin / 4)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				conn.Close()
				return
			case <-runDone:
				return
			case <-ticker.C:
				c.mu.Lock()
				aging := time.Since(c.lastEOD) > c.expire/2
				c.mu.Unlock()
				if aging {
					c.SendSerial()
				}
			}
		}
	}()

	// determine starting version, persisted across reconnections for auto-negotiation
	// (VersionAuto or any value > V2 starts at V2)
	c.mu.Lock()
	if !c.verInit {
		c.nextVer = min(c.Options.Version, VersionV2)
		c.verInit = true
	}
	ver := c.nextVer
	c.mu.Unlock()

	// send initial Reset Query (a full resync, so flush any stale cache on reconnect)
	err := c.start(conn, ver)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}

	connStart := time.Now()
	got := false // any PDU received on this connection?
	for {
		// NB: a live cache answers our queries well within the Expire Interval;
		// don't let a silent one block us (and keep the data) forever
		c.mu.Lock()
		since := connStart
		if c.lastEOD.After(since) {
			since = c.lastEOD
		}
		deadline := since.Add(c.expire)
		c.mu.Unlock()
		conn.SetReadDeadline(deadline)

		h, err := readHeader(conn)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// NB: some caches reject an unsupported version by just closing the
			// connection (a clean EOF), without an Error Report; retry lower. Other
			// errors (reset, timeout) are transient, not a version rejection.
			if !got {
				if errors.Is(err, io.EOF) {
					if c.downgrade(false) {
						return ErrDowngrade
					}
				} else {
					c.resetVerEOFs()
				}
			}
			return err
		}
		got = true
		c.resetVerEOFs()

		payload, err := readPayload(conn, h)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}

		if err := c.dispatch(conn, h, payload, &ver); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

// SendSerial sends a Serial Query to request incremental updates since the last serial.
// Returns false if not connected, no full cache has been received yet, or the write fails.
// Safe to call concurrently with Run from a different goroutine.
func (c *Client) SendSerial() bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	c.mu.Lock()
	conn := c.conn
	hasSerial := c.hasSerial
	if conn == nil || !hasSerial {
		c.mu.Unlock()
		return false
	}
	sessid := c.sessid
	serial := c.serial
	version := c.version
	c.mu.Unlock()

	setWriteDeadline(conn)
	err := writeSerialQuery(conn, version, sessid, serial)
	return err == nil
}

// setWriteDeadline caps blocking writes on a net.Conn so a stalled RTR server
// cannot pin Run/SendSerial indefinitely and defeat the RFC 8210 expire timer.
func setWriteDeadline(w io.Writer) {
	if conn, ok := w.(net.Conn); ok {
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	}
}

// Version returns the negotiated protocol version (0 before first CacheResponse).
// Safe to call concurrently with Run.
func (c *Client) Version() byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// downgrade lowers the protocol version for future connections, iff auto-negotiating.
// A version already confirmed by a CacheResponse blocks the downgrade, unless explicit
// (an ErrUnsupVersion report from the server). Returns true if the version was lowered.
func (c *Client) downgrade(explicit bool) bool {
	if c.Options.Version != VersionAuto {
		return false
	}
	c.mu.Lock()
	if !c.verInit || c.nextVer == VersionV0 {
		c.mu.Unlock()
		return false
	}
	if !explicit && c.verOK {
		c.verEOFs++
		if c.verEOFs < 2 {
			c.mu.Unlock()
			return false
		}
	}
	c.nextVer--
	c.verOK = false
	c.verEOFs = 0
	ver := c.nextVer
	c.mu.Unlock()

	c.Info().Uint8("version", ver).Msg("RTR downgrading protocol version")
	return true
}

func (c *Client) resetVerEOFs() {
	c.mu.Lock()
	c.verEOFs = 0
	c.mu.Unlock()
}

// start publishes conn as the active connection, invalidates any stale serial
// state, and sends the initial Reset Query as one serialized transition.
func (c *Client) start(conn net.Conn, ver byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	c.mu.Lock()
	if c.conn != nil {
		c.mu.Unlock()
		return fmt.Errorf("rtr: Run already active")
	}
	c.conn = conn
	c.resetPending = true
	// NB: a full resync invalidates the serial; block SendSerial (stale sessid/
	// serial) until the new EndOfData re-establishes it.
	c.hasSerial = false
	c.mu.Unlock()

	setWriteDeadline(conn)
	return writeResetQuery(conn, ver)
}

// sendResetQuery sends a Reset Query and marks the next CacheResponse as a full
// resync, so dispatch flushes any stale cache state (left over from a previous
// session or a reconnect) before the fresh VRP/ASPA data is applied.
func (c *Client) sendResetQuery(w io.Writer, ver byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	c.mu.Lock()
	c.resetPending = true
	// NB: a full resync invalidates the serial; block SendSerial (stale sessid/
	// serial) until the new EndOfData re-establishes it.
	c.hasSerial = false
	c.mu.Unlock()

	setWriteDeadline(w)
	return writeResetQuery(w, ver)
}

// dispatch processes a single PDU received from the server.
// w is the writer for sending response PDUs (may be nil for read-only testing).
// ver is a pointer to the currently negotiated version (updated on version negotiation).
func (c *Client) dispatch(w io.Writer, h pduHeader, payload []byte, ver *byte) error {
	switch h.Type {

	case PDUCacheResponse:
		if h.Version > VersionV2 {
			return fmt.Errorf("rtr: unsupported CacheResponse version %d", h.Version)
		}
		c.mu.Lock()
		resync := c.resetPending
		// NB: a session-ID change means the cache lost its state (RFC 8210 section
		// 5.1), even if we did not ask for a reset; treat it as a full resync too
		if c.hasSerial && h.Session != c.sessid {
			c.Warn().
				Uint16("old", c.sessid).
				Uint16("new", h.Session).
				Msg("RTR session ID changed in CacheResponse, forcing full resync")
			resync = true
			c.hasSerial = false
		}
		c.resetPending = false
		c.version = h.Version
		c.sessid = h.Session
		// NB: only auto-negotiation adjusts the next connection's version (lock in
		// the confirmed one); a fixed-version client keeps its configured version.
		if c.Options.Version == VersionAuto {
			c.nextVer = h.Version
		}
		c.verInit = true
		c.verOK = true
		c.verEOFs = 0
		c.mu.Unlock()
		if ver != nil {
			*ver = h.Version
		}
		// NB: any Reset Query response is a full resync (initial connect, reconnect,
		// session change, or server Cache Reset - not only the last); flush stale
		// pending state (from a previous session, or a prior connection that staged
		// partial data but never reached EndOfData) so records absent from the new
		// snapshot don't survive. Must run before the following PDUs stage their adds.
		if resync && c.Options.OnCacheReset != nil {
			c.Options.OnCacheReset()
		}
		c.Debug().
			Uint8("version", h.Version).
			Uint16("sessid", h.Session).
			Msg("RTR cache response")

	case PDUIPv4Prefix:
		return c.dispatchIPv4(payload)

	case PDUIPv6Prefix:
		return c.dispatchIPv6(payload)

	case PDUAspa:
		return c.dispatchASPA(h, payload)

	case PDUEndOfData:
		return c.dispatchEndOfData(h, payload)

	case PDUCacheReset:
		c.Debug().Msg("RTR cache reset")
		if c.Options.OnCacheReset != nil {
			c.Options.OnCacheReset()
		}
		if w != nil && ver != nil {
			return c.sendResetQuery(w, *ver)
		}

	case PDUSerialNotify:
		if len(payload) < 4 {
			return fmt.Errorf("rtr: SerialNotify payload %d < 4", len(payload))
		}
		newSerial := msb.Uint32(payload[0:4])
		c.mu.Lock()
		hasSerial := c.hasSerial
		curSerial := c.serial
		sessid := c.sessid
		if hasSerial && h.Session != sessid {
			c.hasSerial = false // clear now so SendSerial fails fast until new EndOfData
		}
		c.mu.Unlock()
		c.Debug().Uint32("serial", newSerial).Msg("RTR serial notify")
		if w != nil && ver != nil && hasSerial {
			// NB: session ID change means the cache was reset (RFC 8210 section 5.4)
			if h.Session != sessid {
				c.Info().
					Uint16("old", sessid).
					Uint16("new", h.Session).
					Msg("RTR session ID changed in SerialNotify, sending Reset Query")
				return c.sendResetQuery(w, *ver)
			}
			if newSerial != curSerial {
				c.wmu.Lock()
				setWriteDeadline(w)
				err := writeSerialQuery(w, *ver, sessid, curSerial)
				c.wmu.Unlock()
				return err
			}
		}

	case PDUErrorReport:
		code := h.Session
		text := parseErrorText(payload)
		c.Warn().Uint16("code", code).Str("text", text).Msg("RTR error report")
		if c.Options.OnError != nil {
			c.Options.OnError(code, text)
		}
		// NB: the cache closes the connection after ErrUnsupVersion (RFC 8210
		// section 7), so auto-negotiation must retry on a new connection
		if code == ErrUnsupVersion && c.downgrade(true) {
			return ErrDowngrade
		}

	case PDURouterKey:
		// ignore BGPsec Router Key PDUs

	default:
		c.Debug().Uint8("type", h.Type).Msg("RTR ignoring unknown PDU type")
	}

	return nil
}

func (c *Client) dispatchIPv4(payload []byte) error {
	if len(payload) < 12 {
		return fmt.Errorf("rtr: IPv4 prefix payload %d < 12", len(payload))
	}
	flags := payload[0]
	pfxLen := payload[1]
	maxLen := payload[2]
	// payload[3] = reserved
	addr := netip.AddrFrom4([4]byte{payload[4], payload[5], payload[6], payload[7]})
	asn := msb.Uint32(payload[8:12])
	prefix, err := addr.Prefix(int(pfxLen))
	if err != nil {
		return fmt.Errorf("rtr: invalid IPv4 prefix /%d: %w", pfxLen, err)
	}
	if c.Options.OnROA != nil {
		c.Options.OnROA(flags&FlagAnnounce != 0, prefix.Masked(), maxLen, asn)
	}
	return nil
}

func (c *Client) dispatchIPv6(payload []byte) error {
	if len(payload) < 24 {
		return fmt.Errorf("rtr: IPv6 prefix payload %d < 24", len(payload))
	}
	flags := payload[0]
	pfxLen := payload[1]
	maxLen := payload[2]
	// payload[3] = reserved
	var raw [16]byte
	copy(raw[:], payload[4:20])
	addr := netip.AddrFrom16(raw)
	asn := msb.Uint32(payload[20:24])
	prefix, err := addr.Prefix(int(pfxLen))
	if err != nil {
		return fmt.Errorf("rtr: invalid IPv6 prefix /%d: %w", pfxLen, err)
	}
	if c.Options.OnROA != nil {
		c.Options.OnROA(flags&FlagAnnounce != 0, prefix.Masked(), maxLen, asn)
	}
	return nil
}

func (c *Client) dispatchASPA(h pduHeader, payload []byte) error {
	// NB: ASPA PDUs are only defined for RTR v2; ignore silently for lower versions
	if h.Version < VersionV2 {
		c.Debug().Uint8("version", h.Version).Msg("RTR ignoring ASPA PDU from non-v2 server")
		return nil
	}
	if len(payload) < 4 {
		return fmt.Errorf("rtr: ASPA payload %d < 4", len(payload))
	}
	if (len(payload)-4)%4 != 0 {
		return fmt.Errorf("rtr: ASPA payload not 4-byte aligned: %d", len(payload))
	}
	// NB: per draft-ietf-sidrops-8210bis section 6.12, flags is in header byte 2,
	// which is the high byte of h.Session (uint16 from bytes 2-3 of the header).
	flags := byte(h.Session >> 8)
	add := flags&FlagAnnounce != 0
	cas := msb.Uint32(payload[0:4])

	// NB: an announcement must list providers (8210bis-27 5.12); an empty list
	// would act as an AS0 ASPA and invalidate all paths via cas
	if add && len(payload) == 4 {
		c.Warn().Uint32("cas", cas).Msg("RTR ASPA announcement without providers, ignoring")
		return nil
	}

	var providers []uint32
	if add {
		// provider ASNs follow the customer ASN, 4 bytes each
		provCount := (len(payload) - 4) / 4
		providers = make([]uint32, provCount)
		for i := range provCount {
			providers[i] = msb.Uint32(payload[4+i*4:])
		}
	}

	if c.Options.OnASPA != nil {
		c.Options.OnASPA(add, cas, providers)
	}
	return nil
}

func (c *Client) dispatchEndOfData(h pduHeader, payload []byte) error {
	// NB: v0 EndOfData is 12 bytes total (payload=4: serial only)
	// v1/v2 EndOfData is 24 bytes total (payload=16: serial + intervals)
	if len(payload) < 4 {
		return fmt.Errorf("rtr: EndOfData payload %d < 4", len(payload))
	}
	serial := msb.Uint32(payload[0:4])

	c.mu.Lock()
	// NB: a session-ID change mid-stream means the staged data is inconsistent;
	// error out to drop the connection, the reconnect does a clean full resync
	if c.hasSerial && h.Session != c.sessid {
		old := c.sessid
		c.hasSerial = false
		c.mu.Unlock()
		return fmt.Errorf("rtr: session ID changed in EndOfData: %d -> %d", old, h.Session)
	}
	c.serial = serial
	c.sessid = h.Session
	c.hasSerial = true
	c.lastEOD = time.Now()
	c.expire = ExpireDefault // v0 has no intervals
	if len(payload) >= 16 {  // v1+: refresh, retry, expire intervals
		c.expire = min(max(time.Duration(msb.Uint32(payload[12:16]))*time.Second, ExpireMin), ExpireMax)
	}
	sessid := h.Session
	c.mu.Unlock()

	c.Debug().Uint16("sessid", sessid).Uint32("serial", serial).Msg("RTR end of data")

	if c.Options.OnEndOfData != nil {
		c.Options.OnEndOfData(sessid, serial)
	}
	return nil
}

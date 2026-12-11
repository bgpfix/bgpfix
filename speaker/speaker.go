// Package speaker provides a very basic BGP speaker.
package speaker

import (
	"context"
	"math"
	"sync/atomic"
	"time"

	"github.com/bgpfix/bgpfix/afi"
	"github.com/bgpfix/bgpfix/caps"
	"github.com/bgpfix/bgpfix/meta"
	"github.com/bgpfix/bgpfix/msg"
	"github.com/bgpfix/bgpfix/pipe"
	"github.com/rs/zerolog"
)

// Speaker represents a basic BGP speaker for single-threaded use
type Speaker struct {
	*zerolog.Logger

	ctx    context.Context
	cancel context.CancelCauseFunc

	pipe *pipe.Pipe  // attached BGP pipe
	in   *pipe.Input // input for our messages
	up   *pipe.Line  // TX line
	down *pipe.Line  // RX line

	Options Options     // options; do not modify after Attach()
	opened  atomic.Bool // true iff OPEN already sent
	estab   atomic.Bool // true iff session established
}

// NewSpeaker returns a new Speaker. Call Speaker.Attach() next.
func NewSpeaker(ctx context.Context) *Speaker {
	s := &Speaker{}
	s.ctx, s.cancel = context.WithCancelCause(ctx)
	s.Options = DefaultOptions
	return s
}

// Attach attaches the speaker to given pipe input.
// Must not be called more than once.
func (s *Speaker) Attach(p *pipe.Pipe, dst meta.Dir) error {
	s.pipe = p
	s.in = p.AddInput(dst)
	s.up = p.LineFor(dst)
	s.down = p.LineFor(dst.Flip())

	// process options
	opts := &s.Options
	if opts.Logger != nil {
		s.Logger = opts.Logger
	} else {
		l := zerolog.Nop()
		s.Logger = &l
	}

	// attach
	po := &s.pipe.Options
	po.OnStart(s.onStart)                    // when the pipe starts
	po.OnEstablished(s.onEstablished)        // when session is established
	po.OnMsg(s.onOpen, s.down.Dir, msg.OPEN) // on OPEN for us

	return nil
}

// onStart sends our OPEN message, if the speaker is not passive.
func (s *Speaker) onStart(ev *pipe.Event) bool {
	if !s.Options.Passive {
		s.sendOpen(nil)
	}
	return false // unregister the handler
}

// onEstablished starts periodic KEEPALIVE sender
func (s *Speaker) onEstablished(ev *pipe.Event) bool {
	s.estab.Store(true)

	// load last OPENs
	up, down := s.up.Open.Load(), s.down.Open.Load()
	if up == nil || down == nil {
		return false // what?!
	}

	// start keepaliver with common hold time
	ht := min(up.HoldTime, down.HoldTime)
	if ht > 0 {
		go s.keepaliver(int64(ht))
	}

	return false // unregister the handler
}

// stop cancels the speaker and the attached pipe.
func (s *Speaker) stop(err error) {
	s.cancel(err)
	s.pipe.Cancel(err)
}

func (s *Speaker) onOpen(m *msg.Msg) bool {
	opts := &s.Options
	o := &m.Open

	// reject duplicate OPEN (session already established)
	if s.down.Open.Load() != nil {
		s.Warn().Msg("duplicate OPEN received, dropping session")
		s.stop(ErrDuplicateOPEN)
		return false
	}

	// validate remote ASN
	if opts.RemoteASN >= 0 && int64(o.GetASN()) != opts.RemoteASN {
		s.Warn().Int64("expected", opts.RemoteASN).Uint32("got", o.GetASN()).Msg("remote ASN mismatch, dropping OPEN")
		s.stop(ErrRemoteASN)
		return false
	}

	// validate remote hold time (RFC 4271 section 4.2: must be 0 or >= 3)
	ht := int(o.HoldTime)
	if ht != 0 && ht < 3 {
		s.Warn().Int("hold", ht).Msg("remote hold time invalid (must be 0 or >= 3), dropping OPEN")
		s.stop(ErrHoldTime)
		return false
	}
	if opts.RemoteHoldTime > 0 && (ht == 0 || ht < opts.RemoteHoldTime) {
		s.Warn().Int("hold", ht).Int("min", opts.RemoteHoldTime).Msg("remote hold time below minimum, dropping OPEN")
		s.stop(ErrHoldTime)
		return false
	}

	// validate remote identifier (RFC 6286: must be non-zero)
	if id := o.Identifier; !id.IsValid() || id.IsUnspecified() ||
		(opts.RemoteId.IsValid() && !opts.RemoteId.IsUnspecified() && id != opts.RemoteId) {
		s.Warn().Stringer("expected", opts.RemoteId).Stringer("got", id).Msg("remote identifier rejected, dropping OPEN")
		s.stop(ErrRemoteId)
		return false
	}

	// validate remote capabilities: must have the non-nil, must not have the nil
	var badcap caps.Code
	for cc, c := range opts.RemoteCaps.All() {
		if (c != nil) != o.Caps.Has(cc) {
			badcap = cc
			break
		}
	}
	if badcap != 0 {
		s.Warn().Stringer("cap", badcap).Msg("remote capabilities rejected, dropping OPEN")
		s.stop(ErrRemoteCaps)
		return false
	}

	// send our OPEN (nop if we did that already)
	s.sendOpen(o)

	// confirm the received OPEN is OK
	s.sendKeepalive()

	// RFC 4271 8.2.2: expect the peer's KEEPALIVE within the hold time
	// NB: theirs is >= the negotiated, so never too early
	if ht > 0 {
		t := time.AfterFunc(time.Duration(ht)*time.Second, func() {
			if !s.estab.Load() && s.ctx.Err() == nil {
				s.Warn().Int("hold", ht).Msg("session not established in time")
				s.stop(ErrOpenTimeout)
			}
		})
		context.AfterFunc(s.ctx, func() { t.Stop() })
	}

	return true
}

func (s *Speaker) sendOpen(ro *msg.Open) {
	if s.opened.Swap(true) {
		return // already done
	}

	// local and remote OPENs
	o := &s.pipe.GetMsg().Switch(msg.OPEN).Open // our OPEN
	if ro == nil {
		ro = s.down.Open.Load()
	}

	// set caps from pipe and local options
	opts := &s.Options
	o.Caps.SetFrom(s.pipe.Caps)
	o.Caps.SetFrom(opts.LocalCaps)
	o.Caps.Drop(caps.CAP_AS_GUESS) // pseudo-capabilities, not for the peer
	o.Caps.Drop(caps.CAP_ADDPATH_GUESS)

	o.Identifier = opts.LocalId
	if !o.Identifier.IsValid() && ro != nil {
		o.Identifier = ro.Identifier.Prev()
	}

	// clone mutable caps before modifying so we never race with s.pipe.Caps / opts.LocalCaps
	o.Caps.Set(caps.CAP_AS4, caps.NewAS4(caps.CAP_AS4))
	if opts.LocalASN >= 0 && opts.LocalASN <= math.MaxUint32 {
		o.SetASN(uint32(opts.LocalASN)) // will add AS4
	} else if opts.LocalASN < 0 && ro != nil {
		o.SetASN(ro.GetASN())
	} else {
		o.SetASN(0)
	}

	if opts.LocalHoldTime >= 0 {
		o.HoldTime = uint16(opts.LocalHoldTime)
	} else {
		o.HoldTime = msg.OPEN_HOLDTIME
	}
	if o.HoldTime > 0 && o.HoldTime < 3 {
		o.HoldTime = 3 // correct
	}

	// FIXME: add real capabilities
	o.Caps.Use(caps.CAP_EXTENDED_MESSAGE)
	o.Caps.Use(caps.CAP_ROUTE_REFRESH)
	mp := caps.NewMP(caps.CAP_MP).(*caps.MP)
	if prev, ok := o.Caps.Get(caps.CAP_MP).(*caps.MP); ok {
		for as, v := range prev.Proto {
			if v {
				mp.Proto[as] = true
			}
		}
	}
	mp.Add(afi.AFI_IPV4, afi.SAFI_UNICAST)
	mp.Add(afi.AFI_IPV4, afi.SAFI_FLOWSPEC)
	mp.Add(afi.AFI_IPV6, afi.SAFI_UNICAST)
	mp.Add(afi.AFI_IPV6, afi.SAFI_FLOWSPEC)
	o.Caps.Set(caps.CAP_MP, mp)

	// queue for sending
	s.in.WriteMsg(o.Msg)
}

func (s *Speaker) sendKeepalive() {
	m := s.pipe.GetMsg().Switch(msg.KEEPALIVE)
	s.in.WriteMsg(m)
}

// keepaliver sends a KEEPALIVE message, and keeps sending them to respect the hold time.
func (s *Speaker) keepaliver(negotiated int64) {
	var (
		ticker    = time.NewTicker(time.Second)
		now_ts    int64 // UNIX timestamp now
		last_up   int64 // UNIX timestamp when we last sent something to peer
		last_down int64 // UNIX timestamp when we last received something from peer
	)

	if negotiated < 3 {
		negotiated = 3
	}

	for {
		// wait 1s
		select {
		case <-s.ctx.Done():
			ticker.Stop()
			return
		case <-s.pipe.Ctx.Done():
			// NB: don't outlive a stopped pipe for up to the full hold time
			ticker.Stop()
			return
		case now := <-ticker.C:
			now_ts = now.Unix()
		}

		// remote timeout?
		last_down = max(s.down.LastAlive.Load(), s.down.LastUpdate.Load(), last_down)
		if delay := now_ts - last_down; delay > negotiated {
			s.Warn().Int64("delay", delay).Msg("remote hold timer expired")
			s.stop(ErrPeerTimeout)
			ticker.Stop()
			return
		}

		// local timeout?
		last_up = max(s.up.LastAlive.Load(), s.up.LastUpdate.Load(), last_up)
		if delay := now_ts - last_up; delay >= negotiated/3 {
			last_up = now_ts
			s.sendKeepalive()
		}
	}
}

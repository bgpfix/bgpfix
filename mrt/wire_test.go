package mrt

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/bgpfix/bgpfix/afi"
	"github.com/bgpfix/bgpfix/caps"
	"github.com/bgpfix/bgpfix/meta"
	"github.com/bgpfix/bgpfix/msg"
	"github.com/bgpfix/bgpfix/nlri"
	"github.com/stretchr/testify/require"
)

func appendUint16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func appendUint32(dst []byte, v uint32) []byte {
	return append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func makeBgpHeader(totalLen uint16, typ msg.Type) []byte {
	buf := make([]byte, msg.HEADLEN)
	copy(buf, msg.BgpMarker)
	buf[16] = byte(totalLen >> 8)
	buf[17] = byte(totalLen)
	buf[18] = byte(typ)
	return buf
}

func makeBgpKeepalive() []byte {
	return makeBgpHeader(msg.HEADLEN, msg.KEEPALIVE)
}

func makeMrtHeader(ts uint32, typ Type, sub Sub, length uint32) []byte {
	buf := make([]byte, 0, HEADLEN)
	buf = appendUint32(buf, ts)
	buf = appendUint16(buf, uint16(typ))
	buf = appendUint16(buf, uint16(sub))
	buf = appendUint32(buf, length)
	return buf
}

func makeBGP4MPAS4(peerAS, localAS uint32, iface uint16, af afi.AFI, peerIP, localIP netip.Addr, bgp []byte) []byte {
	buf := make([]byte, 0, 32+len(bgp))
	buf = appendUint32(buf, peerAS)
	buf = appendUint32(buf, localAS)
	buf = appendUint16(buf, iface)
	buf = appendUint16(buf, uint16(af))
	buf = append(buf, peerIP.AsSlice()...)
	buf = append(buf, localIP.AsSlice()...)
	return append(buf, bgp...)
}

func TestMRT_FromBytes_ValidETBGP4(t *testing.T) {
	bgp := makeBgpKeepalive()
	peerIP := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	localIP := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	b4 := makeBGP4MPAS4(65001, 65002, 1, afi.AFI_IPV4, peerIP, localIP, bgp)

	extTS := uint32(500000)
	data := append(appendUint32(nil, extTS), b4...)
	raw := append(makeMrtHeader(1700000000, BGP4MP_ET, BGP4_MESSAGE_AS4, uint32(len(data))), data...)

	m := NewMrt()
	off, err := m.FromBytes(raw)
	require.NoError(t, err)
	require.Equal(t, len(raw), off)
	require.Equal(t, BGP4MP_ET, m.Type)
	require.Equal(t, BGP4_MESSAGE_AS4, m.Sub)
	require.Equal(t, len(b4), len(m.Data))

	expectedTime := time.Unix(1700000000, 0).UTC().Add(500000 * time.Microsecond)
	require.True(t, m.Time.Equal(expectedTime))

	err = m.Parse()
	require.NoError(t, err)
	require.Equal(t, uint32(65001), m.Bgp4.PeerAS)
	require.Equal(t, uint32(65002), m.Bgp4.LocalAS)
	require.Equal(t, uint16(1), m.Bgp4.Interface)
	require.Equal(t, peerIP, m.Bgp4.PeerIP)
	require.Equal(t, localIP, m.Bgp4.LocalIP)
	require.Equal(t, bgp, m.Bgp4.BgpData)
}

func TestMRT_FromBytes_Truncated(t *testing.T) {
	short := []byte{0x00}
	msg := NewMrt()
	_, err := msg.FromBytes(short)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	head := makeMrtHeader(0, BGP4MP, BGP4_MESSAGE, 10)
	buf := append(head, 0x01, 0x02)
	_, err = msg.FromBytes(buf)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestBGP4_Parse_InvalidAF(t *testing.T) {
	m := NewMrt()
	m.Type = BGP4MP
	m.Sub = BGP4_MESSAGE_AS4
	m.Data = []byte{
		0x00, 0x00, 0xFD, 0xE9,
		0x00, 0x00, 0xFD, 0xEA,
		0x00, 0x01,
		0x12, 0x34,
		0x00, 0x00, 0x00, 0x00,
	}

	err := m.Bgp4.Parse()
	require.ErrorIs(t, err, ErrAF)
}

func TestBGP4_Marshal_Parse_RoundTrip(t *testing.T) {
	bgp := makeBgpKeepalive()
	peerIP := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	localIP := netip.AddrFrom4([4]byte{10, 0, 0, 2})

	m := NewMrt()
	m.Type = BGP4MP
	m.Sub = BGP4_MESSAGE_AS4

	b4 := &m.Bgp4
	b4.PeerAS = 4200000001
	b4.LocalAS = 4200000002
	b4.Interface = 2
	b4.PeerIP = peerIP
	b4.LocalIP = localIP
	b4.BgpData = bgp

	err := b4.Marshal()
	require.NoError(t, err)
	require.NotEmpty(t, m.Data)

	m2 := NewMrt()
	m2.Type = m.Type
	m2.Sub = m.Sub
	m2.Data = m.Data

	err = m2.Bgp4.Parse()
	require.NoError(t, err)
	require.Equal(t, b4.PeerAS, m2.Bgp4.PeerAS)
	require.Equal(t, b4.LocalAS, m2.Bgp4.LocalAS)
	require.Equal(t, b4.Interface, m2.Bgp4.Interface)
	require.Equal(t, peerIP, m2.Bgp4.PeerIP)
	require.Equal(t, localIP, m2.Bgp4.LocalIP)
	require.Equal(t, bgp, m2.Bgp4.BgpData)
}

func TestBGP4_IPv6_RoundTrip(t *testing.T) {
	bgp := makeBgpKeepalive()
	peerIP := netip.MustParseAddr("2001:db8::1")
	localIP := netip.MustParseAddr("2001:db8::2")

	m := NewMrt()
	m.Type = BGP4MP
	m.Sub = BGP4_MESSAGE_AS4

	b4 := &m.Bgp4
	b4.PeerAS = 65001
	b4.LocalAS = 65002
	b4.Interface = 1
	b4.PeerIP = peerIP
	b4.LocalIP = localIP
	b4.BgpData = bgp

	err := b4.Marshal()
	require.NoError(t, err)

	m2 := NewMrt()
	m2.Type = m.Type
	m2.Sub = m.Sub
	m2.Data = m.Data

	err = m2.Bgp4.Parse()
	require.NoError(t, err)
	require.Equal(t, peerIP, m2.Bgp4.PeerIP)
	require.Equal(t, localIP, m2.Bgp4.LocalIP)
}

func TestMRT_NonET_Parse(t *testing.T) {
	bgp := makeBgpKeepalive()
	peerIP := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	localIP := netip.AddrFrom4([4]byte{192, 0, 2, 2})
	b4 := makeBGP4MPAS4(65001, 65002, 0, afi.AFI_IPV4, peerIP, localIP, bgp)

	raw := append(makeMrtHeader(1700000000, BGP4MP, BGP4_MESSAGE_AS4, uint32(len(b4))), b4...)

	m := NewMrt()
	off, err := m.FromBytes(raw)
	require.NoError(t, err)
	require.Equal(t, len(raw), off)
	require.Equal(t, BGP4MP, m.Type)
	require.False(t, m.Type.IsET())

	err = m.Parse()
	require.NoError(t, err)
	require.Equal(t, uint32(65001), m.Bgp4.PeerAS)
}

func makeBgpUpdateAddPath(pathid uint32, pfxlen byte, pfx []byte) []byte {
	body := appendUint16(nil, 0) // withdrawn routes length
	body = appendUint16(body, 0) // total path attribute length
	body = appendUint32(body, pathid)
	body = append(body, pfxlen)
	body = append(body, pfx...)
	head := makeBgpHeader(uint16(msg.HEADLEN+len(body)), msg.UPDATE)
	return append(head, body...)
}

func TestBGP4_AddPath(t *testing.T) {
	bgp := makeBgpUpdateAddPath(7, 24, []byte{1, 2, 3})
	peerIP := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	b4 := makeBGP4MPAS4(65001, 65002, 1, afi.AFI_IPV4, peerIP, peerIP, bgp)
	raw := append(makeMrtHeader(1700000000, BGP4MP, BGP4_MESSAGE_AS4_ADDPATH, uint32(len(b4))), b4...)

	m := msg.NewMsg()
	br := NewReader(nil, nil)
	off, err := br.FromBytes(raw, m, nil)
	require.NoError(t, err)
	require.Equal(t, len(raw), off)

	// the MRT subtype must be captured in message metadata
	require.Equal(t, int8(1), m.ParseAS4)
	require.Equal(t, meta.AddPathOn, m.ParseAddPath)

	// parse with empty session caps: the metadata must override ADD_PATH
	err = m.Parse(caps.Caps{})
	require.NoError(t, err)
	require.Equal(t, msg.UPDATE, m.Upper)
	require.Len(t, m.Update.Reach, 1)
	p := m.Update.Reach[0]
	require.Equal(t, netip.MustParsePrefix("1.2.3.0/24"), p.Prefix)
	require.Equal(t, nlri.PathId(7), p.Add)

	// after a JSON round-trip, the Path Ids tell the ADD-PATH encoding
	m2 := msg.NewMsg()
	require.NoError(t, m2.FromJSON(m.GetJSON()))
	require.Equal(t, int8(0), m2.ParseAS4)
	require.True(t, m2.ParseAddPath.Has(afi.AS_IPV4_UNICAST))
}

// an unparsed IPv6 UPDATE, with ADD-PATH for IPv6 only, must be written as ADDPATH
func TestBGP4_AddPathMP(t *testing.T) {
	bgp := append(append([]byte(nil), msg.BgpMarker...),
		0, 63, 2, 0, 0, 0, 40, // length, type, withdrawn, attrs: ORIGIN, AS_PATH, MP_REACH
		0x40, 1, 1, 0, 0x40, 2, 0,
		0x80, 14, 30, 0, 2, 1, 16, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
		0, 0, 0, 7, 32, 0x20, 1, 0xd, 0xb8) // path id + 2001:db8::/32
	m := msg.NewMsg()
	_, err := m.FromBytes(bgp)
	require.NoError(t, err)
	m.ParseAddPath = &meta.AddPath{AS: []afi.AS{afi.AS_IPV6_UNICAST}}

	mr := NewMrt()
	mr.Switch(BGP4MP_ET)
	require.NoError(t, mr.Bgp4.FromMsg(m, caps.Caps{}))
	require.True(t, mr.Sub.IsBgpAddPath())
}

func TestMrt_MaxLen(t *testing.T) {
	var m Mrt
	_, err := m.FromBytes([]byte{0, 0, 0, 0, 0, 16, 0, 4, 0xff, 0xff, 0xff, 0xff})
	require.ErrorIs(t, err, ErrLength)
}

func TestBGP4_FromMsgAS2(t *testing.T) {
	// an UPDATE with 2-byte ASNs: AS_PATH 65001
	raw := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x00, 0x2c, 0x02, 0x00, 0x00, 0x00, 0x12, 0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x04, 0x02, 0x01,
		0xfd, 0xe9, 0x40, 0x03, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x10, 0x0a, 0x04,
	}
	m := msg.NewMsg()
	_, err := m.FromBytes(raw)
	require.NoError(t, err)

	var cps caps.Caps
	cps.Use(caps.CAP_AS4)

	// NB: the subtype must follow the data, not the session caps
	mr := NewMrt().Switch(BGP4MP_ET)
	m.ParseAS4 = -1
	require.NoError(t, mr.Bgp4.FromMsg(m, cps))
	require.Equal(t, BGP4_MESSAGE, mr.Sub)

	mr = NewMrt().Switch(BGP4MP_ET)
	m.ParseAS4 = 0
	require.NoError(t, mr.Bgp4.FromMsg(m, cps))
	require.Equal(t, BGP4_MESSAGE_AS4, mr.Sub)

	// 4-byte header ASNs in a 2-byte subtype become AS_TRANS, not truncated
	mr = NewMrt().Switch(BGP4MP_ET)
	m.ParseAS4 = -1
	require.NoError(t, mr.Bgp4.FromMsg(m, cps))
	mr.Bgp4.PeerAS, mr.Bgp4.LocalAS = 4200000001, 65000
	require.NoError(t, mr.Marshal())
	var buf bytes.Buffer
	_, err = mr.WriteTo(&buf)
	require.NoError(t, err)
	mr2 := NewMrt()
	_, err = mr2.FromBytes(buf.Bytes())
	require.NoError(t, err)
	require.NoError(t, mr2.Parse())
	require.Equal(t, BGP4_MESSAGE, mr2.Sub)
	require.Equal(t, uint32(msg.AS_TRANS), mr2.Bgp4.PeerAS)
	require.Equal(t, uint32(65000), mr2.Bgp4.LocalAS)
}

// a re-used Mrt must not leak the session metadata of the previous message
func TestBGP4_FromMsgReuse(t *testing.T) {
	m := msg.NewMsg()
	_, err := m.FromBytes(makeBgpKeepalive())
	require.NoError(t, err)

	mr := NewMrt().Switch(BGP4MP_ET)
	m.Tags.PeerAS, m.Tags.LocalAS = 65001, 65002
	m.Tags.PeerIP, m.Tags.LocalIP = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	require.NoError(t, mr.Bgp4.FromMsg(m, caps.Caps{}))

	mr.Reset().Switch(BGP4MP_ET)
	m.Tags.Reset()
	require.NoError(t, mr.Bgp4.FromMsg(m, caps.Caps{}))
	require.Zero(t, mr.Bgp4.PeerAS)
	require.Zero(t, mr.Bgp4.LocalAS)
	require.False(t, mr.Bgp4.PeerIP.IsValid())
	require.False(t, mr.Bgp4.LocalIP.IsValid())
	require.Same(t, mr, mr.Bgp4.Mrt)
}

// old Zebra dumps (eg. RIPE RIS rrc06 in 2003): 8-byte STATE_CHANGE, and
// MESSAGE without interface, AF, and IPs (records from the real files)
func TestBGP4_OldZebra(t *testing.T) {
	parse := func(sub Sub, data []byte) (*Mrt, error) {
		raw := append(makeMrtHeader(1041468484, BGP4MP, sub, uint32(len(data))), data...)
		mr := NewMrt()
		_, err := mr.FromBytes(raw)
		require.NoError(t, err)
		return mr, mr.Parse()
	}

	// state change: skipped, not an error
	_, err := parse(BGP4_STATE_CHANGE, []byte{0x09, 0xd4, 0x31, 0x6e, 0, 3, 0, 2})
	require.ErrorIs(t, err, ErrSub)

	// KEEPALIVE from AS9615 to AS12654
	data := append([]byte{0x25, 0x8f, 0x31, 0x6e}, makeBgpKeepalive()...)
	mr, err := parse(BGP4_MESSAGE, data)
	require.NoError(t, err)
	require.Equal(t, uint32(9615), mr.Bgp4.PeerAS)
	require.Equal(t, uint32(12654), mr.Bgp4.LocalAS)
	require.False(t, mr.Bgp4.PeerIP.IsValid())

	m := msg.NewMsg()
	require.NoError(t, mr.Bgp4.ToMsg(m, false))
	require.Equal(t, msg.KEEPALIVE, m.Type)
	require.Equal(t, uint32(9615), m.Tags.PeerAS)

	// AF 0xffff with a real interface index is still invalid
	data = append([]byte{0x25, 0x8f, 0x31, 0x6e, 0, 1, 0xff, 0xff}, make([]byte, 8)...)
	_, err = parse(BGP4_MESSAGE, append(data, makeBgpKeepalive()...))
	require.ErrorIs(t, err, ErrAF)

	// 0xffff/0xffff too short for a BGP header
	_, err = parse(BGP4_MESSAGE, append([]byte{0x25, 0x8f, 0x31, 0x6e}, bytes.Repeat([]byte{0xff}, 18)...))
	require.ErrorIs(t, err, ErrShort)

	// 0xffff/0xffff without the full 16-byte BGP marker is still invalid AF
	bad := append([]byte{0x25, 0x8f, 0x31, 0x6e, 0xff, 0xff, 0xff, 0xff}, make([]byte, 16)...)
	_, err = parse(BGP4_MESSAGE, bad)
	require.ErrorIs(t, err, ErrAF)

	// truncated BGP payload inside an MRT record returns ErrShort, not io.ErrUnexpectedEOF
	trunc := append([]byte{0x25, 0x8f, 0x31, 0x6e}, bytes.Repeat([]byte{0xff}, 16)...)
	trunc = append(trunc, 0, 100, 4) // declares 100 bytes, has only 19
	mr, err = parse(BGP4_MESSAGE, trunc)
	require.NoError(t, err)
	err = mr.Bgp4.ToMsg(msg.NewMsg(), false)
	require.ErrorIs(t, err, ErrShort)
}

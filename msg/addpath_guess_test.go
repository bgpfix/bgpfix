package msg

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/bgpfix/bgpfix/afi"
	"github.com/bgpfix/bgpfix/attrs"
	"github.com/bgpfix/bgpfix/caps"
	"github.com/bgpfix/bgpfix/meta"
	"github.com/bgpfix/bgpfix/nlri"
)

func guessCaps() caps.Caps {
	var cps caps.Caps
	cps.Use(caps.CAP_ADDPATH_GUESS)
	return cps
}

// ORIGIN + AS_PATH + NEXT_HOP
var guessAttrs = []byte{0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0xfd, 0xe8, 0x40, 3, 4, 10, 0, 0, 1}

func guessUpdate(nlri []byte, ats ...byte) []byte {
	ats = append(append([]byte{}, guessAttrs...), ats...)
	b := []byte{0, 0, 0, byte(len(ats))}
	b = append(b, ats...)
	return append(b, nlri...)
}

func TestAddPathGuess(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		cps     caps.Caps
		want    string // Reach or MP_REACH prefixes
		addpath bool   // ParseAddPath set, with IPv4 or IPv6 unicast on
	}{
		{"ipv4 path id", guessUpdate([]byte{0, 0, 0, 1, 24, 192, 0, 2}), guessCaps(),
			"192.0.2.0/24", true},
		{"ipv4 two path ids", guessUpdate([]byte{0, 0, 0, 1, 24, 192, 0, 2, 0, 0, 0, 2, 16, 10, 1}), guessCaps(),
			"192.0.2.0/24 10.1.0.0/16", true},
		{"ipv4 plain", guessUpdate([]byte{24, 192, 0, 2, 8, 10}), guessCaps(),
			"192.0.2.0/24 10.0.0.0/8", false},
		{"ipv6 mp_reach path id", guessUpdate(nil,
			0x80, 14, 30, 0, 2, 1, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
			0, 0, 0, 7, 32, 0x20, 0x01, 0x0d, 0xb8), guessCaps(),
			"2001:db8::/32", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMsg()
			m.Type = UPDATE
			m.Data = tt.data
			if err := m.Parse(tt.cps); err != nil {
				t.Fatal(err)
			}

			var got []nlri.Prefix
			as := afi.AS_IPV4_UNICAST
			if pfx := m.Update.ReachMP().Prefixes(); pfx != nil {
				got, as = pfx.Prefixes, afi.AS_IPV6_UNICAST
			} else {
				got = m.Update.Reach
			}
			s := ""
			for i, p := range got {
				if i > 0 {
					s += " "
				}
				s += p.Prefix.String()
			}
			if s != tt.want {
				t.Errorf("prefixes = %q, want %q", s, tt.want)
			}
			if has := m.ParseAddPath != nil && m.ParseAddPath.Has(as); has != tt.addpath {
				t.Errorf("ParseAddPath = %v, want addpath=%v", m.ParseAddPath, tt.addpath)
			}
		})
	}
}

// the data wins over metadata, eg. MRT dumps with ADD-PATH in non-ADD-PATH records
func TestAddPathGuessOverridesMeta(t *testing.T) {
	m := NewMsg()
	m.Type = UPDATE
	m.Data = guessUpdate([]byte{0, 0, 0, 1, 24, 192, 0, 2})
	m.ParseAddPath = meta.AddPathOff
	if err := m.Parse(guessCaps()); err != nil || len(m.Update.Reach) != 1 {
		t.Fatalf("reach=%v err=%v", m.Update.Reach, err)
	}
}

// without the pseudo-capability, nothing is guessed
func TestAddPathNoGuess(t *testing.T) {
	m := NewMsg()
	m.Type = UPDATE
	m.Data = guessUpdate([]byte{0, 0, 0, 1, 24, 192, 0, 2})
	if err := m.Parse(caps.Caps{}); err == nil {
		t.Errorf("parsed without guessing: %v", m.Update.Reach)
	}
}

// a truncated MP_REACH (AFI+SAFI only) must not panic the guesser
func TestAddPathGuessShortMP(t *testing.T) {
	m := NewMsg()
	m.Type = UPDATE
	m.Data = guessUpdate(nil, 0x80, 14, 3, 0, 2, 1)
	if err := m.Parse(guessCaps()); err == nil {
		t.Fatal("expected a parse error")
	} else if strings.Contains(err.Error(), "panic") {
		t.Fatalf("panic: %v", err)
	}
}

// a guess that breaks a message that parsed fine is rolled back
func TestAddPathGuessRollback(t *testing.T) {
	// reach: four 0.0.0.0/0 and 10.0.0.0/8, or Path Id 0 and 10.0.0.0/8
	// withdrawn: 10.0.0.0/24, invalid with a Path Id
	data := []byte{0, 4, 24, 10, 0, 0, 0, byte(len(guessAttrs))}
	data = append(data, guessAttrs...)
	data = append(data, 0, 0, 0, 0, 8, 10)

	m := NewMsg()
	m.Type = UPDATE
	m.Data = data
	if err := m.Parse(guessCaps()); err != nil {
		t.Fatal(err)
	}
	if m.ParseAddPath != nil {
		t.Errorf("ParseAddPath = %v, want nil", m.ParseAddPath)
	}
	if len(m.Update.Reach) != 5 || len(m.Update.Unreach) != 1 {
		t.Errorf("reach = %v, unreach = %v", m.Update.Reach, m.Update.Unreach)
	}
}

// Path Ids in JSON survive marshaling to wire format and parsing a copy
func TestAddPathFromJSON(t *testing.T) {
	m := NewMsg()
	err := m.FromJSON([]byte(`["R",1,"2022-01-19T16:45:01.344","UPDATE",{"reach":["#28#67.211.53.0/24"],"attrs":{"ORIGIN":{"flags":"T","value":"IGP"},"ASPATH":{"flags":"T","value":[57695]},"NEXTHOP":{"flags":"T","value":"192.0.2.1"}}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Marshal(caps.Caps{}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	m.WriteTo(&buf)
	c := NewMsg()
	c.ParseAddPath = m.ParseAddPath
	if _, err := c.FromBytes(buf.Bytes()); err != nil {
		t.Fatal(err)
	} else if err := c.Parse(caps.Caps{}); err != nil {
		t.Fatal(err)
	}
	if r := c.Update.Reach; len(r) != 1 || r[0].Add != nlri.PathId(28) || r[0].Prefix.String() != "67.211.53.0/24" {
		t.Errorf("reach = %v", r)
	}
}

// Withdraw turns an UPDATE into a pure withdrawal of all its prefixes
func TestUpdateWithdraw(t *testing.T) {
	m := NewMsg().Switch(UPDATE)
	u := &m.Update
	u.Attrs.Use(attrs.ATTR_ORIGIN)
	u.AddReach(nlri.FromPrefix(netip.MustParsePrefix("192.0.2.0/24")), nlri.FromPrefix(netip.MustParsePrefix("2001:db8::/32")))
	u.ReachMP().Value.(*attrs.MPPrefixes).NextHop = netip.MustParseAddr("2001:db8::1")
	u.AddUnreach(nlri.FromPrefix(netip.MustParsePrefix("198.51.100.0/24")))
	u.Withdraw()
	if err := m.Marshal(caps.Caps{}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	m.WriteTo(&buf)
	c := NewMsg()
	if _, err := c.FromBytes(buf.Bytes()); err != nil {
		t.Fatal(err)
	} else if err := c.Parse(caps.Caps{}); err != nil {
		t.Fatal(err)
	}
	if r := c.Update.AllReach(); len(r) != 0 {
		t.Errorf("reach = %v", r)
	}
	if w := c.Update.AllUnreach(); len(w) != 3 {
		t.Errorf("unreach = %v", w)
	}
	if n := c.Update.Attrs.Len(); n != 1 {
		t.Errorf("%d attributes, want only MP_UNREACH", n)
	}
}

// Withdraw of a Flowspec announcement withdraws the same rule
func TestUpdateWithdrawFlowspec(t *testing.T) {
	m := NewMsg()
	m.Type = UPDATE
	m.Data = []byte{0, 0, 0, 19,
		0x40, 1, 1, 0, // ORIGIN
		0x40, 2, 0, // AS_PATH
		0x80, 14, 9, 0, 1, 133, 0, 0, 3, 1, 8, 10} // MP_REACH IPv4 Flowspec: dst 10.0.0.0/8
	if err := m.Parse(caps.Caps{}); err != nil {
		t.Fatal(err)
	}
	m.Update.Withdraw()
	if err := m.Marshal(caps.Caps{}); err != nil {
		t.Fatal(err)
	}

	c := NewMsg()
	c.Type, c.Data = UPDATE, m.Data
	if err := c.Parse(caps.Caps{}); err != nil {
		t.Fatal(err)
	}
	un := c.Update.UnreachMP()
	if c.Update.ReachMP() != nil || un == nil || un.AS != afi.AS_IPV4_FLOWSPEC || !bytes.Equal(un.Data, []byte{3, 1, 8, 10}) {
		t.Errorf("got %s", c.GetJSON())
	}
}

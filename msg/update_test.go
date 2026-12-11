package msg

import (
	"net/netip"
	"testing"

	"github.com/bgpfix/bgpfix/afi"
	"github.com/bgpfix/bgpfix/attrs"
	"github.com/bgpfix/bgpfix/caps"
	"github.com/bgpfix/bgpfix/nlri"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdate_AddUnreachMixedFamilies(t *testing.T) {
	p4 := nlri.FromPrefix(netip.MustParsePrefix("192.0.2.0/24"))
	p6 := nlri.FromPrefix(netip.MustParsePrefix("2001:db8::/48"))
	q6 := nlri.FromPrefix(netip.MustParsePrefix("2001:db8:1::/48"))

	// existing IPv6 MP_UNREACH, add IPv4 and IPv6
	m := NewMsg()
	m.Switch(UPDATE)
	m.Update.AddUnreach(p6)
	m.Update.AddUnreach(p4, q6)
	assert.ElementsMatch(t, []nlri.Prefix{p4, p6, q6}, m.Update.AllUnreach())

	// existing IPv4 MP_UNREACH, add IPv6: IPv4 withdrawals survive
	m = NewMsg()
	m.Switch(UPDATE)
	mp := m.Update.Attrs.Use(attrs.ATTR_MP_UNREACH).(*attrs.MP)
	mp.AS = afi.AS_IPV4_UNICAST
	mpp := attrs.NewMPPrefixes(mp).(*attrs.MPPrefixes)
	mpp.Prefixes = []nlri.Prefix{p4}
	mp.Value = mpp
	m.Update.AddUnreach(p6)
	assert.ElementsMatch(t, []nlri.Prefix{p4, p6}, m.Update.AllUnreach())
}

// regression: HasReach() must see non-unicast MP_REACH, and Withdraw() must clear recycled MP_UNREACH.Value
func TestUpdate_FlowspecHasReachAndWithdraw(t *testing.T) {
	m := NewMsg().Switch(UPDATE)
	// prime a recycled MP_UNREACH with a non-nil MPPrefixes Value (as happens in pooled msgs)
	m.Update.AddUnreach(nlri.FromPrefix(netip.MustParsePrefix("2001:db8::/32")))
	m.Switch(UPDATE)

	// add a raw FlowSpec MP_REACH payload
	mp := m.Update.Attrs.Use(attrs.ATTR_MP_REACH).(*attrs.MP)
	mp.AS = afi.AS_IPV4_FLOWSPEC
	mp.Data = []byte{0x05, 0x01, 0x18, 192, 0, 2} // 1 rule: dst 192.0.2.0/24

	require.True(t, m.Update.HasReach())
	mp.Value = attrs.NewMPFlowspec(mp) // interpreted, no rules
	require.False(t, m.Update.HasReach())
	mp.Value = nil

	m.Update.Withdraw()
	require.NoError(t, m.Marshal(caps.Caps{}))

	un := m.Update.UnreachMP()
	require.NotNil(t, un)
	require.Equal(t, afi.AS_IPV4_FLOWSPEC, un.AS)
	require.Equal(t, []byte{0x05, 0x01, 0x18, 192, 0, 2}, un.Data)
}

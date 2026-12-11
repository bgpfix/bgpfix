// NB: excluded from -race: Pipe.Stop() closes the inputs under active writers.
//go:build !race

package speaker

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/bgpfix/bgpfix/afi"
	"github.com/bgpfix/bgpfix/caps"
	"github.com/bgpfix/bgpfix/meta"
	"github.com/bgpfix/bgpfix/msg"
	"github.com/bgpfix/bgpfix/pipe"
)

func peerOpen(asn uint32, hold uint16, id string) *msg.Msg {
	m := msg.NewMsg().Switch(msg.OPEN)
	m.Open.Caps.Init()
	m.Open.SetASN(asn)
	m.Open.HoldTime = hold
	m.Open.Identifier = netip.MustParseAddr(id)
	m.Marshal(caps.Caps{})
	return m
}

func ka() *msg.Msg {
	m := msg.NewMsg()
	m.Type = msg.KEEPALIVE
	m.Data = []byte{}
	return m
}

func drain(l *pipe.Line) {
	for m := range l.Out {
		_ = m
	}
}

func setup(t *testing.T, hold int) (*pipe.Pipe, *Speaker) {
	p := pipe.NewPipe(context.Background())
	p.Options.Logger = nil
	p.Options.StopTimeout = 100 * time.Millisecond
	spk := NewSpeaker(context.Background())
	spk.Options.Logger = nil
	spk.Options.LocalHoldTime = hold
	if err := spk.Attach(p, meta.DIR_R); err != nil { // up = p.R (to peer), down = p.L (from peer)
		t.Fatal(err)
	}
	return p, spk
}

// a peer that sends OPEN but no KEEPALIVE is dropped after its hold time
func TestOpenConfirmTimeout(t *testing.T) {
	p, _ := setup(t, 3)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go drain(p.L)
	go drain(p.R)
	p.L.WriteMsg(peerOpen(65001, 3, "1.1.1.1"))

	select {
	case <-p.Ctx.Done():
		t.Logf("ok: session torn down: %v", context.Cause(p.Ctx))
	case <-time.After(10 * time.Second):
		t.Errorf("peer sent OPEN (hold=3s) and then nothing; session still alive after 10s (no OpenConfirm hold timer)")
	}
	p.Stop()
}

// Options.RemoteId is enforced
func TestRemoteId(t *testing.T) {
	p, spk := setup(t, 90)
	spk.Options.RemoteId = netip.MustParseAddr("192.0.2.1")
	var est = make(chan struct{}, 1)
	p.Options.OnEstablished(func(ev *pipe.Event) bool { est <- struct{}{}; return false })
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go drain(p.L)
	go drain(p.R)
	p.L.WriteMsg(peerOpen(65001, 90, "203.0.113.66"))
	time.Sleep(50 * time.Millisecond)
	p.L.WriteMsg(ka())
	select {
	case <-est:
		t.Errorf("session ESTABLISHED with peer id 203.0.113.66 despite Options.RemoteId=192.0.2.1")
	case <-p.Ctx.Done():
		t.Logf("ok: rejected: %v", context.Cause(p.Ctx))
	case <-time.After(3 * time.Second):
		t.Errorf("not rejected")
	}
	p.Stop()
}

// Options.RemoteId of 0.0.0.0 accepts any identifier
func TestRemoteIdAny(t *testing.T) {
	p, spk := setup(t, 90)
	spk.Options.RemoteId = netip.IPv4Unspecified()
	var est = make(chan struct{}, 1)
	p.Options.OnEstablished(func(ev *pipe.Event) bool { est <- struct{}{}; return false })
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go drain(p.L)
	go drain(p.R)
	p.L.WriteMsg(peerOpen(65001, 90, "203.0.113.66"))
	time.Sleep(50 * time.Millisecond)
	p.L.WriteMsg(ka())
	select {
	case <-est:
	case <-p.Ctx.Done():
		t.Errorf("rejected: %v", context.Cause(p.Ctx))
	case <-time.After(3 * time.Second):
		t.Errorf("not established")
	}
	p.Stop()
}

// regression: sendOpen must not mutate shared CAP_MP / CAP_AS4 pointers in p.Caps
func TestSendOpenDoesNotMutatePipeCaps(t *testing.T) {
	p, spk := setup(t, 90)
	mp := caps.NewMP(caps.CAP_MP).(*caps.MP)
	mp.Add(afi.AFI_IPV4, afi.SAFI_UNICAST)
	p.Caps.Set(caps.CAP_MP, mp)
	as4 := caps.NewAS4(caps.CAP_AS4).(*caps.AS4)
	as4.ASN = 65500
	p.Caps.Set(caps.CAP_AS4, as4)
	spk.Options.LocalASN = 65000
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	go drain(p.L)
	go drain(p.R)

	spk.sendOpen(nil)

	if len(mp.Proto) != 1 || !mp.Has(afi.AFI_IPV4, afi.SAFI_UNICAST) {
		t.Fatalf("p.Caps CAP_MP was mutated in place: %v", mp.Proto)
	}
	if as4.ASN != 65500 {
		t.Fatalf("p.Caps CAP_AS4 was mutated in place: got %d, want 65500", as4.ASN)
	}
}

// a nil capability in LocalCaps stays blocked
func TestSendOpenBlockedCaps(t *testing.T) {
	p, spk := setup(t, 90)
	spk.Options.LocalCaps.Set(caps.CAP_AS4, nil)
	spk.Options.LocalCaps.Set(caps.CAP_MP, nil)
	got := make(chan *msg.Msg, 1)
	p.Options.OnMsg(func(m *msg.Msg) bool {
		got <- m
		return false
	}, 0, msg.OPEN)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	go drain(p.L)
	go drain(p.R)

	spk.sendOpen(nil)

	select {
	case m := <-got:
		if m.Open.Caps.Has(caps.CAP_AS4) || m.Open.Caps.Has(caps.CAP_MP) {
			t.Fatalf("blocked capabilities sent: %s", m.Open.Caps.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no OPEN")
	}
}

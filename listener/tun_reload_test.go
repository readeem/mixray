package listener

import (
	"net/netip"
	"slices"
	"testing"

	C "github.com/readeem/mixray/constant"
	LC "github.com/readeem/mixray/listener/config"
)

type fakeTunListener struct {
	conf    LC.Tun
	reloads int
	closed  bool
}

func (f *fakeTunListener) Address() string { return "fake-tun" }
func (f *fakeTunListener) Config() LC.Tun  { return f.conf }
func (f *fakeTunListener) OnReload()       { f.reloads++ }
func (f *fakeTunListener) Close() error    { f.closed = true; return nil }

func TestReCreateTunIgnoresHostIPv6DriftButAppliesExplicitChangesAndRestart(t *testing.T) {
	origNew := newTunListener
	origVerify := verifyIP6
	t.Cleanup(func() {
		Cleanup()
		newTunListener = origNew
		verifyIP6 = origVerify
	})
	Cleanup()

	var created []*fakeTunListener
	newTunListener = func(conf LC.Tun, _ C.Tunnel) (tunListener, error) {
		f := &fakeTunListener{conf: conf}
		created = append(created, f)
		return f, nil
	}

	hostHasIPv6 := false
	verifyIP6 = func() bool { return hostHasIPv6 }

	defaultIPv6 := []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
	baseConf := LC.Tun{
		Enable:       true,
		Device:       "utun",
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: slices.Clone(defaultIPv6),
		MTU:          1500,
	}

	// Start while host lacks IPv6: TUN should start without inet6-address.
	ReCreateTun(baseConf, nil)
	if len(created) != 1 {
		t.Fatalf("created %d TUN listeners, want 1", len(created))
	}
	if len(created[0].conf.Inet6Address) != 0 {
		t.Fatalf("initial TUN started with Inet6Address = %v, want empty when host lacks IPv6", created[0].conf.Inet6Address)
	}
	if got := GetTunConf().Inet6Address; len(got) != 0 {
		t.Fatalf("GetTunConf().Inet6Address = %v, want empty", got)
	}

	// Host gains IPv6: live reload with identical config must not recreate TUN.
	hostHasIPv6 = true
	ReCreateTun(baseConf, nil)
	if len(created) != 1 || created[0].closed {
		t.Fatalf("live reload after host gained IPv6 recreated TUN (created=%d, closed=%v)", len(created), created[0].closed)
	}
	if created[0].reloads != 1 {
		t.Fatalf("OnReload calls = %d, want 1", created[0].reloads)
	}

	// Stop then start: re-evaluates host IPv6 and enables inet6-address.
	stopped := baseConf
	stopped.Enable = false
	ReCreateTun(stopped, nil)
	if !created[0].closed {
		t.Fatal("disabling TUN did not close existing listener")
	}

	ReCreateTun(baseConf, nil)
	if len(created) != 2 {
		t.Fatalf("re-enabling TUN created %d listeners, want 2", len(created))
	}
	if !slices.Equal(created[1].conf.Inet6Address, defaultIPv6) {
		t.Fatalf("restarted TUN Inet6Address = %v, want %v", created[1].conf.Inet6Address, defaultIPv6)
	}

	// Host loses IPv6 while TUN is running: live reload must not recreate TUN.
	hostHasIPv6 = false
	ReCreateTun(baseConf, nil)
	if len(created) != 2 || created[1].closed {
		t.Fatalf("live reload after host lost IPv6 recreated TUN (created=%d, closed=%v)", len(created), created[1].closed)
	}
	if created[1].reloads != 1 {
		t.Fatalf("OnReload calls after IPv6 loss = %d, want 1", created[1].reloads)
	}

	// Explicit TUN setting change must recreate TUN.
	hostHasIPv6 = true
	changedMTU := baseConf
	changedMTU.MTU = 1400
	ReCreateTun(changedMTU, nil)
	if len(created) != 3 || !created[1].closed {
		t.Fatalf("explicit MTU change did not recreate TUN (created=%d, prevClosed=%v)", len(created), created[1].closed)
	}

	// Explicit inet6-address removal (e.g. ipv6: false) must recreate TUN.
	noIPv6 := changedMTU
	noIPv6.Inet6Address = nil
	ReCreateTun(noIPv6, nil)
	if len(created) != 4 || !created[2].closed {
		t.Fatalf("explicit inet6-address removal did not recreate TUN (created=%d, prevClosed=%v)", len(created), created[2].closed)
	}
	if len(created[3].conf.Inet6Address) != 0 {
		t.Fatalf("TUN after explicit inet6-address removal has %v", created[3].conf.Inet6Address)
	}

	// Cleanup resets state so a subsequent start creates a new listener.
	Cleanup()
	if !created[3].closed {
		t.Fatal("Cleanup did not close active TUN listener")
	}
	ReCreateTun(noIPv6, nil)
	if len(created) != 5 {
		t.Fatalf("ReCreateTun after Cleanup created %d listeners, want 5", len(created))
	}
}

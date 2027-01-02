package sing_tun

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/adapter/xray"
	C "github.com/readeem/mixray/constant"
	P "github.com/readeem/mixray/constant/provider"
)

type stubTunnel struct {
	C.Tunnel
	proxies   map[string]C.Proxy
	providers map[string]P.ProxyProvider
}

func (t *stubTunnel) Proxies() map[string]C.Proxy {
	return t.proxies
}

func (t *stubTunnel) Providers() map[string]P.ProxyProvider {
	return t.providers
}

type stubProxyProvider struct {
	P.ProxyProvider
	proxies []C.Proxy
}

func (p *stubProxyProvider) Proxies() []C.Proxy {
	return p.proxies
}

type resetProbeAdapter struct {
	*outbound.Base
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
	exited  chan struct{}
}

var _ outbound.ConnectionResetter = (*resetProbeAdapter)(nil)

func newResetProbeAdapter(name string, blocking bool) *resetProbeAdapter {
	a := &resetProbeAdapter{
		Base:    outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Direct}),
		entered: make(chan struct{}, 4),
		exited:  make(chan struct{}, 4),
	}
	if blocking {
		a.release = make(chan struct{})
	}
	return a
}

func (a *resetProbeAdapter) ResetConnection() {
	a.calls.Add(1)
	a.entered <- struct{}{}
	if a.release != nil {
		<-a.release
	}
	a.exited <- struct{}{}
}

func TestResetProxyConnectionsDeduplicatesSharedXrayBatchAcrossProxiesAndProviders(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	previousEngine := xray.Engine()
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() { xray.SetEngine(previousEngine) })

	port := listener.Addr().(*net.TCPAddr).Port
	makeProxy := func(name string) (C.Proxy, map[string]any) {
		mapping := map[string]any{
			"name":   name,
			"type":   "vless",
			"server": "127.0.0.1",
			"port":   port,
			"uuid":   "92d696db-0166-464e-91bb-b65f72b3d665",
		}
		proxy, err := adapter.ParseProxy(mapping)
		if err != nil {
			t.Fatal(err)
		}
		return proxy, mapping
	}

	proxyA, mappingA := makeProxy("shared-a")
	proxyB, mappingB := makeProxy("shared-b")
	providerOnly, mappingProvider := makeProxy("provider-only")

	// proxyA and proxyB share one *outboundBatch; providerOnly lives in its own batch.
	xray.PrepareBatches(false)([]xray.ParsedProxy{
		{Proxy: proxyA, Mapping: mappingA},
		{Proxy: proxyB, Mapping: mappingB},
	})
	xray.PrepareBatches(false)([]xray.ParsedProxy{
		{Proxy: providerOnly, Mapping: mappingProvider},
	})
	t.Cleanup(func() {
		xray.RetireProxy(proxyA)
		xray.RetireProxy(proxyB)
		xray.RetireProxy(providerOnly)
		proxyA.Close()
		proxyB.Close()
		providerOnly.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := proxyA.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	firstPeer := <-accepted
	defer firstPeer.Close()

	providerConn, err := providerOnly.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer providerConn.Close()
	providerPeer := <-accepted
	defer providerPeer.Close()

	tun := &stubTunnel{
		proxies: map[string]C.Proxy{
			"shared-a": proxyA,
		},
		providers: map[string]P.ProxyProvider{
			"p1": &stubProxyProvider{proxies: []C.Proxy{proxyA, proxyB, providerOnly}},
		},
	}

	resetProxyConnections(tun)

	for _, tc := range []struct {
		name string
		conn C.Conn
	}{
		{"shared batch conn", first},
		{"provider-only batch conn", providerConn},
	} {
		_ = tc.conn.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := tc.conn.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s remained open after resetProxyConnections: %v", tc.name, err)
		}
	}

	reconnectedShared, err := proxyB.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext on provider proxy sharing reset batch: %v", err)
	}
	defer reconnectedShared.Close()
	peer := <-accepted
	defer peer.Close()

	reconnectedProvider, err := providerOnly.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext on provider-only proxy after reset: %v", err)
	}
	defer reconnectedProvider.Close()
	peer2 := <-accepted
	defer peer2.Close()
}

func TestResetProxyConnectionsDeduplicatesAdaptersAcrossProxiesAndProviders(t *testing.T) {
	shared := newResetProbeAdapter("shared", true)
	providerOnly := newResetProbeAdapter("provider-only", false)
	t.Cleanup(func() {
		close(shared.release)
		select {
		case <-shared.exited:
		case <-time.After(2 * time.Second):
			t.Error("shared adapter ResetConnection did not exit after release")
		}
	})

	proxy1 := adapter.NewProxy(shared)
	proxy2 := adapter.NewProxy(shared)
	providerProxy := adapter.NewProxy(providerOnly)

	tun := &stubTunnel{
		proxies: map[string]C.Proxy{
			"a": proxy1,
			"b": proxy2,
		},
		providers: map[string]P.ProxyProvider{
			"p1": &stubProxyProvider{proxies: []C.Proxy{proxy1, adapter.NewProxy(shared)}},
			"p2": &stubProxyProvider{proxies: []C.Proxy{proxy2, providerProxy}},
		},
	}

	resetProxyConnections(tun)

	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	for _, ch := range []<-chan struct{}{shared.entered, providerOnly.entered, providerOnly.exited} {
		select {
		case <-ch:
		case <-timeout.C:
			t.Fatal("timed out waiting for adapter ResetConnection")
		}
	}

	if got := shared.calls.Load(); got != 1 {
		t.Fatalf("shared adapter ResetConnection called %d times, want 1", got)
	}
	if got := providerOnly.calls.Load(); got != 1 {
		t.Fatalf("provider-only adapter ResetConnection called %d times, want 1", got)
	}
}

func TestResetProxyConnectionsDoesNotBlockOnStalledAdapter(t *testing.T) {
	stalled := newResetProbeAdapter("stalled", true)
	fast := newResetProbeAdapter("fast", false)
	t.Cleanup(func() {
		close(stalled.release)
		select {
		case <-stalled.exited:
		case <-time.After(2 * time.Second):
			t.Error("stalled adapter ResetConnection did not exit after release")
		}
	})

	tun := &stubTunnel{
		proxies: map[string]C.Proxy{
			"stalled": adapter.NewProxy(stalled),
			"fast":    adapter.NewProxy(fast),
		},
		providers: map[string]P.ProxyProvider{
			"p1": &stubProxyProvider{proxies: []C.Proxy{adapter.NewProxy(stalled)}},
		},
	}

	returned := make(chan struct{})
	go func() {
		resetProxyConnections(tun)
		close(returned)
	}()

	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	select {
	case <-returned:
	case <-timeout.C:
		t.Fatal("resetProxyConnections blocked on stalled adapter")
	}

	for _, ch := range []<-chan struct{}{stalled.entered, fast.entered, fast.exited} {
		select {
		case <-ch:
		case <-timeout.C:
			t.Fatal("timed out waiting for async adapter resets")
		}
	}

	if got := stalled.calls.Load(); got != 1 {
		t.Fatalf("stalled adapter ResetConnection called %d times, want 1", got)
	}
	if got := fast.calls.Load(); got != 1 {
		t.Fatalf("fast adapter ResetConnection called %d times, want 1", got)
	}
}

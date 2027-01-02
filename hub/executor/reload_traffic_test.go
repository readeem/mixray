package executor_test

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/readeem/mixray/adapter/xray"
	C "github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/hub/executor"
	"github.com/readeem/mixray/tunnel"
)

type testUDPPacket struct {
	payload []byte
	local   net.Addr
	reply   chan []byte
	dropped atomic.Bool
}

func (p *testUDPPacket) Data() []byte { return p.payload }

func (p *testUDPPacket) WriteBack(b []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), b...)
	select {
	case p.reply <- cp:
	default:
	}
	return len(b), nil
}

func (p *testUDPPacket) Drop() { p.dropped.Store(true) }

func (p *testUDPPacket) LocalAddr() net.Addr { return p.local }

func startEchoServers(t *testing.T) (netip.AddrPort, netip.AddrPort) {
	t.Helper()

	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpLn.Close() })
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpConn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(buf[:n], addr)
		}
	}()

	return tcpLn.Addr().(*net.TCPAddr).AddrPort(), udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func roundTripTCP(t *testing.T, dst netip.AddrPort, payload string) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	meta := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.TUN,
		SrcIP:   netip.MustParseAddr("198.18.0.1"),
		SrcPort: 40000,
		DstIP:   dst.Addr(),
		DstPort: dst.Port(),
	}
	go tunnel.Tunnel.HandleTCPConn(server, meta)

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write([]byte(payload)); err != nil {
		t.Fatalf("TCP write failed: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("TCP read failed: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("TCP echo = %q, want %q", string(buf), payload)
	}
	client.Close()
}

func roundTripUDP(t *testing.T, srcPort uint16, dst netip.AddrPort, payload string) {
	t.Helper()
	reply := make(chan []byte, 1)
	src := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), srcPort)
	pkt := &testUDPPacket{
		payload: []byte(payload),
		local:   net.UDPAddrFromAddrPort(src),
		reply:   reply,
	}
	meta := &C.Metadata{
		NetWork: C.UDP,
		Type:    C.TUN,
		SrcIP:   src.Addr(),
		SrcPort: src.Port(),
		DstIP:   dst.Addr(),
		DstPort: dst.Port(),
	}
	tunnel.Tunnel.HandleUDPPacket(pkt, meta)

	select {
	case got := <-reply:
		if string(got) != payload {
			t.Fatalf("UDP echo = %q, want %q", string(got), payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("UDP packet timed out (dropped=%v)", pkt.dropped.Load())
	}
}

func TestLiveReloadDoesNotSuspendActiveTraffic(t *testing.T) {
	home := t.TempDir()
	originalHome := C.Path.HomeDir()
	originalEngine := xray.Engine()
	C.SetHomeDir(home)
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() {
		executor.Shutdown()
		C.SetHomeDir(originalHome)
		xray.SetEngine(originalEngine)
	})

	tcpDst, udpDst := startEchoServers(t)

	// Cold start.
	initialCfg, err := executor.ParseWithBytes([]byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(initialCfg, true)
	if got := tunnel.Status(); got != tunnel.Running {
		t.Fatalf("status after initial ApplyConfig = %v, want running", got)
	}

	// Establish an active UDP session before reload.
	const existingUDPSrcPort = 41001
	roundTripUDP(t, existingUDPSrcPort, udpDst, "before-reload")

	// Start a slow HTTP proxy provider so we can observe ApplyConfig mid-reload.
	providerEntered := make(chan struct{})
	releaseProvider := make(chan struct{})
	var enterOnce sync.Once
	providerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enterOnce.Do(func() { close(providerEntered) })
		<-releaseProvider
		_, _ = io.WriteString(w, "proxies:\n  - {name: P1, type: direct}\n")
	}))
	t.Cleanup(func() {
		select {
		case <-releaseProvider:
		default:
			close(releaseProvider)
		}
		providerSrv.Close()
	})

	reloadYAML := fmt.Sprintf(`mode: rule
proxy-providers:
  slow:
    type: http
    url: %s
    path: ./slow.yaml
rules:
  - MATCH,DIRECT
`, providerSrv.URL)
	reloadCfg, err := executor.ParseWithBytes([]byte(reloadYAML))
	if err != nil {
		t.Fatal(err)
	}

	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		executor.ApplyConfig(reloadCfg, false)
	}()

	select {
	case <-providerEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reload to enter loadProvider")
	}

	// While live reload is in progress (blocked in loadProvider), traffic must remain live.
	if got := tunnel.Status(); got != tunnel.Running {
		t.Fatalf("tunnel status during live reload = %v, want running", got)
	}
	roundTripTCP(t, tcpDst, "during-reload-tcp")
	roundTripUDP(t, existingUDPSrcPort, udpDst, "during-reload-existing-udp")
	roundTripUDP(t, existingUDPSrcPort+1, udpDst, "during-reload-new-udp")

	close(releaseProvider)
	select {
	case <-reloadDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reload to finish")
	}
}

func TestColdStartUsesInnerLoadingBeforeRunning(t *testing.T) {
	home := t.TempDir()
	originalHome := C.Path.HomeDir()
	originalEngine := xray.Engine()
	C.SetHomeDir(home)
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() {
		executor.Shutdown()
		C.SetHomeDir(originalHome)
		xray.SetEngine(originalEngine)
	})

	// Ensure cold-start suspended state.
	executor.Shutdown()
	tunnel.OnSuspend()

	providerEntered := make(chan struct{})
	releaseProvider := make(chan struct{})
	var enterOnce sync.Once
	providerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enterOnce.Do(func() { close(providerEntered) })
		<-releaseProvider
		_, _ = io.WriteString(w, "proxies:\n  - {name: P1, type: direct}\n")
	}))
	t.Cleanup(func() {
		select {
		case <-releaseProvider:
		default:
			close(releaseProvider)
		}
		providerSrv.Close()
	})

	coldYAML := fmt.Sprintf(`mode: rule
proxy-providers:
  slow:
    type: http
    url: %s
    path: ./cold.yaml
rules:
  - MATCH,DIRECT
`, providerSrv.URL)
	coldCfg, err := executor.ParseWithBytes([]byte(coldYAML))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		executor.ApplyConfig(coldCfg, true)
	}()

	select {
	case <-providerEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cold start loadProvider")
	}
	if got := tunnel.Status(); got != tunnel.Inner {
		t.Fatalf("tunnel status during cold-start loadProvider = %v, want inner", got)
	}

	close(releaseProvider)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cold start ApplyConfig")
	}
	if got := tunnel.Status(); got != tunnel.Running {
		t.Fatalf("tunnel status after cold start = %v, want running", got)
	}
}

func TestLiveReloadConcurrentTrafficNeverDrops(t *testing.T) {
	home := t.TempDir()
	originalHome := C.Path.HomeDir()
	originalEngine := xray.Engine()
	C.SetHomeDir(home)
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() {
		executor.Shutdown()
		C.SetHomeDir(originalHome)
		xray.SetEngine(originalEngine)
	})

	tcpDst, udpDst := startEchoServers(t)

	cfgA, err := executor.ParseWithBytes([]byte("mode: rule\nipv6: false\nhosts:\n  a.example: 127.0.0.1\nrules:\n  - DOMAIN,a.example,DIRECT\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := executor.ParseWithBytes([]byte("mode: direct\nipv6: true\nsniffer:\n  enable: true\n  sniff:\n    TLS:\n      ports: [443]\nhosts:\n  b.example: 127.0.0.1\nrules:\n  - DOMAIN,b.example,DIRECT\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatal(err)
	}

	executor.ApplyConfig(cfgA, true)
	const existingUDPSrcPort = 42001
	roundTripUDP(t, existingUDPSrcPort, udpDst, "warmup")

	stop := make(chan struct{})
	errCh := make(chan error, 8)
	var wg sync.WaitGroup

	// Continuous TCP worker
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			client, server := net.Pipe()
			meta := &C.Metadata{
				NetWork: C.TCP,
				Type:    C.TUN,
				SrcIP:   netip.MustParseAddr("198.18.0.1"),
				SrcPort: uint16(43000 + (i % 1000)),
				DstIP:   tcpDst.Addr(),
				DstPort: tcpDst.Port(),
			}
			go tunnel.Tunnel.HandleTCPConn(server, meta)

			msg := fmt.Sprintf("tcp-%d", i)
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := client.Write([]byte(msg)); err != nil {
				client.Close()
				server.Close()
				errCh <- fmt.Errorf("tcp write %d: %w", i, err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(client, buf); err != nil {
				client.Close()
				server.Close()
				errCh <- fmt.Errorf("tcp read %d: %w", i, err)
				return
			}
			client.Close()
			if string(buf) != msg {
				errCh <- fmt.Errorf("tcp echo %d = %q, want %q", i, string(buf), msg)
				return
			}
		}
	})

	// Continuous UDP worker on existing NAT session
	wg.Go(func() {
		src := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), existingUDPSrcPort)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			msg := fmt.Sprintf("udp-%d", i)
			reply := make(chan []byte, 1)
			pkt := &testUDPPacket{
				payload: []byte(msg),
				local:   net.UDPAddrFromAddrPort(src),
				reply:   reply,
			}
			meta := &C.Metadata{
				NetWork: C.UDP,
				Type:    C.TUN,
				SrcIP:   src.Addr(),
				SrcPort: src.Port(),
				DstIP:   udpDst.Addr(),
				DstPort: udpDst.Port(),
			}
			tunnel.Tunnel.HandleUDPPacket(pkt, meta)
			select {
			case got := <-reply:
				if string(got) != msg {
					errCh <- fmt.Errorf("udp echo %d = %q, want %q", i, string(got), msg)
					return
				}
			case <-time.After(3 * time.Second):
				errCh <- fmt.Errorf("udp packet %d timed out (dropped=%v)", i, pkt.dropped.Load())
				return
			}
		}
	})

	for i := range 6 {
		if i%2 == 0 {
			executor.ApplyConfig(cfgB, false)
		} else {
			executor.ApplyConfig(cfgA, false)
		}
	}

	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestLiveReloadKeepsRuleSetActiveWhileLoadingNewRuleProvider(t *testing.T) {
	home := t.TempDir()
	originalHome := C.Path.HomeDir()
	originalEngine := xray.Engine()
	C.SetHomeDir(home)
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() {
		executor.Shutdown()
		C.SetHomeDir(originalHome)
		xray.SetEngine(originalEngine)
	})

	var (
		mu              sync.Mutex
		body            = "payload:\n  - '+.blocked.example'\n"
		providerEntered chan struct{}
		releaseProvider chan struct{}
	)
	ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		entered, release := providerEntered, releaseProvider
		mu.Unlock()
		if entered != nil {
			select {
			case <-entered:
			default:
				close(entered)
			}
			<-release
		}
		mu.Lock()
		resp := body
		mu.Unlock()
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(ruleSrv.Close)

	cfgYAML := fmt.Sprintf(`mode: rule
rule-providers:
  blocked:
    type: http
    behavior: domain
    url: %s
    path: ./blocked.yaml
rules:
  - RULE-SET,blocked,REJECT
  - MATCH,DIRECT
`, ruleSrv.URL)

	initialCfg, err := executor.ParseWithBytes([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(initialCfg, true)

	resolve := func(host string) string {
		t.Helper()
		meta := &C.Metadata{NetWork: C.TCP, Type: C.TUN, Host: host, DstPort: 443}
		proxy, _, err := tunnel.ResolveTCPRoute(meta)
		if err != nil {
			t.Fatalf("ResolveTCPRoute(%q): %v", host, err)
		}
		return proxy.Name()
	}

	if got := resolve("blocked.example"); got != "REJECT" {
		t.Fatalf("initial route for blocked.example = %q, want REJECT", got)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	mu.Lock()
	body = "payload:\n  - '+.blocked.example'\n  - '+.new-blocked.example'\n"
	providerEntered = entered
	releaseProvider = release
	mu.Unlock()
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	// Force a fresh fetch by pointing the reloaded rule-provider to a new cache path.
	reloadYAML := fmt.Sprintf(`mode: rule
rule-providers:
  blocked:
    type: http
    behavior: domain
    url: %s
    path: ./blocked-v2.yaml
rules:
  - RULE-SET,blocked,REJECT
  - MATCH,DIRECT
`, ruleSrv.URL)
	reloadCfg, err := executor.ParseWithBytes([]byte(reloadYAML))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		executor.ApplyConfig(reloadCfg, false)
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rule provider fetch")
	}

	// While the new rule provider is still fetching, old RULE-SET must still match.
	if got := resolve("blocked.example"); got != "REJECT" {
		t.Fatalf("route for blocked.example during live reload = %q, want REJECT", got)
	}

	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reload to finish")
	}

	if got := resolve("blocked.example"); got != "REJECT" {
		t.Fatalf("route for blocked.example after reload = %q, want REJECT", got)
	}
	if got := resolve("new-blocked.example"); got != "REJECT" {
		t.Fatalf("route for new-blocked.example after reload = %q, want REJECT", got)
	}
}

func TestLiveReloadFetchesRuleProviderThroughNewlyAddedProxy(t *testing.T) {
	home := t.TempDir()
	originalHome := C.Path.HomeDir()
	originalEngine := xray.Engine()
	C.SetHomeDir(home)
	xray.SetEngine(C.EngineXray)
	t.Cleanup(func() {
		executor.Shutdown()
		C.SetHomeDir(originalHome)
		xray.SetEngine(originalEngine)
	})

	initialCfg, err := executor.ParseWithBytes([]byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(initialCfg, true)

	// Start a local HTTP CONNECT proxy that serves the rule-provider payload.
	var viaNewProxy atomic.Bool
	proxyLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxyLn.Close() })
	go func() {
		for {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				viaNewProxy.Store(true)
				buf := make([]byte, 1024)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				if _, err := c.Read(buf); err != nil {
					return
				}
				const payload = "payload:\n  - '+.via-new-proxy.example'\n"
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(payload), payload)
			}(conn)
		}
	}()
	proxyAddr := proxyLn.Addr().(*net.TCPAddr)

	reloadYAML := fmt.Sprintf(`mode: rule
proxies:
  - {name: NewHTTPProxy, type: http, server: 127.0.0.1, port: %d}
rule-providers:
  fetched:
    type: http
    behavior: domain
    url: http://rules.invalid/list.yaml
    path: ./via-new-proxy.yaml
    proxy: NewHTTPProxy
rules:
  - RULE-SET,fetched,REJECT
  - MATCH,DIRECT
`, proxyAddr.Port)
	reloadCfg, err := executor.ParseWithBytes([]byte(reloadYAML))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(reloadCfg, false)

	if !viaNewProxy.Load() {
		t.Fatal("live reload did not fetch rule-provider through newly added proxy")
	}
	meta := &C.Metadata{NetWork: C.TCP, Type: C.TUN, Host: "via-new-proxy.example", DstPort: 443}
	got, _, err := tunnel.ResolveTCPRoute(meta)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name() != "REJECT" {
		t.Fatalf("route for via-new-proxy.example = %q, want REJECT", got.Name())
	}
}

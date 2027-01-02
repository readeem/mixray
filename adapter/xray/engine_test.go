package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/common/convert"
	"github.com/readeem/mixray/component/ca"
	C "github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/tunnel"
)

func TestBatchPreservesTLSFromShareLinksWithMihomoRoots(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	setDefaultTrust(t)
	restoreEngine(t, C.EngineXray)

	cert, roots := testCertificate(t)
	const id = "92d696db-0166-464e-91bb-b65f72b3d665"
	link := "vless://" + id + "@" + listener.Addr().String() + "?security=tls&sni=proxy.test&alpn=http%2F1.1#VLESS"
	configs, err := convert.ConvertsV2Ray([]byte(link))
	if err != nil || len(configs) != 1 {
		t.Fatalf("convert share link: %d configs, %v", len(configs), err)
	}
	mapping := configs[0]
	mapping["tls"] = 1
	proxy := prepareProxy(t, mapping, prepareBatches(false, func() *x509.CertPool { return roots }))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	hello := make(chan *tls.ClientHelloInfo, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		server := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
			GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				hello <- info
				return nil, nil
			},
		})
		result <- server.HandshakeContext(ctx)
	}()
	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		cancel()
		listener.Close()
		<-result
		t.Fatal(err)
	}
	defer conn.Close()
	info := <-hello
	if err := <-result; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if info.ServerName != "proxy.test" || !slices.Contains(info.SupportedProtos, "http/1.1") {
		t.Fatalf("ClientHello SNI = %q, ALPN = %v", info.ServerName, info.SupportedProtos)
	}
}

func TestBatchKeepsUnrecognizedVlessSNIOnMihomo(t *testing.T) {
	setDefaultTrust(t)
	mapping := map[string]any{
		"name": "VLESS", "type": "vless", "server": "127.0.0.1", "port": 443,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665", "tls": true, "sni": "ignored.test",
	}
	proxy, err := adapter.ParseProxy(mapping)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	parsed := proxy.(*adapter.Proxy)
	native := parsed.ProxyAdapter
	PrepareBatches(false)([]ParsedProxy{{Proxy: proxy, Mapping: mapping}})
	if parsed.ProxyAdapter != native {
		t.Fatal("Xray took over a VLESS proxy with an unrecognized TLS name")
	}
}

func TestBatchKeepsWebSocketEarlyDataOnMihomo(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	restoreEngine(t, C.EngineXray)
	mapping := map[string]any{
		"name": "early data", "type": "vless", "server": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665", "network": "ws",
		"ws-opts": map[string]any{"max-early-data": "2048"},
	}
	proxy := prepareProxy(t, mapping, PrepareBatches(false))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatalf("early data handshake did not wait for a first write: %v", err)
	}
	conn.Close()
}

func TestEngineSwitchUsesMihomoWithoutStartingXray(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	restoreEngine(t, C.EngineMihomo)

	mapping := map[string]any{
		"name": "plain", "type": "vless", "server": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	proxy := prepareProxy(t, mapping, PrepareBatches(false))
	bo, ok := proxy.(*adapter.Proxy).ProxyAdapter.(*batchedOutbound)
	if !ok {
		t.Fatal("proxy was not wrapped in a batchedOutbound")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if bo.batch.Load().engine != nil {
		t.Fatal("mihomo engine mode started an Xray instance")
	}
}

func TestStartReturnsStartupError(t *testing.T) {
	restoreEngine(t, C.EngineXray)
	want := errors.New("boom")
	original := newOutbounds
	newOutbounds = func([]ProxySpec, Network, *x509.CertPool) (*Outbounds, error) {
		return nil, want
	}
	t.Cleanup(func() { newOutbounds = original })

	mapping := map[string]any{
		"name": "plain", "type": "vless", "server": "127.0.0.1", "port": 443,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	proxy := prepareProxy(t, mapping, PrepareBatches(false))
	if err := Start(map[string]C.Proxy{"plain": proxy}); !errors.Is(err, want) {
		t.Fatalf("Start() = %v, want %v", err, want)
	}
}

func TestStopClosesAndAllowsRestart(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	restoreEngine(t, C.EngineXray)

	mapping := map[string]any{
		"name": "plain", "type": "vless", "server": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	proxy := prepareProxy(t, mapping, PrepareBatches(false))
	proxies := map[string]C.Proxy{"plain": proxy}
	if err := Start(proxies); err != nil {
		t.Fatal(err)
	}
	bo := proxy.(*adapter.Proxy).ProxyAdapter.(*batchedOutbound)
	if bo.batch.Load().engine == nil {
		t.Fatal("Start did not initialize the Xray engine")
	}
	Stop(proxies)
	if bo.batch.Load().engine != nil {
		t.Fatal("Stop did not close the Xray engine")
	}
	if err := Start(proxies); err != nil {
		t.Fatalf("Start after Stop: %v", err)
	}
	if bo.batch.Load().engine == nil {
		t.Fatal("Start after Stop did not reinitialize the Xray engine")
	}
}

func TestResetClosesActiveEngineAndReconnects(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	restoreEngine(t, C.EngineXray)

	port := listener.Addr().(*net.TCPAddr).Port
	mappingA := map[string]any{
		"name": "plain-a", "type": "vless", "server": "127.0.0.1", "port": port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	mappingB := map[string]any{
		"name": "plain-b", "type": "vless", "server": "127.0.0.1", "port": port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	proxyA, err := adapter.ParseProxy(mappingA)
	if err != nil {
		t.Fatal(err)
	}
	proxyB, err := adapter.ParseProxy(mappingB)
	if err != nil {
		t.Fatal(err)
	}
	PrepareBatches(false)([]ParsedProxy{
		{Proxy: proxyA, Mapping: mappingA},
		{Proxy: proxyB, Mapping: mappingB},
	})
	t.Cleanup(func() {
		RetireProxy(proxyA)
		RetireProxy(proxyB)
		proxyA.Close()
		proxyB.Close()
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

	Reset(map[string]C.Proxy{"plain-a": proxyA, "plain-b": proxyB}, nil)

	first.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := first.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection remained open after Reset: %v", err)
	}

	second, err := proxyB.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext after Reset: %v", err)
	}
	defer second.Close()
	secondPeer := <-accepted
	defer secondPeer.Close()
}

type recordingEntry struct {
	*outbound.Base
	dialed chan string
}

func (r *recordingEntry) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	r.dialed <- metadata.RemoteAddress()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, r), nil
}

func TestBatchDialerProxyUsesNativeXray(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	restoreEngine(t, C.EngineXray)
	entry := &recordingEntry{
		Base:   outbound.NewBase(outbound.BaseOption{Name: "entry", Type: C.Direct}),
		dialed: make(chan string, 1),
	}
	prev := tunnel.Proxies()
	tunnel.UpdateProxies(map[string]C.Proxy{"entry": adapter.NewProxy(entry)}, nil)
	t.Cleanup(func() { tunnel.UpdateProxies(prev, nil) })

	port := listener.Addr().(*net.TCPAddr).Port
	mapping := map[string]any{
		"name": "chained", "type": "vless", "server": "127.0.0.1", "port": port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665", "dialer-proxy": "entry",
	}
	proxy := prepareProxy(t, mapping, PrepareBatches(false))
	if batchOf(proxy) == nil {
		t.Fatal("Xray did not accept a proxy with dialer-proxy")
	}
	if err := Start(map[string]C.Proxy{"chained": proxy}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	conn.Close()
	select {
	case got := <-entry.dialed:
		if want := listener.Addr().String(); got != want {
			t.Fatalf("entry dialed %q, want %q", got, want)
		}
	case <-ctx.Done():
		t.Fatal("entry proxy was not dialed")
	}
}

func TestAdoptRefCountsPreventPrematureRetireAndCloseReplacedBatch(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	restoreEngine(t, C.EngineXray)

	port := listener.Addr().(*net.TCPAddr).Port
	mapping := map[string]any{
		"name": "keep", "type": "vless", "server": "127.0.0.1", "port": port,
		"uuid": "92d696db-0166-464e-91bb-b65f72b3d665",
	}
	oldProxy := prepareProxy(t, mapping, PrepareBatches(false))
	newProxy := prepareProxy(t, mapping, PrepareBatches(false))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Both oldProxy and newProxy have started engines (e.g. background health-check on newProxy).
	oldConn, err := oldProxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer oldConn.Close()
	oldPeer := <-accepted
	defer oldPeer.Close()

	newConn, err := newProxy.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer newConn.Close()
	newPeer := <-accepted
	defer newPeer.Close()

	AdoptSlice([]C.Proxy{oldProxy}, []C.Proxy{newProxy})

	// The replaced batch started on newProxy must be closed immediately on adoption.
	_ = newPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := newPeer.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("replaced batch connection remained open after adoption: %v", err)
	}

	// Retiring oldProxy must decrement refcount without closing the adopted batch.
	RetireProxy(oldProxy)
	_ = oldPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := oldPeer.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("retiring oldProxy closed adopted batch: %v", err)
	}
	_ = oldPeer.SetReadDeadline(time.Time{})

	// Retiring newProxy drops the final reference and closes the adopted batch.
	RetireProxy(newProxy)
	_ = oldPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := oldPeer.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("retiring final owner did not close batch: %v", err)
	}
}

func prepareProxy(t *testing.T, mapping map[string]any, prepare PrepareProxies) C.Proxy {
	t.Helper()
	proxy, err := adapter.ParseProxy(mapping)
	if err != nil {
		t.Fatal(err)
	}
	prepare([]ParsedProxy{{Proxy: proxy, Mapping: mapping}})
	t.Cleanup(func() {
		RetireProxy(proxy)
		proxy.Close()
	})
	return proxy
}

func setDefaultTrust(t *testing.T) {
	t.Helper()
	system, embedded := ca.DisableSystemCa, ca.DisableEmbedCa
	ca.DisableSystemCa, ca.DisableEmbedCa = false, false
	t.Cleanup(func() { ca.DisableSystemCa, ca.DisableEmbedCa = system, embedded })
}

func restoreEngine(t *testing.T, engine C.Engine) {
	t.Helper()
	previous := Engine()
	SetEngine(engine)
	t.Cleanup(func() { SetEngine(previous) })
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"proxy.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}, roots
}

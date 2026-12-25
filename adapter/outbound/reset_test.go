package outbound_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/readeem/mixray/adapter/inbound"
	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/component/ca"
	C "github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/log"
	"github.com/readeem/mixray/transport/anytls/padding"
	"github.com/readeem/mixray/transport/anytls/session"
	"github.com/readeem/mixray/transport/gun"
	"github.com/readeem/mixray/transport/hysteria/core"
	"github.com/readeem/mixray/transport/mekya"
	"github.com/readeem/mixray/transport/mkcp"
	"github.com/readeem/mixray/transport/shadowquic"
	"github.com/readeem/mixray/transport/socks5"
	"github.com/readeem/mixray/transport/trusttunnel"
	"github.com/readeem/mixray/transport/tuic"
	"github.com/readeem/mixray/transport/xhttp"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/http"
	jlsquic "github.com/metacubex/jls-quic-go"
	jlstls "github.com/metacubex/jls-tls"
	"github.com/metacubex/mipstack"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-mux"
	"github.com/metacubex/sing-vmess"
	"github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
	wgconn "github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/metacubex/wireguard-go/tun"
)

const testUUID = "92d696db-0166-464e-91bb-b65f72b3d665"

type testCertBundle struct {
	tlsCert tls.Certificate
	jlsCert jlstls.Certificate
	pemCert string
}

func newTestCertBundle(t *testing.T) testCertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost", "proxy.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return testCertBundle{
		tlsCert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		jlsCert: jlstls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pemCert: string(pemBytes),
	}
}

type trackingConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackingConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

type trackingPacketConn struct {
	net.PacketConn
	onClose func()
	once    sync.Once
}

func (c *trackingPacketConn) Close() error {
	c.once.Do(c.onClose)
	return c.PacketConn.Close()
}

type countingDialer struct {
	tcpDials      atomic.Int32
	udpDials      atomic.Int32
	packetListens atomic.Int32
	firstClosed   chan struct{}
	firstOnce     sync.Once
}

var _ C.Dialer = (*countingDialer)(nil)

func newCountingDialer() *countingDialer {
	return &countingDialer{firstClosed: make(chan struct{})}
}

func (d *countingDialer) markFirstClosed() {
	d.firstOnce.Do(func() { close(d.firstClosed) })
}

func (d *countingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	var n int32
	if len(network) >= 3 && network[:3] == "udp" {
		n = d.udpDials.Add(1)
	} else {
		n = d.tcpDials.Add(1)
	}
	if n == 1 {
		return &trackingConn{Conn: conn, onClose: d.markFirstClosed}, nil
	}
	return conn, nil
}

func (d *countingDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	if address == "" {
		address = "127.0.0.1:0"
	}
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	if d.packetListens.Add(1) == 1 {
		return &trackingPacketConn{PacketConn: pc, onClose: d.markFirstClosed}, nil
	}
	return pc, nil
}

func echoConn(c net.Conn) {
	defer c.Close()
	_, _ = io.Copy(c, c)
}

func assertEcho(t *testing.T, ctx context.Context, conn net.Conn, msg string) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("Write(%q): %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull(%q): %v", msg, err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", string(buf), msg)
	}
}

func assertConnClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection remained open after ResetConnection: %v", err)
	}
}

func testTargetMeta() *C.Metadata {
	return &C.Metadata{
		NetWork: C.TCP,
		DstIP:   netip.MustParseAddr("192.0.2.1"),
		DstPort: 8080,
	}
}

type singEchoHandler struct{}

func (singEchoHandler) NewConnection(_ context.Context, conn net.Conn, _ metadata.Metadata) error {
	echoConn(conn)
	return nil
}

func (singEchoHandler) NewPacketConnection(_ context.Context, conn network.PacketConn, _ metadata.Metadata) error {
	_ = conn.Close()
	return nil
}

func (singEchoHandler) NewError(_ context.Context, _ error) {}

func vlessEchoHandler(conn net.Conn) {
	defer conn.Close()
	var head [18]byte // version(1) + uuid(16) + addonsLen(1)
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	if head[17] > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(head[17])); err != nil {
			return
		}
	}
	var cmdPortAtyp [4]byte // cmd(1) + port(2) + atyp(1)
	if _, err := io.ReadFull(conn, cmdPortAtyp[:]); err != nil {
		return
	}
	switch cmdPortAtyp[3] {
	case 1: // IPv4
		if _, err := io.CopyN(io.Discard, conn, 4); err != nil {
			return
		}
	case 2: // Domain
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, conn, int64(l[0])); err != nil {
			return
		}
	case 3: // IPv6
		if _, err := io.CopyN(io.Discard, conn, 16); err != nil {
			return
		}
	default:
		return
	}
	if _, err := conn.Write([]byte{0, 0}); err != nil {
		return
	}
	_, _ = io.Copy(conn, conn)
}

func trojanEchoHandler(conn net.Conn) {
	defer conn.Close()
	var prefix [59]byte // hexPassword(56) + CRLF(2) + cmd(1)
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return
	}
	var buf [socks5.MaxAddrLen]byte
	if _, err := socks5.ReadAddr(conn, buf[:]); err != nil {
		return
	}
	var crlf [2]byte
	if _, err := io.ReadFull(conn, crlf[:]); err != nil {
		return
	}
	_, _ = io.Copy(conn, conn)
}

func startH2TLSServer(t *testing.T, cert tls.Certificate, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   handler,
		Protocols: protocols,
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	})
	return ln.Addr().String()
}

type loopbackProxyAdapter struct {
	*outbound.Base
	targetAddr string
	dials      atomic.Int32
	resets     atomic.Int32
}

var _ outbound.ConnectionResetter = (*loopbackProxyAdapter)(nil)

func (a *loopbackProxyAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	a.dials.Add(1)
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", a.targetAddr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, a), nil
}

func (a *loopbackProxyAdapter) ResetConnection() {
	a.resets.Add(1)
}

func TestSingMuxResetConnectionAndReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	svc, err := mux.NewService(mux.ServiceOptions{
		NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx },
		Logger:           log.SingLogger,
		Handler:          singEchoHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = svc.NewConnection(context.Background(), conn, metadata.Metadata{})
			}(c)
		}
	}()

	inner := &loopbackProxyAdapter{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "inner", Type: C.Direct}),
		targetAddr: ln.Addr().String(),
	}
	muxAdapter, err := outbound.NewSingMux(outbound.SingMuxOption{
		Enabled:        true,
		Protocol:       "h2mux",
		MaxConnections: 1,
	}, inner)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := outbound.NewAutoCloseProxyAdapter(muxAdapter)
	t.Cleanup(func() { _ = wrapped.Close() })

	resetter, ok := wrapped.(outbound.ConnectionResetter)
	if !ok {
		t.Fatal("SingMux wrapped in autoCloseProxyAdapter does not implement ConnectionResetter")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := wrapped.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "mux-before")
	if got := inner.dials.Load(); got != 1 {
		t.Fatalf("underlying dials before reset = %d, want 1", got)
	}

	resetter.ResetConnection()

	if got := inner.resets.Load(); got != 1 {
		t.Fatalf("wrapped adapter ResetConnection calls = %d, want 1", got)
	}
	assertConnClosed(t, first)

	second, err := wrapped.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "mux-after")
	if got := inner.dials.Load(); got < 2 {
		t.Fatalf("underlying dials after reset = %d, want >= 2", got)
	}
}

func TestTuicResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.FromString(testUUID))
	srv, err := tuic.NewServer(&tuic.ServerOption{
		HandleTcpFn: func(conn net.Conn, _ socks5.Addr, _ ...inbound.Addition) error {
			go echoConn(conn)
			return nil
		},
		TlsConfig: &tls.Config{
			Certificates: []tls.Certificate{bundle.tlsCert},
			NextProtos:   []string{"h3"},
		},
		QuicConfig: &quic.Config{
			EnableDatagrams: true,
		},
		Users:                 map[[16]byte]string{id: "secret"},
		AuthenticationTimeout: 5 * time.Second,
		MaxUdpRelayPacketSize: 1200,
	}, pc)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})

	dialer := newCountingDialer()
	proxy, err := outbound.NewTuic(outbound.TuicOption{
		DialerForAPI:   dialer,
		Name:           "tuic-test",
		Server:         "127.0.0.1",
		Port:           pc.LocalAddr().(*net.UDPAddr).Port,
		UUID:           testUUID,
		Password:       "secret",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "tuic-before")

	proxy.ResetConnection()
	assertConnClosed(t, first)

	second, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "tuic-after")
	if got := dialer.packetListens.Load(); got < 2 {
		t.Fatalf("TUIC packet listens after reset = %d, want >= 2", got)
	}
}

func TestHysteriaV1ResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{bundle.tlsCert},
		NextProtos:   []string{outbound.DefaultALPN},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			qConn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(qc *quic.Conn) {
				defer qc.CloseWithError(0, "")
				ctrl, err := qc.AcceptStream(context.Background())
				if err != nil {
					return
				}
				hello, err := core.ReadClientHello(ctrl)
				if err != nil {
					return
				}
				if err := core.WriteServerHello(ctrl, core.ServerHello{
					OK:      true,
					SendBPS: hello.RecvBPS,
					RecvBPS: hello.SendBPS,
				}); err != nil {
					return
				}
				for {
					stream, err := qc.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func(s *quic.Stream) {
						defer s.Close()
						if _, err := core.ReadClientRequest(s); err != nil {
							return
						}
						if err := core.WriteServerResponse(s, core.ServerResponse{OK: true}); err != nil {
							return
						}
						_, _ = io.Copy(s, s)
					}(stream)
				}
			}(qConn)
		}
	}()

	dialer := newCountingDialer()
	proxy, err := outbound.NewHysteria(outbound.HysteriaOption{
		DialerForAPI:   dialer,
		Name:           "hysteria1-test",
		Server:         "127.0.0.1",
		Port:           ln.Addr().(*net.UDPAddr).Port,
		Up:             "10 Mbps",
		Down:           "10 Mbps",
		AuthString:     "auth-secret",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "hy1-before")

	proxy.ResetConnection()
	assertConnClosed(t, first)

	second, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "hy1-after")
	if got := dialer.packetListens.Load(); got < 2 {
		t.Fatalf("Hysteria v1 packet listens after reset = %d, want >= 2", got)
	}
}

func TestShadowQuicResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)
	if err := ca.AddCertificate(bundle.pemCert); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := shadowquic.NewServer(&shadowquic.ServerOption{
		HandleTcpFn: func(conn net.Conn, _ socks5.Addr, _ ...inbound.Addition) error {
			go echoConn(conn)
			return nil
		},
		TLSConfig: &jlstls.Config{
			Certificates: []jlstls.Certificate{bundle.jlsCert},
			NextProtos:   []string{"h3"},
			MinVersion:   jlstls.VersionTLS13,
			JLSConfig: &jlstls.JLSConfig{
				Enable: true,
				Users: []jlstls.JLSUser{{
					Username: "user",
					Password: "pass",
				}},
				ServerName: "proxy.test",
			},
		},
		QUICConfig: &jlsquic.Config{
			Versions:        shadowquic.DefaultQUICVersions(),
			EnableDatagrams: true,
		},
	}, pc)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})

	dialer := newCountingDialer()
	proxy, err := outbound.NewShadowQuic(outbound.ShadowQuicOption{
		DialerForAPI: dialer,
		Name:         "shadowquic-test",
		Server:       "127.0.0.1",
		Port:         pc.LocalAddr().(*net.UDPAddr).Port,
		Username:     "user",
		Password:     "pass",
		SNI:          "proxy.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "sq-before")

	proxy.ResetConnection()
	assertConnClosed(t, first)

	second, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "sq-after")
	if got := dialer.packetListens.Load(); got < 2 {
		t.Fatalf("ShadowQuic packet listens after reset = %d, want >= 2", got)
	}
}

func TestAnyTLSResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{bundle.tlsCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var padFactory atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var preamble [34]byte // sha256(32) + paddingLen(2)
				if _, err := io.ReadFull(conn, preamble[:]); err != nil {
					return
				}
				padLen := binary.BigEndian.Uint16(preamble[32:34])
				if padLen > 0 {
					if _, err := io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
						return
					}
				}
				sess := session.NewServerSession(conn, func(stream *session.Stream) {
					if _, err := metadata.SocksaddrSerializer.ReadAddrPort(stream); err != nil {
						_ = stream.Close()
						return
					}
					echoConn(stream)
				}, &padFactory)
				sess.Run()
			}(c)
		}
	}()

	dialer := newCountingDialer()
	proxy, err := outbound.NewAnyTLS(outbound.AnyTLSOption{
		DialerForAPI:   dialer,
		Name:           "anytls-test",
		Server:         "127.0.0.1",
		Port:           ln.Addr().(*net.TCPAddr).Port,
		Password:       "anytls-pass",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Open two concurrent streams so session 1 parks in idleSession while
	// session 2 stays active when ResetConnection runs.
	idleStream, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	assertEcho(t, ctx, idleStream, "anytls-idle")

	activeStream, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		_ = idleStream.Close()
		t.Fatal(err)
	}
	defer activeStream.Close()
	assertEcho(t, ctx, activeStream, "anytls-active")

	if got := dialer.tcpDials.Load(); got != 2 {
		_ = idleStream.Close()
		t.Fatalf("AnyTLS TCP dials with two concurrent streams = %d, want 2", got)
	}
	_ = idleStream.Close()

	proxy.ResetConnection()
	assertConnClosed(t, activeStream)
	select {
	case <-dialer.firstClosed:
	case <-ctx.Done():
		t.Fatal("AnyTLS idle pooled TCP connection was not closed by ResetConnection")
	}

	reconnected, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer reconnected.Close()
	assertEcho(t, ctx, reconnected, "anytls-after")
	if got := dialer.tcpDials.Load(); got < 3 {
		t.Fatalf("AnyTLS TCP dials after reset = %d, want >= 3", got)
	}
}

type gatedFirstDialer struct {
	countingDialer
	dialStarted chan struct{}
	release     chan struct{}
	honorCtx    bool
}

func (d *gatedFirstDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.tcpDials.Load() == 0 {
		if d.honorCtx {
			d.tcpDials.Add(1)
			close(d.dialStarted)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-d.release:
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, address)
		}
		conn, err := d.countingDialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		close(d.dialStarted)
		<-d.release
		return conn, nil
	}
	return d.countingDialer.DialContext(ctx, network, address)
}

func TestAnyTLSResetRejectsStaleInFlightDial(t *testing.T) {
	bundle := newTestCertBundle(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{bundle.tlsCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var padFactory atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var preamble [34]byte
				if _, err := io.ReadFull(conn, preamble[:]); err != nil {
					return
				}
				padLen := binary.BigEndian.Uint16(preamble[32:34])
				if padLen > 0 {
					if _, err := io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
						return
					}
				}
				sess := session.NewServerSession(conn, func(stream *session.Stream) {
					if _, err := metadata.SocksaddrSerializer.ReadAddrPort(stream); err != nil {
						_ = stream.Close()
						return
					}
					echoConn(stream)
				}, &padFactory)
				sess.Run()
			}(c)
		}
	}()

	for _, tc := range []struct {
		name     string
		honorCtx bool
	}{
		{name: "late_socket_after_reset", honorCtx: false},
		{name: "cancels_inflight_dial", honorCtx: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &gatedFirstDialer{
				countingDialer: *newCountingDialer(),
				dialStarted:    make(chan struct{}),
				release:        make(chan struct{}),
				honorCtx:       tc.honorCtx,
			}
			proxy, err := outbound.NewAnyTLS(outbound.AnyTLSOption{
				DialerForAPI:   dialer,
				Name:           "anytls-inflight-" + tc.name,
				Server:         "127.0.0.1",
				Port:           ln.Addr().(*net.TCPAddr).Port,
				Password:       "anytls-pass",
				SkipCertVerify: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = proxy.Close() })

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			type dialResult struct {
				conn C.Conn
				err  error
			}
			firstDone := make(chan dialResult, 1)
			go func() {
				conn, err := proxy.DialContext(ctx, testTargetMeta())
				firstDone <- dialResult{conn: conn, err: err}
			}()

			select {
			case <-dialer.dialStarted:
			case <-ctx.Done():
				t.Fatal("first dial did not start")
			}

			proxy.ResetConnection()
			if !tc.honorCtx {
				close(dialer.release)
			}

			select {
			case res := <-firstDone:
				if res.err == nil {
					_ = res.conn.Close()
					t.Fatal("pre-reset dial succeeded after ResetConnection")
				}
			case <-ctx.Done():
				if tc.honorCtx {
					close(dialer.release)
				}
				t.Fatal("pre-reset dial did not return after ResetConnection")
			}

			if !tc.honorCtx {
				select {
				case <-dialer.firstClosed:
				case <-ctx.Done():
					t.Fatal("late pre-reset socket was not closed")
				}
			}

			fresh, err := proxy.DialContext(ctx, testTargetMeta())
			if err != nil {
				t.Fatalf("DialContext after reset: %v", err)
			}
			defer fresh.Close()
			assertEcho(t, ctx, fresh, "anytls-fresh")
			if got := dialer.tcpDials.Load(); got < 2 {
				t.Fatalf("AnyTLS TCP dials after reset = %d, want >= 2", got)
			}
		})
	}
}

func TestTrustTunnelResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)

	for _, useQuic := range []bool{false, true} {
		name := "h2"
		if useQuic {
			name = "quic"
		}
		t.Run(name, func(t *testing.T) {
			svc := trusttunnel.NewService(trusttunnel.ServiceOptions{
				Ctx:     t.Context(),
				Logger:  log.SingLogger,
				Handler: singEchoHandler{},
			})
			svc.UpdateUsers(map[string]string{"user": "pass"})

			var port int
			var tcpLn net.Listener
			var udpPC net.PacketConn
			var err error
			if useQuic {
				udpPC, err = net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = udpPC.LocalAddr().(*net.UDPAddr).Port
			} else {
				tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = tcpLn.Addr().(*net.TCPAddr).Port
			}
			if err := svc.Start(tcpLn, udpPC, &tls.Config{
				Certificates: []tls.Certificate{bundle.tlsCert},
				NextProtos:   []string{"h2", "h3"},
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = svc.Close() })

			dialer := newCountingDialer()
			proxy, err := outbound.NewTrustTunnel(outbound.TrustTunnelOption{
				DialerForAPI:   dialer,
				Name:           "tt-" + name,
				Server:         "127.0.0.1",
				Port:           port,
				UserName:       "user",
				Password:       "pass",
				Quic:           useQuic,
				SkipCertVerify: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = proxy.Close() })

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			first, err := proxy.DialContext(ctx, testTargetMeta())
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			assertEcho(t, ctx, first, "tt-before")

			proxy.ResetConnection()
			assertConnClosed(t, first)
			select {
			case <-dialer.firstClosed:
			case <-ctx.Done():
				t.Fatalf("TrustTunnel(%s) first transport connection was not closed", name)
			}

			second, err := proxy.DialContext(ctx, testTargetMeta())
			if err != nil {
				t.Fatalf("TrustTunnel(%s) DialContext after ResetConnection: %v", name, err)
			}
			defer second.Close()
			assertEcho(t, ctx, second, "tt-after")

			if useQuic {
				if got := dialer.packetListens.Load(); got < 2 {
					t.Fatalf("TrustTunnel(quic) packet listens after reset = %d, want >= 2", got)
				}
			} else {
				if got := dialer.tcpDials.Load(); got < 2 {
					t.Fatalf("TrustTunnel(h2) TCP dials after reset = %d, want >= 2", got)
				}
			}
		})
	}
}

type mipstackTunDevice struct {
	*mipstack.Stack
	events    chan tun.Event
	closeOnce sync.Once
}

func (d *mipstackTunDevice) File() *os.File           { return nil }
func (d *mipstackTunDevice) Events() <-chan tun.Event { return d.events }
func (d *mipstackTunDevice) Close() error {
	d.closeOnce.Do(func() { close(d.events) })
	return d.Stack.Close()
}

func TestWireGuardResetConnectionAndReconnect(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serverStack, err := mipstack.New(mipstack.Config{
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
		MTU:            1408,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := serverStack.Start(); err != nil {
		t.Fatal(err)
	}
	serverTun := &mipstackTunDevice{
		Stack:  serverStack,
		events: make(chan tun.Event, 1),
	}
	serverBind := wgconn.NewDefaultBind()
	serverDev := device.NewDevice(serverTun, serverBind, device.NewLogger(device.LogLevelSilent, ""), 1)
	t.Cleanup(func() {
		serverDev.Close()
		_ = serverTun.Close()
	})

	serverIpc := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.0.0.2/32\n",
		hex.EncodeToString(serverPriv.Bytes()),
		hex.EncodeToString(clientPriv.PublicKey().Bytes()),
	)
	if err := serverDev.IpcSet(serverIpc); err != nil {
		t.Fatal(err)
	}
	serverTun.events <- tun.EventUp
	if err := serverDev.Up(); err != nil {
		t.Fatal(err)
	}

	ipcGet, err := serverDev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var serverPort int
	for line := range strings.SplitSeq(ipcGet, "\n") {
		if portStr, ok := strings.CutPrefix(line, "listen_port="); ok {
			serverPort, err = strconv.Atoi(portStr)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if serverPort == 0 {
		t.Fatalf("failed to read WireGuard server listen_port from %q", ipcGet)
	}

	echoLn, err := serverStack.ListenTCP(t.Context(), "tcp4", netip.MustParseAddrPort("10.0.0.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go echoConn(c)
		}
	}()

	dialer := newCountingDialer()
	proxy, err := outbound.NewWireGuard(outbound.WireGuardOption{
		DialerForAPI: dialer,
		Server:       "127.0.0.1",
		Port:         serverPort,
		PublicKey:    base64.StdEncoding.EncodeToString(serverPriv.PublicKey().Bytes()),
		Name:         "wg-test",
		Ip:           "10.0.0.2/24",
		PrivateKey:   base64.StdEncoding.EncodeToString(clientPriv.Bytes()),
		Workers:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	wgTarget := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   netip.MustParseAddr("10.0.0.1"),
		DstPort: 8080,
	}

	first, err := proxy.DialContext(ctx, wgTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "wg-before")

	// Drive active outbound sends concurrently with ResetConnection to cover BindUpdate vs Send synchronization.
	stopTraffic := make(chan struct{})
	trafficDone := make(chan struct{})
	go func() {
		defer close(trafficDone)
		payload := []byte("wg-live")
		buf := make([]byte, len(payload))
		for {
			select {
			case <-stopTraffic:
				return
			default:
			}
			_ = first.SetDeadline(time.Now().Add(time.Second))
			if _, err := first.Write(payload); err != nil {
				return
			}
			if _, err := io.ReadFull(first, buf); err != nil {
				return
			}
		}
	}()

	proxy.ResetConnection()
	select {
	case <-dialer.firstClosed:
	case <-ctx.Done():
		t.Fatal("WireGuard first UDP bind socket was not closed by ResetConnection")
	}
	close(stopTraffic)
	_ = first.Close()
	<-trafficDone

	second, err := proxy.DialContext(ctx, wgTarget)
	if err != nil {
		t.Fatalf("WireGuard DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "wg-after")
	if got := dialer.udpDials.Load(); got < 2 {
		t.Fatalf("WireGuard UDP dials after reset = %d, want >= 2", got)
	}
}

func TestVlessResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)

	t.Run("grpc", func(t *testing.T) {
		addr := startH2TLSServer(t, bundle.tlsCert, gun.NewServerHandler(gun.ServerOption{
			ServiceName: "GunService",
			ConnHandler: vlessEchoHandler,
		}))
		_, portStr, _ := net.SplitHostPort(addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		dialer := newCountingDialer()
		proxy, err := outbound.NewVless(outbound.VlessOption{
			DialerForAPI:   dialer,
			Name:           "vless-grpc",
			Server:         "127.0.0.1",
			Port:           port,
			UUID:           testUUID,
			TLS:            true,
			SkipCertVerify: true,
			Network:        "grpc",
			GrpcOpts:       outbound.GrpcOptions{GrpcServiceName: "GunService"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		first, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		assertEcho(t, ctx, first, "vless-grpc-before")

		proxy.ResetConnection()
		assertConnClosed(t, first)
		select {
		case <-dialer.firstClosed:
		case <-ctx.Done():
			t.Fatal("VLESS gRPC first TCP connection was not closed")
		}

		second, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatalf("DialContext after ResetConnection: %v", err)
		}
		defer second.Close()
		assertEcho(t, ctx, second, "vless-grpc-after")
		if got := dialer.tcpDials.Load(); got < 2 {
			t.Fatalf("VLESS gRPC TCP dials after reset = %d, want >= 2", got)
		}
	})

	t.Run("xhttp", func(t *testing.T) {
		handler, err := xhttp.NewServerHandler(xhttp.ServerOption{
			Path:        "/xhttp",
			Mode:        "stream-one",
			ConnHandler: vlessEchoHandler,
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := startH2TLSServer(t, bundle.tlsCert, handler)
		_, portStr, _ := net.SplitHostPort(addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		dialer := newCountingDialer()
		proxy, err := outbound.NewVless(outbound.VlessOption{
			DialerForAPI:   dialer,
			Name:           "vless-xhttp",
			Server:         "127.0.0.1",
			Port:           port,
			UUID:           testUUID,
			TLS:            true,
			SkipCertVerify: true,
			Network:        "xhttp",
			XHTTPOpts: outbound.XHTTPOptions{
				Path: "/xhttp",
				Mode: "stream-one",
				ReuseSettings: &outbound.XHTTPReuseSettings{
					MaxConnections: "1",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		first, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		assertEcho(t, ctx, first, "vless-xhttp-before")

		proxy.ResetConnection()
		assertConnClosed(t, first)
		select {
		case <-dialer.firstClosed:
		case <-ctx.Done():
			t.Fatal("VLESS xhttp first TCP connection was not closed")
		}

		second, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatalf("DialContext after ResetConnection: %v", err)
		}
		defer second.Close()
		assertEcho(t, ctx, second, "vless-xhttp-after")
		if got := dialer.tcpDials.Load(); got < 2 {
			t.Fatalf("VLESS xhttp TCP dials after reset = %d, want >= 2", got)
		}
	})
}

func TestVmessResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)

	newVMessService := func(t *testing.T) *vmess.Service[string] {
		t.Helper()
		svc := vmess.NewService[string](singEchoHandler{})
		if err := svc.UpdateUsers([]string{"u1"}, []string{testUUID}, []int{0}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		return svc
	}

	t.Run("grpc", func(t *testing.T) {
		svc := newVMessService(t)
		addr := startH2TLSServer(t, bundle.tlsCert, gun.NewServerHandler(gun.ServerOption{
			ServiceName: "GunService",
			ConnHandler: func(conn net.Conn) {
				_ = svc.NewConnection(context.Background(), conn, metadata.Metadata{})
			},
		}))
		_, portStr, _ := net.SplitHostPort(addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		dialer := newCountingDialer()
		proxy, err := outbound.NewVmess(outbound.VmessOption{
			DialerForAPI:   dialer,
			Name:           "vmess-grpc",
			Server:         "127.0.0.1",
			Port:           port,
			UUID:           testUUID,
			Cipher:         "auto",
			TLS:            true,
			SkipCertVerify: true,
			Network:        "grpc",
			GrpcOpts:       outbound.GrpcOptions{GrpcServiceName: "GunService"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		first, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		assertEcho(t, ctx, first, "vmess-grpc-before")

		proxy.ResetConnection()
		assertConnClosed(t, first)
		select {
		case <-dialer.firstClosed:
		case <-ctx.Done():
			t.Fatal("VMess gRPC first TCP connection was not closed")
		}

		second, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatalf("DialContext after ResetConnection: %v", err)
		}
		defer second.Close()
		assertEcho(t, ctx, second, "vmess-grpc-after")
		if got := dialer.tcpDials.Load(); got < 2 {
			t.Fatalf("VMess gRPC TCP dials after reset = %d, want >= 2", got)
		}
	})

	t.Run("mekya", func(t *testing.T) {
		svc := newVMessService(t)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			Certificates: []tls.Certificate{bundle.tlsCert},
			NextProtos:   []string{"h2"},
		})
		mekyaCfg := mekya.Config{
			KCP:                            mkcp.Config{TTI: 15},
			URL:                            "https://" + rawLn.Addr().String() + "/mekya",
			H2PoolSize:                     1,
			MaxWriteDelay:                  20,
			MaxRequestSize:                 96000,
			PollingIntervalInitial:         20,
			MaxWriteSize:                   1 << 20,
			MaxWriteDurationMs:             100,
			MaxSimultaneousWriteConnection: 16,
			PacketWritingBuffer:            1024,
		}
		mekyaServer, err := mekya.Listen(t.Context(), tlsLn, mekyaCfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mekyaServer.Close() })

		go func() {
			for {
				c, err := mekyaServer.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					_ = svc.NewConnection(context.Background(), conn, metadata.Metadata{})
				}(c)
			}
		}()

		dialer := newCountingDialer()
		proxy, err := outbound.NewVmess(outbound.VmessOption{
			DialerForAPI:   dialer,
			Name:           "vmess-mekya",
			Server:         "127.0.0.1",
			Port:           rawLn.Addr().(*net.TCPAddr).Port,
			UUID:           testUUID,
			Cipher:         "auto",
			TLS:            true,
			SkipCertVerify: true,
			Network:        "mekya",
			MekyaOpts: outbound.MekyaOptions{
				URL:                            mekyaCfg.URL,
				H2PoolSize:                     1,
				MaxWriteDelay:                  20,
				MaxRequestSize:                 96000,
				PollingIntervalInitial:         20,
				MaxWriteSize:                   1 << 20,
				MaxWriteDurationMs:             100,
				MaxSimultaneousWriteConnection: 16,
				PacketWritingBuffer:            1024,
				KCP:                            outbound.MKCPOptions{TTI: 15},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		first, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, ctx, first, "vmess-mekya-before")
		_ = first.Close()

		proxy.ResetConnection()
		select {
		case <-dialer.firstClosed:
		case <-ctx.Done():
			t.Fatal("VMess mekya first TCP connection was not closed")
		}

		second, err := proxy.DialContext(ctx, testTargetMeta())
		if err != nil {
			t.Fatalf("DialContext after ResetConnection: %v", err)
		}
		defer second.Close()
		assertEcho(t, ctx, second, "vmess-mekya-after")
		if got := dialer.tcpDials.Load(); got < 2 {
			t.Fatalf("VMess mekya TCP dials after reset = %d, want >= 2", got)
		}
	})
}

func TestTrojanResetConnectionAndReconnect(t *testing.T) {
	bundle := newTestCertBundle(t)
	addr := startH2TLSServer(t, bundle.tlsCert, gun.NewServerHandler(gun.ServerOption{
		ServiceName: "GunService",
		ConnHandler: trojanEchoHandler,
	}))
	_, portStr, _ := net.SplitHostPort(addr)
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	dialer := newCountingDialer()
	proxy, err := outbound.NewTrojan(outbound.TrojanOption{
		DialerForAPI:   dialer,
		Name:           "trojan-grpc",
		Server:         "127.0.0.1",
		Port:           port,
		Password:       "trojan-pass",
		SkipCertVerify: true,
		Network:        "grpc",
		GrpcOpts:       outbound.GrpcOptions{GrpcServiceName: "GunService"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	first, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	assertEcho(t, ctx, first, "trojan-grpc-before")

	proxy.ResetConnection()
	assertConnClosed(t, first)
	select {
	case <-dialer.firstClosed:
	case <-ctx.Done():
		t.Fatal("Trojan gRPC first TCP connection was not closed")
	}

	second, err := proxy.DialContext(ctx, testTargetMeta())
	if err != nil {
		t.Fatalf("DialContext after ResetConnection: %v", err)
	}
	defer second.Close()
	assertEcho(t, ctx, second, "trojan-grpc-after")
	if got := dialer.tcpDials.Load(); got < 2 {
		t.Fatalf("Trojan gRPC TCP dials after reset = %d, want >= 2", got)
	}
}

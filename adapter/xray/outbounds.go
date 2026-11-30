package xray

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	xnet "github.com/readeem/mixray/internal/xray-core/common/net"
	xcore "github.com/readeem/mixray/internal/xray-core/core"
	"github.com/readeem/mixray/internal/xray-core/infra/conf"
)

type fields map[string]any

func (f fields) string(key string) string {
	s, _ := f[key].(string)
	return s
}

func (f fields) object(key string) fields {
	m, _ := f[key].(map[string]any)
	return m
}

func (f fields) unsupported(keys ...string) string {
	for _, key := range slices.Sorted(maps.Keys(f)) {
		if !slices.Contains(keys, key) {
			return key
		}
	}
	return ""
}

func raw(v any) *json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	msg := json.RawMessage(data)
	return &msg
}

func tcpDestination(host string, port uint16) xnet.Destination {
	return xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))
}

func buildOutbound(tag, kind string, settings fields, stream *conf.StreamConfig) (*xcore.OutboundHandlerConfig, error) {
	c := conf.OutboundDetourConfig{Tag: tag, Protocol: kind, Settings: raw(settings), StreamSetting: stream}
	return c.Build()
}

type protocolMeta struct {
	tlsNameField string
	tlsRequired  bool
}

var xrayProtocols = map[string]protocolMeta{
	"vless":     {tlsNameField: "servername"},
	"vmess":     {tlsNameField: "servername"},
	"trojan":    {tlsNameField: "sni", tlsRequired: true},
	"hysteria2": {tlsNameField: "sni", tlsRequired: true},
	"ss":        {},
}

func (m protocolMeta) usesNativeTLSName(options map[string]any) bool {
	_, sni := options["sni"]
	_, serverName := options["servername"]
	switch m.tlsNameField {
	case "servername":
		return !sni
	case "sni":
		return !serverName
	default:
		return !sni && !serverName && options["tls"] != true && options["reality-opts"] == nil
	}
}

func (m protocolMeta) usesCertificateAuthorities(options map[string]any) bool {
	if m.tlsNameField == "" {
		return false
	}
	reality, _ := options["reality-opts"].(map[string]any)
	return len(reality) == 0 && (m.tlsRequired || options["tls"] == true)
}

func proxyOutbound(tag, socketKey string, p ProxySpec) (*xcore.OutboundHandlerConfig, bool, string) {
	options := fields(p.Options)
	kind := p.Type
	meta, supported := xrayProtocols[kind]
	if !supported {
		return nil, false, "unsupported protocol"
	}
	server, port := options.string("server"), options["port"]
	n, ok := port.(int)
	if !ok || n < 1 || n > 65535 || !safeHost(server) {
		return nil, false, "unsupported endpoint"
	}

	allowed := []string{"server", "port", "network", "tls", "servername", "sni", "udp", "tfo", "mptcp",
		"ip-version", "alpn", "client-fingerprint", "reality-opts", "ws-opts", "grpc-opts", "xhttp-opts",
		"skip-cert-verify", "dialer-proxy"}
	if skip, set := options["skip-cert-verify"]; set && skip != false {
		return nil, false, "unsupported option skip-cert-verify"
	}
	settings := fields{"address": server, "port": n}
	switch kind {
	case "vless":
		allowed = append(allowed, "uuid", "flow", "encryption", "packet-encoding", "xudp")
		settings["id"], settings["flow"] = options.string("uuid"), options.string("flow")
		encryption := options.string("encryption")
		if encryption == "" {
			encryption = "none"
		}
		settings["encryption"] = encryption
	case "vmess":
		allowed = append(allowed, "uuid", "alterId", "cipher", "packet-encoding", "xudp")
		if alterID, _ := options["alterId"].(int); alterID != 0 {
			return nil, false, "legacy VMess alterId"
		}
		cipher := options.string("cipher")
		if cipher == "" {
			cipher = "auto"
		}
		settings["id"], settings["security"] = options.string("uuid"), cipher
	case "hysteria2":
		out, reason := hysteriaOutbound(tag, socketKey, options, server, n)
		return out, true, reason
	case "trojan":
		allowed = append(allowed, "password")
		settings["password"] = options.string("password")
	case "ss":
		allowed = append(allowed, "cipher", "password")
		kind = "shadowsocks"
		settings["method"], settings["password"] = options.string("cipher"), options.string("password")
	}
	if key := options.unsupported(allowed...); key != "" {
		return nil, false, "unsupported option " + key
	}
	if encoding := options.string("packet-encoding"); encoding != "" && encoding != "xudp" {
		return nil, false, "unsupported packet encoding"
	}
	stream, pooled, reason := proxyStream(options, server, n, socketKey, meta.tlsRequired)
	if reason != "" {
		return nil, false, reason
	}
	out, reason := configuredOutbound(tag, kind, settings, stream)
	return out, pooled, reason
}

func hysteriaOutbound(tag, socketKey string, options fields, server string, port int) (*xcore.OutboundHandlerConfig, string) {
	if key := options.unsupported("server", "port", "password", "sni", "alpn", "skip-cert-verify", "ip-version", "tfo", "mptcp", "obfs", "obfs-password", "dialer-proxy"); key != "" {
		return nil, "unsupported option " + key
	}
	password := options.string("password")
	if password == "" {
		return nil, "missing Hysteria 2 password"
	}
	sni := options.string("sni")
	if sni == "" {
		sni = server
	}
	if !safeHost(sni) {
		return nil, "unsupported TLS server name"
	}
	alpn, _ := options["alpn"].([]any)
	if len(alpn) != 0 && (len(alpn) != 1 || alpn[0] != "h3") {
		return nil, "unsupported Hysteria 2 ALPN"
	}
	network := conf.TransportProtocol("hysteria")
	stream := &conf.StreamConfig{
		Network: &network, Security: "tls",
		TLSSettings:      &conf.TLSConfig{UseSystemCA: true, ServerName: sni, ALPN: &conf.StringList{"h3"}},
		HysteriaSettings: &conf.HysteriaConfig{Version: 2, Auth: password},
		SocketSettings:   &conf.SocketConfig{Interface: socketKey},
	}
	switch options.string("obfs") {
	case "":
		if options.string("obfs-password") != "" {
			return nil, "Hysteria 2 obfuscation password without a method"
		}
	case "salamander":
		if options.string("obfs-password") == "" {
			return nil, "missing Hysteria 2 obfuscation password"
		}
		stream.FinalMask = &conf.FinalMask{Udp: []conf.Mask{
			{Type: "salamander", Settings: raw(fields{"password": options.string("obfs-password")})},
		}}
	default:
		return nil, "unsupported Hysteria 2 obfuscation"
	}
	return configuredOutbound(tag, "hysteria", fields{"version": 2, "address": server, "port": port}, stream)
}

func configuredOutbound(tag, kind string, settings fields, stream *conf.StreamConfig) (*xcore.OutboundHandlerConfig, string) {
	out, err := buildOutbound(tag, kind, settings, stream)
	if err != nil {
		// Native builders can embed credentials in their errors.
		return nil, "Xray rejected its settings"
	}
	return out, ""
}

func safeHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	return isDomain(host)
}

func isDomain(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil || len(host) == 0 || len(host) > 253 {
		return false
	}
	return !strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	})
}

func proxyStream(opts fields, server string, port int, socketKey string, tlsRequired bool) (*conf.StreamConfig, bool, string) {
	stream := &conf.StreamConfig{SocketSettings: &conf.SocketConfig{Interface: socketKey}}
	switch opts.string("ip-version") {
	case "", "dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer":
	default:
		return nil, false, "unsupported IP version preference"
	}

	network := conf.TransportProtocol(opts.string("network"))
	if network == "" {
		network = "tcp"
	}
	var alpn []string
	values, _ := opts["alpn"].([]any)
	for _, value := range values {
		if s, ok := value.(string); ok {
			alpn = append(alpn, s)
		}
	}
	var websocketHost string
	var pooled bool
	stream.Network = &network
	switch network {
	case "tcp", "raw":
	case "ws", "websocket":
		ws := opts.object("ws-opts")
		if key := ws.unsupported("path", "headers", "max-early-data", "early-data-header-name"); key != "" {
			return nil, false, "unsupported WebSocket option " + key
		}
		headers := headerStrings(ws.object("headers"))
		for _, key := range slices.Sorted(maps.Keys(headers)) {
			if strings.EqualFold(key, "Host") {
				if websocketHost != "" && websocketHost != headers[key] {
					return nil, false, "conflicting WebSocket Host headers"
				}
				websocketHost = headers[key]
				delete(headers, key)
			}
		}
		path, err := url.Parse(ws.string("path"))
		if err != nil || path.IsAbs() || path.Host != "" {
			return nil, false, "invalid WebSocket path"
		}
		query := path.Query()
		if n, _ := ws["max-early-data"].(int); n != 0 {
			if header := ws.string("early-data-header-name"); header != "" && !strings.EqualFold(header, "Sec-WebSocket-Protocol") {
				return nil, false, "unsupported WebSocket early-data header"
			}
			query.Set("ed", strconv.Itoa(n))
			path.RawQuery = query.Encode()
		}
		if query.Has("ed") {
			return nil, false, "WebSocket early data defers connection setup"
		}
		stream.WSSettings = &conf.WebSocketConfig{Path: path.String(), Host: websocketHost, Headers: headers}
	case "grpc":
		pooled = true
		grpc := opts.object("grpc-opts")
		if key := grpc.unsupported("grpc-service-name", "grpc-user-agent"); key != "" {
			return nil, false, "unsupported gRPC option " + key
		}
		service := grpc.string("grpc-service-name")
		if service == "" {
			service = "GunService"
		}
		if !strings.HasPrefix(service, "/") {
			service = "/" + service + "/Tun"
		}
		authority := opts.string("servername")
		if tlsRequired {
			authority = opts.string("sni")
			if authority == "" {
				authority = server
			}
		} else if authority == "" {
			authority = net.JoinHostPort(server, strconv.Itoa(port))
		}
		userAgent := grpc.string("grpc-user-agent")
		if userAgent == "" {
			userAgent = "grpc-go/1.36.0"
		}
		stream.GRPCSettings = &conf.GRPCConfig{
			Authority: authority, ServiceName: service, UserAgent: userAgent, LiteralRequestFields: true,
		}
	case "xhttp", "splithttp":
		pooled = true
		xhttp := opts.object("xhttp-opts")
		if key := xhttp.unsupported("path", "host", "mode", "headers", "no-grpc-header", "x-padding-bytes"); key != "" {
			return nil, false, "unsupported XHTTP option " + key
		}
		host := xhttp.string("host")
		if host == "" {
			host = opts.string("servername")
			if host == "" {
				host = server
			}
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
				host = "[" + host + "]"
			}
		}
		if slices.Equal(alpn, []string{"h3"}) && opts["tls"] != true && len(opts.object("reality-opts")) == 0 {
			return nil, false, "XHTTP HTTP/3 requires TLS"
		}
		conf := &conf.SplitHTTPConfig{Path: xhttp.string("path"), Host: host, Mode: xhttp.string("mode"),
			Headers: headerStrings(xhttp.object("headers")), NoGRPCHeader: xhttp["no-grpc-header"] == true,
			H2C: !slices.Equal(alpn, []string{"http/1.1"})}
		if padding := xhttp.string("x-padding-bytes"); padding != "" {
			if err := conf.XPaddingBytes.UnmarshalJSON(*raw(padding)); err != nil ||
				conf.XPaddingBytes.From < 0 || conf.XPaddingBytes.To > 2048 {
				return nil, false, "unsupported XHTTP padding range"
			}
		}
		stream.XHTTPSettings = conf
	default:
		return nil, false, "unsupported transport"
	}

	sni := opts.string("servername")
	if sni == "" && !tlsRequired {
		sni = websocketHost
	}
	if sni == "" {
		sni = opts.string("sni")
	}
	if sni == "" {
		sni = server
	}
	if !safeHost(sni) {
		return nil, false, "unsupported TLS server name"
	}
	fingerprint := opts.string("client-fingerprint")
	if reality := opts.object("reality-opts"); len(reality) != 0 {
		if key := reality.unsupported("public-key", "short-id", "support-x25519mlkem768"); key != "" {
			return nil, false, "unsupported REALITY option " + key
		}
		if reality["support-x25519mlkem768"] == false {
			return nil, false, "REALITY without the hybrid key exchange"
		}
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		stream.Security = "reality"
		stream.REALITYSettings = &conf.REALITYConfig{ServerName: sni, Fingerprint: fingerprint,
			PublicKey: reality.string("public-key"), ShortId: reality.string("short-id")}
	} else if opts["tls"] == true || tlsRequired {
		stream.Security = "tls"
		stream.TLSSettings = &conf.TLSConfig{UseSystemCA: true, ServerName: sni, Fingerprint: fingerprint, ALPN: (*conf.StringList)(&alpn)}
	}
	return stream, pooled, ""
}

func headerStrings(headers fields) map[string]string {
	out := make(map[string]string, len(headers))
	for key := range headers {
		out[key] = headers.string(key)
	}
	return out
}

func proxyTag(index int) string { return fmt.Sprintf("proxy-%d", index) }

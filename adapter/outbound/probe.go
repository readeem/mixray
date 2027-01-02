package outbound

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/readeem/mixray/common/structure"
	C "github.com/readeem/mixray/constant"
	"github.com/samber/lo"
)

type ProbePeer struct {
	Address string
	Packet  bool
}

type ProbeMeta struct {
	Peers          []ProbePeer
	ECHHosts       []string
	Reusable       bool
	UseLiveAdapter bool
}

func (b *Base) ProbeMeta(_ *C.Metadata) ProbeMeta {
	if _, _, err := net.SplitHostPort(b.addr); err != nil {
		return ProbeMeta{}
	}
	return ProbeMeta{Peers: []ProbePeer{{Address: b.addr}}}
}

func (d *Direct) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	return ProbeMeta{Peers: []ProbePeer{{Address: metadata.RemoteAddress()}}, Reusable: true}
}

func (t *Tailscale) ProbeMeta(_ *C.Metadata) ProbeMeta {
	return ProbeMeta{UseLiveAdapter: true}
}

func (e *EasyTier) ProbeMeta(_ *C.Metadata) ProbeMeta {
	return ProbeMeta{UseLiveAdapter: true}
}

func (z *ZeroTier) ProbeMeta(_ *C.Metadata) ProbeMeta {
	return ProbeMeta{UseLiveAdapter: true}
}

func (m *ProbeMeta) addECH(host string) {
	if host != "" && !slices.Contains(m.ECHHosts, host) {
		m.ECHHosts = append(m.ECHHosts, host)
	}
}

func (h *Http) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := h.Base.ProbeMeta(metadata)
	meta.Reusable = true
	return meta
}

func (s *Socks5) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Reusable = true
	return meta
}

func (s *ShadowSocksR) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Reusable = true
	meta.Peers[0].Packet = metadata.NetWork == C.UDP
	return meta
}

func (s *Snell) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Reusable = true
	return meta
}

func (s *ShadowSocks) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Reusable = s.kcptunClient == nil && (s.v2rayOption == nil || !s.v2rayOption.Mux)
	meta.Peers[0].Packet = s.kcptunClient != nil || metadata.NetWork == C.UDP && !s.option.UDPOverTCP
	if (s.v2rayOption != nil && s.v2rayOption.ECHConfig != nil) || (s.gostOption != nil && s.gostOption.ECHConfig != nil) {
		var pluginOpts struct {
			Host    string     `obfs:"host,omitempty"`
			ECHOpts ECHOptions `obfs:"ech-opts,omitempty"`
		}
		decoder := structure.NewDecoder(structure.Option{TagName: "obfs", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
		if err := decoder.Decode(s.option.PluginOpts, &pluginOpts); err == nil {
			meta.addECH(echQueryHost(pluginOpts.ECHOpts, pluginOpts.Host, s.option.Server))
		}
	}
	return meta
}

func (v *Vless) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := v.Base.ProbeMeta(metadata)
	meta.Reusable = isStatelessStream(v.option.Network)
	if v.option.TLS {
		name := v.option.ServerName
		if v.option.Network == "ws" {
			name = v.option.WSOpts.tlsName(name, v.option.Server)
		}
		meta.addECH(echQueryHost(v.option.ECHOpts, name, v.option.Server))
	}
	if v.option.Network == "xhttp" {
		meta.Peers[0].Packet = slices.Equal(v.option.ALPN, []string{"h3"})
		if download := v.option.XHTTPOpts.DownloadSettings; download != nil {
			server, port, tls, alpn, name := v.option.xhttpDownloadEndpoint()
			meta.Peers = append(meta.Peers, ProbePeer{
				Address: net.JoinHostPort(server, strconv.Itoa(port)),
				Packet:  slices.Equal(alpn, []string{"h3"}),
			})
			if tls {
				meta.addECH(echQueryHost(lo.FromPtrOr(download.ECHOpts, v.option.ECHOpts), name, server))
			}
		}
	}
	return meta
}

func (v *Vmess) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := v.Base.ProbeMeta(metadata)
	meta.Reusable = isStatelessStream(v.option.Network)
	if v.option.TLS {
		name := v.option.ServerName
		if v.option.Network == "ws" && v.option.TLSMirrorOpts.PrimaryKey == "" {
			name = v.option.WSOpts.tlsName(name, v.option.Server)
		}
		meta.addECH(echQueryHost(v.option.ECHOpts, name, v.option.Server))
	}
	return meta
}

func (t *Trojan) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := t.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(t.option.ECHOpts, t.option.SNI, t.option.Server))
	meta.Reusable = isStatelessStream(t.option.Network)
	return meta
}

func (h *Hysteria) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := h.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(h.option.ECHOpts, h.option.SNI, h.option.Server))
	meta.Peers[0].Packet = true
	return meta
}

func (h *Hysteria2) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := h.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(h.option.ECHOpts, h.option.SNI, h.option.Server))
	meta.Peers[0].Packet = true
	return meta
}

func (t *Tuic) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := t.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(t.option.ECHOpts, t.option.SNI, t.option.Server))
	meta.Peers[0].Packet = true
	return meta
}

func (a *AnyTLS) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := a.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(a.option.ECHOpts, a.option.SNI, a.option.Server))
	return meta
}

func (t *TrustTunnel) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := t.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(t.option.ECHOpts, t.option.SNI, t.option.Server))
	meta.Peers[0].Packet = t.option.Quic
	return meta
}

func (n *Naive) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := n.Base.ProbeMeta(metadata)
	meta.addECH(echQueryHost(n.option.ECHOpts, n.option.SNI, n.option.Server))
	meta.Peers[0].Packet = strings.EqualFold(n.option.Protocol, "quic")
	return meta
}

func (s *Sudoku) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Peers[0].Packet = s.client != nil && (s.option.UDPMode == "force" || (s.udpQUIC && metadata.NetWork == C.UDP))
	return meta
}

func (w *WireGuard) ProbeMeta(_ *C.Metadata) ProbeMeta {
	if len(w.option.Peers) == 0 {
		return ProbeMeta{Peers: []ProbePeer{{Address: w.addr, Packet: true}}}
	}
	peers := make([]ProbePeer, 0, len(w.option.Peers))
	for _, peer := range w.option.Peers {
		peers = append(peers, ProbePeer{Address: peer.Addr().String(), Packet: true})
	}
	return ProbeMeta{Peers: peers}
}

func (s *ShadowQuic) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.Base.ProbeMeta(metadata)
	meta.Peers[0].Packet = true
	return meta
}

func (m *Masque) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := m.Base.ProbeMeta(metadata)
	meta.Peers[0].Packet = m.h2Transport == nil
	return meta
}

func (m *Mieru) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := m.Base.ProbeMeta(metadata)
	meta.Peers[0].Packet = strings.EqualFold(m.option.Transport, "UDP")
	return meta
}

func (s *SingMux) ProbeMeta(metadata *C.Metadata) ProbeMeta {
	meta := s.ProxyAdapter.ProbeMeta(metadata)
	meta.Reusable = false
	return meta
}

func isStatelessStream(network string) bool {
	switch network {
	case "", "tcp", "ws":
		return true
	default:
		return false
	}
}

func echQueryHost(opts ECHOptions, sni, server string) string {
	if !opts.Enable || opts.Config != "" {
		return ""
	}
	if opts.QueryServerName != "" {
		return opts.QueryServerName
	}
	if sni != "" {
		return sni
	}
	return server
}

package executor

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
	_ "unsafe"

	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/inbound"
	"github.com/readeem/mixray/adapter/outboundgroup"
	"github.com/readeem/mixray/adapter/xray"
	"github.com/readeem/mixray/component/auth"
	"github.com/readeem/mixray/component/ca"
	"github.com/readeem/mixray/component/dialer"
	"github.com/readeem/mixray/component/geodata"
	mihomoHttp "github.com/readeem/mixray/component/http"
	"github.com/readeem/mixray/component/iface"
	"github.com/readeem/mixray/component/keepalive"
	"github.com/readeem/mixray/component/profile"
	"github.com/readeem/mixray/component/profile/cachefile"
	"github.com/readeem/mixray/component/resolver"
	"github.com/readeem/mixray/component/resource"
	"github.com/readeem/mixray/component/sniffer"
	"github.com/readeem/mixray/component/trie"
	"github.com/readeem/mixray/component/updater"
	"github.com/readeem/mixray/config"
	C "github.com/readeem/mixray/constant"
	P "github.com/readeem/mixray/constant/provider"
	"github.com/readeem/mixray/dns"
	"github.com/readeem/mixray/listener"
	authStore "github.com/readeem/mixray/listener/auth"
	LC "github.com/readeem/mixray/listener/config"
	"github.com/readeem/mixray/listener/inner"
	"github.com/readeem/mixray/listener/tproxy"
	"github.com/readeem/mixray/log"
	"github.com/readeem/mixray/ntp/ntp"
	"github.com/readeem/mixray/tunnel"
)

var mux sync.Mutex

func readConfig(path string) ([]byte, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("configuration file %s is empty", path)
	}

	return data, err
}

// Parse config with default config path
func Parse() (*config.Config, error) {
	return ParseWithPath(C.Path.Config())
}

// ParseWithPath parse config with custom config path
func ParseWithPath(path string) (*config.Config, error) {
	buf, err := readConfig(path)
	if err != nil {
		return nil, err
	}

	return ParseWithBytes(buf)
}

// ParseWithBytes config with buffer
func ParseWithBytes(buf []byte) (*config.Config, error) {
	return config.Parse(buf)
}

// ApplyConfig dispatch configure to all parts without ExternalController
func ApplyConfig(cfg *config.Config, force bool) {
	mux.Lock()
	defer mux.Unlock()
	log.SetLevel(cfg.General.LogLevel)

	liveReload := tunnel.Status() == tunnel.Running
	if !liveReload {
		tunnel.OnSuspend()
	}

	for _, err := range ca.ReplaceCertificates(cfg.TLS.CustomTrustCert) {
		log.Warnln("%s", err.Error())
	}

	updateExperimental(cfg.Experimental)
	updateUsers(cfg.Users)
	updateHosts(cfg.Hosts)
	if liveReload {
		updateGeneralSettings(cfg.General, true)
		updateDNS(cfg.DNS, cfg.General.IPv6)
		updateNTP(cfg.NTP) // initialize NTP after DNS because an NTP server may be a hostname.
		updateListeners(cfg.General, cfg.Listeners, force)
		updateTun(cfg.General) // tun should not care "force"
		updateIPTables(cfg)
		updateTunnels(cfg.Tunnels)

		oldProxies := tunnel.Proxies()
		if cfg.General.Engine == C.EngineXray {
			xray.AdoptBatches(oldProxies, nil, cfg.Proxies, nil)
		} else {
			xray.SetEngine(cfg.General.Engine)
		}
		tunnel.SetLoadingProxies(cfg.Proxies)
		defer tunnel.SetLoadingProxies(nil)
		initInnerTcp()
		loadProvider(cfg.Providers)
		updateProfile(cfg)
		loadProvider(cfg.RuleProviders)
		updateRouting(cfg)
	} else {
		updateRouting(cfg)
		updateGeneral(cfg.General, true)
		updateDNS(cfg.DNS, cfg.General.IPv6)
		updateNTP(cfg.NTP) // initialize NTP after DNS because an NTP server may be a hostname.
		updateListeners(cfg.General, cfg.Listeners, force)
		updateTun(cfg.General) // tun should not care "force"
		updateIPTables(cfg)
		updateTunnels(cfg.Tunnels)

		tunnel.OnInnerLoading()
		initInnerTcp()
		loadProvider(cfg.Providers)
		updateProfile(cfg)
		loadProvider(cfg.RuleProviders)
	}
	runtime.GC()
	tunnel.OnRunning()
	updateUpdater(cfg)

	resolver.ResetConnection()
}

func initInnerTcp() {
	inner.New(tunnel.Tunnel)
}

func GetGeneral() *config.General {
	ports := listener.GetPorts()
	var authenticator []string
	if auth := authStore.Default.Authenticator(); auth != nil {
		authenticator = auth.Users()
	}

	general := &config.General{
		Inbound: config.Inbound{
			Port:              ports.Port,
			SocksPort:         ports.SocksPort,
			RedirPort:         ports.RedirPort,
			TProxyPort:        ports.TProxyPort,
			MixedPort:         ports.MixedPort,
			Tun:               listener.GetTunConf(),
			TuicServer:        listener.GetTuicConf(),
			ShadowSocksConfig: ports.ShadowSocksConfig,
			VmessConfig:       ports.VmessConfig,
			Authentication:    authenticator,
			SkipAuthPrefixes:  inbound.SkipAuthPrefixes(),
			LanAllowedIPs:     inbound.AllowedIPs(),
			LanDisAllowedIPs:  inbound.DisAllowedIPs(),
			AllowLan:          listener.AllowLan(),
			BindAddress:       listener.BindAddress(),
			InboundTfo:        inbound.Tfo(),
			InboundMPTCP:      inbound.MPTCP(),
		},
		Mode:         tunnel.Mode(),
		Engine:       xray.Engine(),
		UnifiedDelay: adapter.UnifiedDelay.Load(),
		LogLevel:     log.Level(),
		IPv6:         !resolver.DisableIPv6(),
		Interface:    dialer.DefaultInterface.Load(),
		RoutingMark:  int(dialer.DefaultRoutingMark.Load()),
		GeoXUrl: config.GeoXUrl{
			GeoIp:   geodata.GeoIpUrl(),
			Mmdb:    geodata.MmdbUrl(),
			ASN:     geodata.ASNUrl(),
			GeoSite: geodata.GeoSiteUrl(),
		},
		GeoAutoUpdate:     updater.GeoAutoUpdate(),
		GeoUpdateInterval: updater.GeoUpdateInterval(),
		GeodataMode:       geodata.GeodataMode(),
		GeodataLoader:     geodata.LoaderName(),
		GeositeMatcher:    geodata.SiteMatcherName(),
		TCPConcurrent:     dialer.GetTcpConcurrent(),
		FindProcessMode:   tunnel.FindProcessMode(),
		Sniffing:          tunnel.IsSniffing(),
		GlobalUA:          mihomoHttp.UA(),
		ETagSupport:       resource.ETag(),
		KeepAliveInterval: int(keepalive.KeepAliveInterval() / time.Second),
		KeepAliveIdle:     int(keepalive.KeepAliveIdle() / time.Second),
		DisableKeepAlive:  keepalive.DisableKeepAlive(),
	}

	return general
}

func updateListeners(general *config.General, listeners map[string]C.InboundListener, force bool) {
	listener.PatchInboundListeners(listeners, tunnel.Tunnel, true)
	if !force {
		return
	}

	allowLan := general.AllowLan
	listener.SetAllowLan(allowLan)
	inbound.SetSkipAuthPrefixes(general.SkipAuthPrefixes)
	inbound.SetAllowedIPs(general.LanAllowedIPs)
	inbound.SetDisAllowedIPs(general.LanDisAllowedIPs)

	bindAddress := general.BindAddress
	listener.SetBindAddress(bindAddress)
	listener.ReCreateHTTP(general.Port, tunnel.Tunnel)
	listener.ReCreateSocks(general.SocksPort, tunnel.Tunnel)
	listener.ReCreateRedir(general.RedirPort, tunnel.Tunnel)
	listener.ReCreateTProxy(general.TProxyPort, tunnel.Tunnel)
	listener.ReCreateMixed(general.MixedPort, tunnel.Tunnel)
	listener.ReCreateShadowSocks(general.ShadowSocksConfig, tunnel.Tunnel)
	listener.ReCreateVmess(general.VmessConfig, tunnel.Tunnel)
	listener.ReCreateTuic(general.TuicServer, tunnel.Tunnel)
}

func updateTun(general *config.General) {
	listener.ReCreateTun(general.Tun, tunnel.Tunnel)
}

func updateExperimental(c *config.Experimental) {
	if c.QUICGoDisableGSO {
		_ = os.Setenv("QUIC_GO_DISABLE_GSO", strconv.FormatBool(true))
	}
	if c.QUICGoDisableECN {
		_ = os.Setenv("QUIC_GO_DISABLE_ECN", strconv.FormatBool(true))
	}
	resolver.SetIP4PEnable(c.IP4PEnable)
}

func updateNTP(c *config.NTP) {
	if c.Enable {
		ntp.ReCreateNTPService(
			net.JoinHostPort(c.Server, strconv.Itoa(c.Port)),
			time.Duration(c.Interval),
			c.DialerProxy,
			tunnel.Tunnel,
			c.WriteToSystem,
		)
	} else {
		ntp.ReCreateNTPService("", 0, "", nil, false)
	}
}

func updateDNS(c *config.DNS, generalIPv6 bool) {
	if !c.Enable {
		resolver.SetDNS(nil, nil, nil, nil, nil, false)
		dns.ReCreateServer("", nil, nil)
		return
	}

	ipv6 := c.IPv6 && generalIPv6
	r := dns.NewResolver(dns.Config{
		Main:                 c.NameServer,
		Fallback:             c.Fallback,
		IPv6:                 ipv6,
		IPv6Timeout:          c.IPv6Timeout,
		FallbackIPFilter:     c.FallbackIPFilter,
		FallbackDomainFilter: c.FallbackDomainFilter,
		FallbackLazyQuery:    c.FallbackLazyQuery,
		Default:              c.DefaultNameserver,
		Policy:               c.NameServerPolicy,
		ProxyServer:          c.ProxyServerNameserver,
		ProxyServerPolicy:    c.ProxyServerPolicy,
		DirectServer:         c.DirectNameServer,
		DirectFollowPolicy:   c.DirectFollowPolicy,
		CacheAlgorithm:       c.CacheAlgorithm,
		CacheMaxSize:         c.CacheMaxSize,
	})
	m := dns.NewEnhancer(dns.EnhancerConfig{
		IPv6:                 ipv6,
		EnhancedMode:         c.EnhancedMode,
		FakeIPPool:           c.FakeIPPool,
		FakeIPPool6:          c.FakeIPPool6,
		FakeIPSkipper:        c.FakeIPSkipper,
		FakeIPTTL:            c.FakeIPTTL,
		UseHosts:             c.UseHosts,
		FakeIPDisableMapping: c.FakeIPDisableMapping,
	})

	// reuse cache of old host mapper
	if old := resolver.HostMapper(); old != nil {
		m.PatchFrom(old.(*dns.ResolverEnhancer))
	}

	s := dns.NewService(r, m)

	var proxyResolver resolver.Resolver = r.Resolver
	if r.ProxyResolver.Invalid() {
		proxyResolver = r.ProxyResolver
	}

	var directResolver resolver.Resolver = r.Resolver
	if r.DirectResolver.Invalid() {
		directResolver = r.DirectResolver
	}

	resolver.SetDNS(r, proxyResolver, directResolver, m, s, c.UseSystemHosts)

	lc := inbound.NewListenConfig()
	lc.SetRouteMark(c.ListenRoutingMark)
	dns.ReCreateServer(c.Listen, lc, s)
}

func updateHosts(tree *trie.DomainTrie[resolver.HostValue]) {
	resolver.SetDefaultHosts(resolver.NewHosts(tree))
}

func updateRouting(cfg *config.Config) {
	dispatcher, err := sniffer.NewDispatcher(cfg.Sniffer)
	if err != nil {
		log.Warnln("initial sniffer failed, err:%v", err)
	}

	oldProxies, oldProviders := tunnel.Proxies(), tunnel.Providers()
	if cfg.General.Engine == C.EngineXray {
		xray.AdoptBatches(oldProxies, oldProviders, cfg.Proxies, cfg.Providers)
	} else {
		xray.SetEngine(cfg.General.Engine)
	}
	tunnel.UpdateConfig(cfg.Proxies, cfg.Providers, cfg.Rules, cfg.SubRules, cfg.RuleProviders, dispatcher, cfg.General.Mode)
	xray.SetEngine(cfg.General.Engine)
	retireProxies(oldProxies, oldProviders)

	if cfg.Sniffer.Enable {
		log.Infoln("Sniffer is loaded and working")
	} else {
		log.Infoln("Sniffer is closed")
	}
}

func retireProxies(proxies map[string]C.Proxy, providers map[string]P.ProxyProvider) {
	for _, provider := range providers {
		if owned, ok := provider.(interface{ RetireProxies() }); ok {
			owned.RetireProxies()
		}
	}
	for _, proxy := range proxies {
		xray.RetireProxy(proxy)
	}
}

func loadProvider[T P.Provider](providers map[string]T) {
	load := func(pv T) {
		name := pv.Name()
		if pv.VehicleType() == P.Compatible {
			log.Infoln("Start initial compatible provider %s", name)
		} else {
			log.Infoln("Start initial provider %s", name)
		}

		if err := pv.Initial(); err != nil {
			switch pv.Type() {
			case P.Proxy:
				{
					log.Errorln("initial proxy provider %s error: %v", name, err)
				}
			case P.Rule:
				{
					log.Errorln("initial rule provider %s error: %v", name, err)
				}
			}
		}
	}

	wg := sync.WaitGroup{}
	ch := make(chan struct{}, concurrentCount)
	for _, pv := range providers {
		pv := pv
		wg.Add(1)
		ch <- struct{}{}
		go func() {
			defer func() { <-ch; wg.Done() }()
			load(pv)
		}()
	}
	wg.Wait()
}

func updateTunnels(tunnels []LC.Tunnel) {
	listener.PatchTunnel(tunnels, tunnel.Tunnel)
}

func updateUpdater(cfg *config.Config) {
	general := cfg.General
	updater.SetGeoAutoUpdate(general.GeoAutoUpdate)
	updater.SetGeoUpdateInterval(general.GeoUpdateInterval)

	controller := cfg.Controller
	updater.DefaultUiUpdater = updater.NewUiUpdater(controller.ExternalUI, controller.ExternalUIURL, controller.ExternalUIName)
	updater.DefaultUiUpdater.AutoDownloadUI()
}

//go:linkname temporaryUpdateGeneral github.com/readeem/mixray/config.temporaryUpdateGeneral
func temporaryUpdateGeneral(general *config.General) func() {
	oldGeneral := GetGeneral()
	updateGeneral(general, false)
	return func() {
		updateGeneral(oldGeneral, false)
	}
}

func updateGeneral(general *config.General, logging bool) {
	tunnel.SetMode(general.Mode)
	xray.SetEngine(general.Engine)
	updateGeneralSettings(general, logging)
}

func updateGeneralSettings(general *config.General, logging bool) {
	tunnel.SetFindProcessMode(general.FindProcessMode)
	resolver.SetDisableIPv6(!general.IPv6)

	dialer.SetTcpConcurrent(general.TCPConcurrent)
	if logging && general.TCPConcurrent {
		log.Infoln("Use tcp concurrent")
	}

	inbound.SetTfo(general.InboundTfo)
	inbound.SetMPTCP(general.InboundMPTCP)

	keepalive.SetKeepAliveIdle(time.Duration(general.KeepAliveIdle) * time.Second)
	keepalive.SetKeepAliveInterval(time.Duration(general.KeepAliveInterval) * time.Second)
	keepalive.SetDisableKeepAlive(general.DisableKeepAlive)

	adapter.UnifiedDelay.Store(general.UnifiedDelay)

	dialer.DefaultInterface.Store(general.Interface)
	dialer.DefaultRoutingMark.Store(int32(general.RoutingMark))
	if logging && general.RoutingMark > 0 {
		log.Infoln("Use routing mark: %#x", general.RoutingMark)
	}

	iface.FlushCache()

	geodata.SetGeodataMode(general.GeodataMode)
	geodata.SetLoader(general.GeodataLoader)
	geodata.SetSiteMatcher(general.GeositeMatcher)
	geodata.SetGeoIpUrl(general.GeoXUrl.GeoIp)
	geodata.SetGeoSiteUrl(general.GeoXUrl.GeoSite)
	geodata.SetMmdbUrl(general.GeoXUrl.Mmdb)
	geodata.SetASNUrl(general.GeoXUrl.ASN)
	mihomoHttp.SetUA(general.GlobalUA)
	resource.SetETag(general.ETagSupport)
}

func updateUsers(users []auth.AuthUser) {
	authenticator := auth.NewAuthenticator(users)
	authStore.Default.SetAuthenticator(authenticator)
	if authenticator != nil {
		log.Infoln("Authentication of local server updated")
	}
}

func updateProfile(cfg *config.Config) {
	profileCfg := cfg.Profile

	profile.StoreSelected.Store(profileCfg.StoreSelected)
	if profileCfg.StoreSelected {
		patchSelectGroup(cfg.Proxies)
	}
}

func patchSelectGroup(proxies map[string]C.Proxy) {
	mapping := cachefile.Cache().SelectedMap()
	if mapping == nil {
		return
	}

	for name, outbound := range proxies {
		selector, ok := outbound.Adapter().(outboundgroup.SelectAble)
		if !ok {
			continue
		}

		selected, exist := mapping[name]
		if !exist {
			continue
		}

		selector.ForceSet(selected)
	}
}

func updateIPTables(cfg *config.Config) {
	tproxy.CleanupTProxyIPTables()

	iptables := cfg.IPTables
	if runtime.GOOS != "linux" || !iptables.Enable {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("[IPTABLES] setting iptables failed: %s", err.Error())
			os.Exit(2)
		}
	}()

	if cfg.General.Tun.Enable {
		err = fmt.Errorf("when tun is enabled, iptables cannot be set automatically")
		return
	}

	var (
		inboundInterface = "lo"
		bypass           = iptables.Bypass
		tProxyPort       = cfg.General.TProxyPort
		dnsCfg           = cfg.DNS
		DnsRedirect      = iptables.DnsRedirect

		dnsPort netip.AddrPort
	)

	if tProxyPort == 0 {
		err = fmt.Errorf("tproxy-port must be greater than zero")
		return
	}

	if DnsRedirect {
		if !dnsCfg.Enable {
			err = fmt.Errorf("DNS server must be enable")
			return
		}

		dnsPort, err = netip.ParseAddrPort(dnsCfg.Listen)
		if err != nil {
			err = fmt.Errorf("DNS server must be correct")
			return
		}
	}

	if iptables.InboundInterface != "" {
		inboundInterface = iptables.InboundInterface
	}

	dialer.DefaultRoutingMark.CompareAndSwap(0, 2158)

	err = tproxy.SetTProxyIPTables(inboundInterface, bypass, uint16(tProxyPort), DnsRedirect, dnsPort.Port())
	if err != nil {
		return
	}

	log.Infoln("[IPTABLES] Setting iptables completed")
}

func Shutdown() {
	mux.Lock()
	defer mux.Unlock()
	tunnel.OnSuspend()
	retireProxies(tunnel.Proxies(), tunnel.Providers())
	listener.Cleanup()
	tproxy.CleanupTProxyIPTables()
	resolver.StoreFakePoolState()

	log.Warnln("Mihomo shutting down")
}

//go:build with_gvisor

package sing_tun

import (
	"sync"

	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	tun "github.com/metacubex/sing-tun"
)

func newTunStack(name string, options tun.StackOptions) (tun.Stack, error) {
	if name != "gvisor" {
		return tun.NewStack(name, options)
	}
	gTun, ok := options.Tun.(tun.GVisorTun)
	if !ok {
		return tun.NewGVisor(options)
	}
	wrappedTun := &deferredAttachTun{GVisorTun: gTun}
	options.Tun = wrappedTun
	inner, err := tun.NewGVisor(options)
	if err != nil {
		return nil, err
	}
	return &synchronizedGVisorStack{Stack: inner, tun: wrappedTun}, nil
}

type synchronizedGVisorStack struct {
	tun.Stack
	tun *deferredAttachTun
}

// Start defers attaching the link endpoint until sing-tun finishes installing
// stack options and transport protocol handlers, because gVisor's
// SetTransportProtocolHandler is not synchronized with packet delivery.
func (s *synchronizedGVisorStack) Start() error {
	if err := s.Stack.Start(); err != nil {
		s.tun.closeDeferred()
		return err
	}
	s.tun.enable()
	return nil
}

type deferredAttachTun struct {
	tun.GVisorTun
	mu       sync.Mutex
	endpoint *deferredLinkEndpoint
}

func (t *deferredAttachTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	ep, opts, err := t.GVisorTun.NewEndpoint()
	if err != nil {
		return nil, stack.NICOptions{}, err
	}
	deferred := &deferredLinkEndpoint{LinkEndpoint: ep}
	t.mu.Lock()
	t.endpoint = deferred
	t.mu.Unlock()
	return deferred, opts, nil
}

func (t *deferredAttachTun) enable() {
	t.mu.Lock()
	ep := t.endpoint
	t.mu.Unlock()
	if ep != nil {
		ep.enable()
	}
}

func (t *deferredAttachTun) closeDeferred() {
	t.mu.Lock()
	ep := t.endpoint
	t.mu.Unlock()
	if ep != nil {
		ep.Attach(nil)
		ep.Close()
	}
}

var _ stack.LinkEndpoint = (*deferredLinkEndpoint)(nil)

type deferredLinkEndpoint struct {
	stack.LinkEndpoint
	mu         sync.Mutex
	dispatcher stack.NetworkDispatcher
	enabled    bool
}

func (e *deferredLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	if !e.enabled {
		e.dispatcher = dispatcher
		e.mu.Unlock()
		return
	}
	e.dispatcher = dispatcher
	e.mu.Unlock()
	e.LinkEndpoint.Attach(dispatcher)
}

func (e *deferredLinkEndpoint) IsAttached() bool {
	e.mu.Lock()
	if !e.enabled {
		attached := e.dispatcher != nil
		e.mu.Unlock()
		return attached
	}
	e.mu.Unlock()
	return e.LinkEndpoint.IsAttached()
}

func (e *deferredLinkEndpoint) enable() {
	e.mu.Lock()
	if e.enabled {
		e.mu.Unlock()
		return
	}
	e.enabled = true
	dispatcher := e.dispatcher
	e.mu.Unlock()
	if dispatcher != nil {
		e.LinkEndpoint.Attach(dispatcher)
	}
}

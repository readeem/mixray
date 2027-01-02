package resolver

import (
	"context"

	D "github.com/miekg/dns"
)

var defaultService Service

type Service interface {
	ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error)
}

// ServeMsg with a dns.Msg, return resolve dns.Msg
func ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	stateMu.RLock()
	server := defaultService
	stateMu.RUnlock()
	if server != nil {
		return server.ServeMsg(ctx, msg)
	}

	return nil, ErrIPNotFound
}

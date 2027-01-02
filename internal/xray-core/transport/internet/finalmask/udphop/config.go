package udphop

import (
	"context"

	"github.com/readeem/mixray/internal/xray-core/common/errors"
	"github.com/readeem/mixray/internal/xray-core/common/net"
	"github.com/readeem/mixray/internal/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewUDPHopConn(ctx, c, dest, dialer)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("udphop: client only")
}

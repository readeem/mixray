package xray

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/readeem/mixray/common/net/deadline"
	"github.com/readeem/mixray/internal/xray-core/common/buf"
	xnet "github.com/readeem/mixray/internal/xray-core/common/net"
	"github.com/readeem/mixray/internal/xray-core/transport"
	"github.com/readeem/mixray/internal/xray-core/transport/pipe"
)

const packetQueueLimit = 256 * 1024

func (o *Outbound) ListenPacket(ctx context.Context, addr *net.UDPAddr) (net.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dest := xnet.DestinationFromAddr(addr)
	run, cancel, handler := o.session(ctx, dest)
	up, writer := pipe.New(pipe.WithSizeLimit(packetQueueLimit), pipe.DiscardOverflow())
	p := &packetConn{
		writer:       writer,
		cancel:       cancel,
		target:       dest,
		local:        &net.UDPAddr{},
		ready:        make(chan struct{}),
		readDeadline: deadline.MakePipeDeadline(),
	}
	go func() {
		stop := context.AfterFunc(run, func() { p.Close() })
		defer cancel()
		defer stop()
		defer writer.Interrupt()
		defer p.closeDown()
		handler.GetOutbound().Process(run, &transport.Link{Reader: up, Writer: packetWriter{p}}, handler)
	}()
	return p, nil
}

type packetWriter struct {
	conn *packetConn
}

func (w packetWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.conn.enqueue(mb)
}

func (w packetWriter) Close() error {
	w.conn.closeDown()
	return nil
}

type packetConn struct {
	writer       *pipe.Writer
	cancel       context.CancelFunc
	target       xnet.Destination
	local        *net.UDPAddr
	readDeadline deadline.PipeDeadline

	mu          sync.Mutex
	ready       chan struct{} // open iff queue is empty and neither closed nor interrupted
	pending     buf.MultiBuffer
	head        int
	queuedBytes int32
	closed      bool
	interrupted bool
}

func (c *packetConn) enqueue(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		buf.ReleaseMulti(mb)
		return nil
	}
	c.mu.Lock()
	if c.closed || c.interrupted {
		c.mu.Unlock()
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	size := mb.Len()
	if c.queuedBytes+size > packetQueueLimit {
		c.mu.Unlock()
		buf.ReleaseMulti(mb)
		return nil
	}
	wasEmpty := c.head == len(c.pending)
	c.pending = append(c.pending, mb...)
	c.queuedBytes += size
	if wasEmpty {
		close(c.ready)
	}
	c.mu.Unlock()
	return nil
}

func (c *packetConn) closeDown() {
	c.mu.Lock()
	if !c.closed {
		wasOpen := c.head == len(c.pending) && !c.interrupted
		c.closed = true
		if wasOpen {
			close(c.ready)
		}
	}
	c.mu.Unlock()
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 65507 {
		return 0, errors.New("UDP payload exceeds 65507 bytes")
	}
	destination := xnet.DestinationFromAddr(addr)
	b := buf.NewWithSize(int32(len(p)))
	b.Write(p)
	b.UDP = &destination
	if err := c.writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) pop() (*buf.Buffer, <-chan struct{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.interrupted {
		return nil, nil, io.ErrClosedPipe
	}
	if c.head == len(c.pending) {
		if c.closed {
			return nil, nil, io.EOF
		}
		return nil, c.ready, nil
	}
	b := c.pending[c.head]
	c.pending[c.head] = nil
	c.head++
	if c.head == len(c.pending) {
		c.pending = c.pending[:0]
		c.head = 0
		if !c.closed {
			c.ready = make(chan struct{})
		}
	} else if c.head >= 64 && c.head*2 >= len(c.pending) {
		n := copy(c.pending, c.pending[c.head:])
		clear(c.pending[n:])
		c.pending = c.pending[:n]
		c.head = 0
	}
	c.queuedBytes -= b.Len()
	return b, nil, nil
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		default:
		}
		b, wait, err := c.pop()
		if err != nil {
			return 0, nil, err
		}
		if b != nil {
			defer b.Release()
			source := c.target
			if b.UDP != nil {
				source = *b.UDP
			}
			if source.Address.Family().IsDomain() {
				source = c.target
			}
			return copy(p, b.Bytes()), &net.UDPAddr{IP: source.Address.IP(), Port: int(source.Port)}, nil
		}
		select {
		case <-wait:
		case <-c.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *packetConn) Close() error {
	c.cancel()
	c.writer.Interrupt()
	c.readDeadline.Set(time.Time{})
	c.mu.Lock()
	wasOpen := c.head == len(c.pending) && !c.closed && !c.interrupted
	c.interrupted = true
	c.pending = buf.ReleaseMulti(c.pending[c.head:])
	c.head = 0
	c.queuedBytes = 0
	if wasOpen {
		close(c.ready)
	}
	c.mu.Unlock()
	return nil
}

func (c *packetConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

// Overflow drops UDP packets and never blocks a caller on an Xray transport.
func (c *packetConn) SetWriteDeadline(time.Time) error { return nil }
func (c *packetConn) LocalAddr() net.Addr              { return c.local }

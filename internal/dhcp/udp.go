package dhcp

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// UDP4Responder serves DHCPv4 messages received on a PacketConn by invoking a
// handler and sending the reply back to the sender address. It is used by the
// daemon runtime and end-to-end tests with real UDP sockets.
type UDP4Responder struct {
	conn    net.PacketConn
	handler func(Message) (*Message, error)
	done    chan struct{}
	once    sync.Once
}

// StartUDP4Responder starts a UDP responder loop on conn.
func StartUDP4Responder(conn net.PacketConn, handler func(Message) (*Message, error)) *UDP4Responder {
	r := &UDP4Responder{conn: conn, handler: handler, done: make(chan struct{})}
	go r.loop()
	return r
}

func (r *UDP4Responder) loop() {
	defer close(r.done)
	buf := make([]byte, 2048)
	for {
		n, addr, err := r.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		msg, err := ParseMessage(buf[:n])
		if err != nil {
			continue
		}
		reply, err := r.handler(msg)
		if err != nil || reply == nil {
			continue
		}
		data, err := reply.Marshal()
		if err != nil {
			continue
		}
		_, _ = r.conn.WriteTo(data, addr)
	}
}

// Addr returns the responder listen address.
func (r *UDP4Responder) Addr() net.Addr {
	if r == nil || r.conn == nil {
		return nil
	}
	return r.conn.LocalAddr()
}

// Close stops the responder and closes the underlying socket.
func (r *UDP4Responder) Close() error {
	if r == nil {
		return nil
	}
	var err error
	r.once.Do(func() {
		err = r.conn.Close()
		select {
		case <-r.done:
		case <-time.After(100 * time.Millisecond):
		}
	})
	return err
}

// ExchangeUDP4 sends one DHCPv4 message to addr and waits for a reply.
func ExchangeUDP4(conn *net.UDPConn, addr *net.UDPAddr, msg Message, timeout time.Duration) (*Message, error) {
	data, err := msg.Marshal()
	if err != nil {
		return nil, err
	}
	if _, err := conn.WriteToUDP(data, addr); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	reply, err := ParseMessage(buf[:n])
	if err != nil {
		return nil, fmt.Errorf("parse DHCP reply: %w", err)
	}
	return &reply, nil
}

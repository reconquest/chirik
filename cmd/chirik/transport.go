package main

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/reconquest/karma-go"

	"chirik/internal/proto"
)

const packetQueueSize = 512

type datagram struct {
	data     []byte
	addr     *net.UDPAddr
	received time.Time
}

func (packet datagram) arrivalTime() time.Time {
	if packet.received.IsZero() {
		return time.Now()
	}

	return packet.received
}

type transport struct {
	conn     *net.UDPConn
	tcp      net.Conn
	exchange *net.UDPAddr
	writeMu  sync.Mutex
	packets  chan datagram
	errors   chan error
	stopped  chan struct{}
}

func transportStart(conn *net.UDPConn) *transport {
	transport := newTransport()

	transport.conn = conn

	go transport.readLoop()

	return transport
}

func newTransport() *transport {
	return &transport{
		packets: make(chan datagram, packetQueueSize),
		errors:  make(chan error, 1),
		stopped: make(chan struct{}),
	}
}

func (transport *transport) socket() net.Conn {
	if transport.tcp != nil {
		return transport.tcp
	}

	return transport.conn
}

func (transport *transport) close() error {
	err := transport.socket().Close()
	<-transport.stopped

	if err != nil && !errors.Is(err, net.ErrClosed) {
		return karma.Format(err, "close packet transport")
	}

	return nil
}

func (transport *transport) readLoop() {
	defer close(transport.stopped)

	buffer := make([]byte, proto.MaxDatagram+1)
	for {
		readCount, addr, err := transport.conn.ReadFromUDP(buffer)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				transport.reportError(karma.Format(err, "read UDP datagram"))
			}

			return
		}

		if readCount > proto.MaxDatagram {
			continue
		}

		transport.enqueue(addr, append([]byte(nil), buffer[:readCount]...))
	}
}

func (transport *transport) enqueue(addr *net.UDPAddr, data []byte) {
	packet := datagram{addr: addr, data: data, received: time.Now()}
	select {
	case transport.packets <- packet:
	default:
	}
}

func (transport *transport) sendPacket(addr *net.UDPAddr, data []byte) error {
	if transport.tcp == nil {
		return datagramSend(transport.conn, addr, data)
	}

	if !udpAddrEqual(addr, transport.exchange) {
		return errors.New("TCP transport can only send to exchange")
	}

	transport.writeMu.Lock()
	defer transport.writeMu.Unlock()

	err := writeTCPPacket(transport.tcp, data)
	if err != nil {
		err = karma.Format(err, "write TCP packet")
		transport.reportError(err)

		_ = transport.tcp.Close()
	}

	return err
}

func (transport *transport) reportError(err error) {
	select {
	case transport.errors <- err:
	default:
	}
}

func datagramSend(conn *net.UDPConn, addr *net.UDPAddr, packet []byte) error {
	writtenCount, err := conn.WriteToUDP(packet, addr)
	if err != nil {
		return karma.Describe("address", addr).Format(err, "write UDP datagram")
	}

	if writtenCount != len(packet) {
		return io.ErrShortWrite
	}

	return nil
}

func localEndpoint(
	conn *net.UDPConn,
	remote *net.UDPAddr,
) (*net.UDPAddr, error) {
	probe, err := net.DialUDP("udp4", nil, remote)
	if err != nil {
		return nil, karma.Describe("remote", remote).
			Format(err, "probe UDP route")
	}

	local, valid := probe.LocalAddr().(*net.UDPAddr)

	closeErr := probe.Close()
	if closeErr != nil {
		return nil, karma.Format(closeErr, "close UDP route probe")
	}

	if !valid {
		return nil, errors.New("route probe address is not UDP")
	}

	listen, valid := conn.LocalAddr().(*net.UDPAddr)
	if !valid {
		return nil, errors.New("listening address is not UDP")
	}

	localIP := local.IP.To4()
	if localIP == nil || localIP.IsUnspecified() || listen.Port == 0 {
		return nil, errors.New("no routable IPv4 endpoint")
	}

	return &net.UDPAddr{
		IP:   append(net.IP(nil), localIP...),
		Port: listen.Port,
	}, nil
}

func addrCopy(addr *net.UDPAddr) *net.UDPAddr {
	return &net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.Zone == b.Zone &&
		a.IP.Equal(b.IP)
}

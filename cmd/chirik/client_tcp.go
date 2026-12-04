package main

import (
	"context"
	"errors"
	"net"
	"syscall"

	"github.com/reconquest/karma-go"

	"chirik/internal/proto"
)

func dialExchangeTCP(exchange *net.UDPAddr) (*transport, *net.UDPAddr, error) {
	dialer := net.Dialer{Timeout: proto.KEXTimeout}

	conn, err := dialer.DialContext(
		context.Background(), "tcp4", exchange.String(),
	)
	if err != nil {
		details := karma.Describe("exchange", exchange)
		if errors.Is(err, syscall.ECONNREFUSED) {
			details = details.Describe(
				"check",
				"exchange TCP listener and firewall",
			)
		}

		return nil, nil, details.Format(err, "dial TCP exchange")
	}

	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		_ = conn.Close()

		return nil, nil, errors.New("local address is not TCP")
	}

	transport := newTransport()

	transport.tcp = conn
	transport.exchange = addrCopy(exchange)

	go transport.readTCPLoop()

	return transport, &net.UDPAddr{IP: local.IP, Port: local.Port}, nil
}

func (transport *transport) readTCPLoop() {
	defer close(transport.stopped)

	for {
		data, err := readTCPPacket(transport.tcp)
		if err != nil {
			transport.reportError(karma.Format(err, "read TCP exchange packet"))

			return
		}

		transport.enqueue(transport.exchange, data)
	}
}

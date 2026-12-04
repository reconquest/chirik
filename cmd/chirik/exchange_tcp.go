package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/reconquest/karma-go"
)

const tcpIdleTimeout = 3 * peerexRegistrationInterval

type exchangeRoute struct {
	key  string
	addr *net.UDPAddr
	tcp  *exchangeStream
}

type exchangeStream struct {
	conn net.Conn
	mu   sync.Mutex
}

func (server *exchangeServer) acceptTCP(
	ctx context.Context,
	workers *sync.WaitGroup,
) error {
	for streamID := uint64(1); ; streamID++ {
		conn, err := server.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}

			return karma.Format(err, "accept exchange stream")
		}

		addr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = conn.Close()

			continue
		}

		route := exchangeRoute{
			key:  "tcp/" + strconv.FormatUint(streamID, 10),
			addr: &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone},
			tcp:  &exchangeStream{conn: conn},
		}

		workers.Go(func() { server.serveTCP(ctx, route) })
	}
}

func (server *exchangeServer) serveTCP(
	ctx context.Context,
	route exchangeRoute,
) {
	conn := route.tcp.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })

	defer stop()
	defer func() {
		_ = conn.Close()

		server.mu.Lock()
		defer server.mu.Unlock()

		for len(server.sessions[route.key]) > 0 {
			server.sessionRemove(server.sessions[route.key][0])
		}
	}()

	for {
		err := conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		if err != nil {
			return
		}

		packet, err := readTCPPacket(conn)
		if err != nil {
			return
		}

		server.handleRoute(packet, route, time.Now())
	}
}

func (route exchangeRoute) write(conn *net.UDPConn, packet []byte) error {
	if route.tcp != nil {
		return route.tcp.write(route.addr, packet)
	}

	return datagramSend(conn, route.addr, packet)
}

func (stream *exchangeStream) write(addr *net.UDPAddr, packet []byte) error {
	err := writeTCPPacket(stream.conn, packet)
	if err != nil {
		_ = stream.conn.Close()

		return karma.Describe("address", addr).Format(err, "write TCP frame")
	}

	return nil
}

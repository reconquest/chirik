package main

import (
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/reconquest/karma-go"

	"chirik/internal/proto"
)

const (
	tcpHeaderBytes  = 2
	tcpWriteTimeout = 2 * time.Second
)

func readTCPPacket(reader io.Reader) ([]byte, error) {
	var header [tcpHeaderBytes]byte

	_, err := io.ReadFull(reader, header[:])
	if err != nil {
		return nil, karma.Format(err, "read TCP length")
	}

	size := binary.BigEndian.Uint16(header[:])
	if size == 0 || size > proto.MaxDatagram {
		return nil, karma.Describe("length", size).
			Format(nil, "invalid TCP length")
	}

	packet := make([]byte, size)

	_, err = io.ReadFull(reader, packet)
	if err != nil {
		return nil, karma.Format(err, "read TCP payload")
	}

	return packet, nil
}

func writeTCPPacket(conn net.Conn, packet []byte) error {
	size := len(packet)
	if size < 1 || size > proto.MaxDatagram {
		return karma.Describe("length", size).Format(nil, "invalid TCP length")
	}

	frame := make([]byte, tcpHeaderBytes+size)
	binary.BigEndian.PutUint16(frame, uint16(size))
	copy(frame[tcpHeaderBytes:], packet)

	err := conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
	if err != nil {
		return karma.Format(err, "set TCP write deadline")
	}

	written, err := conn.Write(frame)
	if err != nil {
		return karma.Format(err, "write TCP frame")
	}

	if written != len(frame) {
		return io.ErrShortWrite
	}

	return nil
}

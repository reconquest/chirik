package main

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/reconquest/karma-go"

	"chirik/internal/proto"
)

const endpointRecordsPerPeer = 2

func (server *exchangeServer) peerListHandle(
	session *exchangeSession,
	payload []byte,
	now time.Time,
) {
	server.mu.Lock()

	if !server.sessionContains(session) || !session.registered {
		server.mu.Unlock()

		return
	}

	channel := session.channel
	source := session.handle
	server.mu.Unlock()

	records, ok := proto.PeerListParse(payload)
	if !ok {
		return
	}

	changed := discoveryMerge(
		records,
		func(record proto.PeerRecord) bool {
			return server.discoveryCandidateAdd(channel, source, record, now)
		},
	)

	server.mu.Lock()

	if server.sessionContains(session) {
		session.seen = now
	}

	server.mu.Unlock()

	if changed {
		err := server.discoveryEnsure().broadcast(channel)
		if err != nil {
			server.logger.Print(
				"ERROR ",
				karma.Format(err, "broadcast peer list"),
			)
		}
	}
}

func (server *exchangeServer) discoveryCandidateAdd(
	channel string,
	source proto.Handle,
	record proto.PeerRecord,
	now time.Time,
) bool {
	if record.Handle == source {
		return false
	}

	server.mu.Lock()
	defer server.mu.Unlock()

	entries := server.entries[channel]
	if entries == nil {
		entries = make(map[proto.Handle]*exchangeEntry)
		server.entries[channel] = entries
	}

	stored := entries[record.Handle]
	if stored != nil {
		endpointMatches := udpAddrEqual(stored.addr, record.Addr()) ||
			udpAddrEqual(stored.local, record.Addr())
		if endpointMatches && stored.session == nil {
			stored.seen = now
		}

		return false
	}

	entries[record.Handle] = &exchangeEntry{
		addr:   record.Addr(),
		handle: record.Handle,
		seen:   now,
	}

	return true
}

func (server *exchangeServer) discoveryEnsure() *discoveryEngine {
	if server.discovery != nil {
		return server.discovery
	}

	server.discovery = &discoveryEngine{
		sendPacket: func(addr *net.UDPAddr, data []byte) error {
			return datagramSend(server.conn, addr, data)
		},
		policy: discoveryPolicy{
			audio: false,
			ttl:   proto.EntryTTL,
		},
		records:    server.discoveryRecords,
		recipients: server.discoveryRecipients,
		packetSent: server.discoveryPacketSent,
	}

	return server.discovery
}

func (server *exchangeServer) discoveryRecords(
	channel string,
	exclude proto.Handle,
) []proto.PeerRecord {
	return server.recordsFor(channel, exclude, false)
}

func (server *exchangeServer) recordsFor(
	channel string,
	exclude proto.Handle,
	relayOnly bool,
) []proto.PeerRecord {
	server.mu.Lock()
	defer server.mu.Unlock()

	entries := server.entries[channel]
	records := make([]proto.PeerRecord, 0, endpointRecordsPerPeer*len(entries))

	for _, item := range entries {
		if item.handle != exclude {
			records = append(records, server.peerRecords(item, relayOnly)...)
		}
	}

	return records
}

func (server *exchangeServer) peerRecords(
	item *exchangeEntry,
	relayOnly bool,
) []proto.PeerRecord {
	if relayOnly {
		if item.session == nil {
			return nil
		}

		return []proto.PeerRecord{{Port: 1, Handle: item.handle}}
	}

	if item.session != nil && item.session.route.tcp != nil {
		return nil
	}

	return server.endpointRecordsFor(item.addr, item.local, item.handle)
}

func (server *exchangeServer) endpointRecordsFor(
	public *net.UDPAddr,
	local *net.UDPAddr,
	handle proto.Handle,
) []proto.PeerRecord {
	if server.endpointRecords != nil {
		return server.endpointRecords(public, local, handle)
	}

	return exchangeEndpointRecords(public, local, handle)
}

func exchangeEndpointRecords(
	public *net.UDPAddr,
	local *net.UDPAddr,
	handle proto.Handle,
) []proto.PeerRecord {
	records := make([]proto.PeerRecord, 0, endpointRecordsPerPeer)
	if record, ok := proto.PeerRecordFrom(public, handle); ok {
		records = append(records, record)
	}

	if local != nil && !udpAddrEqual(local, public) {
		if record, ok := proto.PeerRecordFrom(local, handle); ok {
			records = append(records, record)
		}
	}

	return records
}

func (server *exchangeServer) registeredEntries(
	channel string,
) []*exchangeEntry {
	server.mu.Lock()
	defer server.mu.Unlock()

	entries := server.entries[channel]
	registered := make([]*exchangeEntry, 0, len(entries))

	for _, item := range entries {
		if item.session != nil && item.session.voice != nil {
			registered = append(registered, item)
		}
	}

	return registered
}

func (entry *exchangeEntry) recipient() discoveryRecipient {
	return discoveryRecipient{
		addr:    entry.addr,
		handle:  entry.handle,
		session: entry.session.voice,
	}
}

func (server *exchangeServer) discoveryRecipients(
	channel string,
) []discoveryRecipient {
	entries := server.registeredEntries(channel)
	recipients := make([]discoveryRecipient, 0, len(entries))

	for _, item := range entries {
		if item.session.route.tcp == nil {
			recipients = append(recipients, item.recipient())
		}
	}

	return recipients
}

func (server *exchangeServer) announceRegistration(
	channel string,
	source *exchangeEntry,
) {
	udpRecords := server.peerRecords(source, false)
	tcpRecords := server.peerRecords(source, true)

	for _, item := range server.registeredEntries(channel) {
		if item.session == source.session {
			continue
		}

		records := udpRecords
		if item.session.route.tcp != nil {
			records = tcpRecords
		}

		if len(records) > 0 {
			server.sendPeerRecords(channel, item, records)
		}
	}
}

func (server *exchangeServer) sendPeerRecords(
	channel string,
	entry *exchangeEntry,
	records []proto.PeerRecord,
) {
	recipient := entry.recipient()
	if stream := entry.session.route.tcp; stream != nil {
		stream.mu.Lock()
		defer stream.mu.Unlock()

		recipient.send = stream.write
	}

	err := server.discoveryEnsure().sendRecords(channel, recipient, records)
	if err != nil {
		server.logger.Print("ERROR ", err)
	}
}

func (server *exchangeServer) discoveryPacketSent(
	channel string,
	recipient discoveryRecipient,
	packet int,
	packets int,
	records []proto.PeerRecord,
) {
	server.logger.Print("INFO ", karma.
		Describe("type", "PEER_LIST").
		Describe("channel", channel).
		Describe("to_handle", recipient.handle).
		Describe("to_addr", recipient.addr).
		Describe("packet", packet).
		Describe("packets", packets).
		Describe("peers", exchangeRecordsLog(records)).
		Format(nil, "packet sent"),
	)
}

func exchangeRecordsLog(records []proto.PeerRecord) string {
	peers := make([]string, len(records))
	for index, record := range records {
		peers[index] = fmt.Sprintf("%s@%s", record.Handle, record.Addr())
	}

	slices.Sort(peers)

	return strings.Join(peers, ",")
}

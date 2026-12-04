package main

import (
	"net"
	"slices"
	"time"

	"github.com/reconquest/karma-go"

	sessioncrypto "chirik/internal/crypto"
	"chirik/internal/proto"
)

type exchangeEntry struct {
	addr    *net.UDPAddr
	local   *net.UDPAddr
	handle  proto.Handle
	session *exchangeSession
	seen    time.Time
}

type exchangeSession struct {
	route            exchangeRoute
	peerPublic       [sessioncrypto.PublicKeyBytes]byte
	voice            *sessioncrypto.Session
	seen             time.Time
	registrationSeen time.Time
	registered       bool
	handle           proto.Handle
	channel          string
}

func (server *exchangeServer) kexHandle(
	route exchangeRoute,
	peerPublic [sessioncrypto.PublicKeyBytes]byte,
	now time.Time,
) {
	key := route.key

	server.mu.Lock()

	for _, stored := range server.sessions[key] {
		if stored.peerPublic == peerPublic {
			server.mu.Unlock()
			server.kexSend(route)

			return
		}
	}

	server.mu.Unlock()

	zero := [32]byte{}

	voice, err := discoverySessionNew(server.pair, peerPublic, zero[:])
	if err != nil {
		return
	}

	session := &exchangeSession{
		route:      route,
		peerPublic: peerPublic,
		voice:      voice,
		seen:       now,
	}

	server.mu.Lock()

	server.sessions[key] = append(server.sessions[key], session)
	server.mu.Unlock()

	server.kexSend(route)
}

func (server *exchangeServer) kexSend(route exchangeRoute) {
	if stream := route.tcp; stream != nil {
		stream.mu.Lock()
		defer stream.mu.Unlock()
	}

	err := route.write(server.conn, proto.KEX(server.pair.Public()))
	if err != nil {
		server.logger.Print("ERROR ", karma.
			Describe("type", "KEX").
			Describe("to_addr", route.addr).
			Format(err, "send packet"),
		)

		return
	}

	server.logger.Print("INFO ", karma.
		Describe("type", "KEX").
		Describe("to_addr", route.addr).
		Format(nil, "packet sent"),
	)
}

func (server *exchangeServer) encryptedHandle(
	route exchangeRoute,
	packet []byte,
	now time.Time,
) {
	server.mu.Lock()

	sessions := append(
		[]*exchangeSession(nil),
		server.sessions[route.key]...)
	server.mu.Unlock()

	for _, session := range sessions {
		kind, _, payload, err := session.voice.Open(packet)
		if err != nil {
			continue
		}

		switch kind {
		case proto.Type_Request:
			handle, channel, local, ok := proto.RequestParse(payload)
			if !ok {
				return
			}

			if _, valid := proto.PeerRecordFrom(route.addr, handle); !valid {
				return
			}

			server.registrationHandle(
				session,
				route.addr,
				local,
				handle,
				channel,
				now,
			)

		case proto.Type_PeerListAudio:
			if route.tcp == nil {
				server.peerListHandle(session, payload, now)
			}

		case proto.Type_Relay:
			server.relayHandle(session, payload, now)

		default:
			return
		}

		return
	}
}

func (server *exchangeServer) registrationHandle(
	session *exchangeSession,
	addr *net.UDPAddr,
	local *net.UDPAddr,
	handle proto.Handle,
	channel string,
	now time.Time,
) {
	entry := &exchangeEntry{
		addr:    addrCopy(addr),
		local:   addrCopy(local),
		handle:  handle,
		session: session,
		seen:    now,
	}

	announce, registered := server.registrationUpdate(channel, entry)
	if !registered {
		return
	}

	records := server.recordsFor(channel, handle, session.route.tcp != nil)
	server.logger.Print("INFO ", karma.
		Describe("channel", channel).
		Describe("handle", handle).
		Describe("address", addr).
		Describe("peers", exchangeRecordsLog(records)).
		Format(nil, "peer registered"),
	)

	server.sendPeerRecords(channel, entry, records)

	if announce {
		server.announceRegistration(channel, entry)
	}
}

func (server *exchangeServer) registrationUpdate(
	channel string,
	entry *exchangeEntry,
) (bool, bool) {
	server.mu.Lock()
	defer server.mu.Unlock()

	session := entry.session
	if !server.sessionContains(session) {
		return false, false
	}

	handle := entry.handle
	now := entry.seen
	reannounce := session.registered &&
		now.Sub(session.registrationSeen) >= proto.ResponseTimeout
	server.registrationMove(session, handle, channel)

	entries := server.registrationEntries(channel)
	previous := entries[handle]
	changed := registrationChanged(previous, session, entry.addr, entry.local)
	server.registrationReplacePrevious(channel, handle, previous, session)

	server.entries[channel] = entries

	entries[handle] = entry
	session.registered = true
	session.handle = handle
	session.channel = channel
	session.seen = now
	session.registrationSeen = now

	return changed || reannounce, true
}

func (server *exchangeServer) registrationMove(
	session *exchangeSession,
	handle proto.Handle,
	channel string,
) {
	if !session.registered ||
		(session.handle == handle && session.channel == channel) {
		return
	}

	oldEntries := server.entries[session.channel]
	if item := oldEntries[session.handle]; item != nil &&
		item.session == session {
		delete(oldEntries, session.handle)
	}

	if len(oldEntries) == 0 {
		delete(server.entries, session.channel)
	}
}

func (server *exchangeServer) registrationEntries(
	channel string,
) map[proto.Handle]*exchangeEntry {
	entries := server.entries[channel]
	if entries == nil {
		entries = make(map[proto.Handle]*exchangeEntry)
		server.entries[channel] = entries
	}

	return entries
}

func registrationChanged(
	previous *exchangeEntry,
	session *exchangeSession,
	addr *net.UDPAddr,
	local *net.UDPAddr,
) bool {
	return previous == nil || previous.session != session ||
		!udpAddrEqual(previous.addr, addr) ||
		!udpAddrEqual(previous.local, local)
}

func (server *exchangeServer) registrationReplacePrevious(
	channel string,
	handle proto.Handle,
	previous *exchangeEntry,
	session *exchangeSession,
) {
	if previous == nil || previous.session == session {
		return
	}

	if previous.session != nil {
		server.sessionRemove(previous.session)
	} else {
		delete(server.entries[channel], handle)
	}
}

func (server *exchangeServer) sessionContains(session *exchangeSession) bool {
	return slices.Contains(server.sessions[session.route.key], session)
}

func (server *exchangeServer) sessionRemove(session *exchangeSession) {
	key := session.route.key
	stored := server.sessions[key]

	for index, candidate := range stored {
		if candidate != session {
			continue
		}

		stored = append(stored[:index], stored[index+1:]...)

		break
	}

	if len(stored) == 0 {
		delete(server.sessions, key)
	} else {
		server.sessions[key] = stored
	}

	if !session.registered {
		return
	}

	entries := server.entries[session.channel]
	if item := entries[session.handle]; item != nil && item.session == session {
		delete(entries, session.handle)
	}

	if len(entries) == 0 {
		delete(server.entries, session.channel)
	}
}

func (server *exchangeServer) sweepLoop(stopped <-chan struct{}) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case now := <-ticker.C:
			server.mu.Lock()
			server.entriesSweep(now)
			server.sessionsSweep(now)
			server.mu.Unlock()

		case <-stopped:
			return
		}
	}
}

func (server *exchangeServer) entriesSweep(now time.Time) {
	var expired []*exchangeSession

	for channel, entries := range server.entries {
		for handle, item := range entries {
			if now.Sub(item.seen) <= server.discoveryEnsure().policy.ttl {
				continue
			}

			if item.session == nil {
				delete(entries, handle)

				continue
			}

			expired = append(expired, item.session)
		}

		if len(entries) == 0 {
			delete(server.entries, channel)
		}
	}

	for _, session := range expired {
		server.sessionRemove(session)
	}
}

func (server *exchangeServer) sessionsSweep(now time.Time) {
	var expired []*exchangeSession

	for _, sessions := range server.sessions {
		for _, session := range sessions {
			ttl := proto.KEXTimeout
			if session.registered {
				ttl = server.discoveryEnsure().policy.ttl
			}

			if now.Sub(session.seen) > ttl {
				expired = append(expired, session)
			}
		}
	}

	for _, session := range expired {
		server.sessionRemove(session)
	}
}

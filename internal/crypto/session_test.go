package crypto

import (
	"bytes"
	"errors"
	"testing"

	"chirik/internal/proto"
)

func TestDeriveComplements(t *testing.T) {
	a := keyPair(t)
	b := keyPair(t)
	publicA := a.Public()
	publicB := b.Public()
	salt := proto.ChannelKey("test channel")

	keysA, err := a.Derive(publicB[:], salt[:])
	if err != nil {
		t.Fatal(err)
	}

	keysB, err := b.Derive(publicA[:], salt[:])
	if err != nil {
		t.Fatal(err)
	}

	if keysA.Send != keysB.Receive {
		t.Fatal("A send key does not equal B receive key")
	}

	if keysA.Receive != keysB.Send {
		t.Fatal("A receive key does not equal B send key")
	}

	if keysA.Send == keysA.Receive {
		t.Fatal("directional keys are equal")
	}
}

func TestDeriveSeparatesChannels(t *testing.T) {
	a := keyPair(t)
	b := keyPair(t)
	publicB := b.Public()

	firstSalt := proto.ChannelKey("first")
	first, err := a.Derive(publicB[:], firstSalt[:])
	if err != nil {
		t.Fatal(err)
	}

	secondSalt := proto.ChannelKey("second")
	second, err := a.Derive(publicB[:], secondSalt[:])
	if err != nil {
		t.Fatal(err)
	}

	if first.Send == second.Send || first.Receive == second.Receive {
		t.Fatal("channel did not separate derived material")
	}
}

func TestSessionSealOpen(t *testing.T) {
	sessionA, sessionB := sessionPair(t)
	plaintext := bytes.Repeat([]byte{0xa5}, proto.PlainFrame)
	packet, err := sessionA.Seal(proto.Type_Audio, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	if len(packet) != proto.AudioPacketBytes {
		t.Fatalf("packet length = %d", len(packet))
	}

	kind, seq, opened, err := sessionB.Open(packet)
	if err != nil {
		t.Fatal(err)
	}

	if kind != proto.Type_Audio || seq != 1 {
		t.Fatalf("packet = %#x/%d", kind, seq)
	}

	if !bytes.Equal(opened, plaintext) {
		t.Fatal("plaintext differs")
	}
}

func TestSessionReordering(t *testing.T) {
	sender, receiver := sessionPair(t)
	for _, kind := range []byte{proto.Type_Audio, proto.Type_Relay, proto.Type_Request, proto.Type_PeerList, proto.Type_PeerListAudio, proto.Type_MuteState} {
		packets := sealPackets(t, sender, kind, 3)
		gotKind, seq, _, err := receiver.Open(packets[1])
		if err != nil || gotKind != kind || seq != 1 {
			t.Fatalf("first packet for type %#x = %#x/%d, %v", kind, gotKind, seq, err)
		}
		checkOpen(t, receiver, packets[3], nil)
		if kind == proto.Type_Audio || kind == proto.Type_Relay {
			checkOpen(t, receiver, packets[2], nil)
		}
		checkOpen(t, receiver, packets[2], ErrReplay)
		checkOpen(t, receiver, packets[1], ErrReplay)
		checkOpen(t, receiver, packets[3], ErrReplay)
	}
}

func TestSessionReplayWindowEdges(t *testing.T) {
	sender, receiver := sessionPair(t)
	for _, kind := range []byte{proto.Type_Audio, proto.Type_Relay} {
		packets := sealPackets(t, sender, kind, 194)
		checkOpen(t, receiver, packets[1], nil)
		checkOpen(t, receiver, packets[65], nil)
		checkOpen(t, receiver, packets[2], nil)
		checkOpen(t, receiver, packets[2], ErrReplay)
		checkOpen(t, receiver, packets[194], nil)
		checkOpen(t, receiver, packets[130], ErrReplay)
		checkOpen(t, receiver, packets[131], nil)
		checkOpen(t, receiver, packets[65], ErrReplay)
	}
}

func TestSessionTampering(t *testing.T) {
	sender, receiver := sessionPair(t)
	for _, kind := range []byte{proto.Type_Audio, proto.Type_Relay} {
		packets := sealPackets(t, sender, kind, 70)
		checkOpen(t, receiver, packets[3], nil)
		for _, seq := range []int{70, 2} {
			damaged := bytes.Clone(packets[seq])
			damaged[len(damaged)-1] ^= 1
			if _, _, _, err := receiver.Open(damaged); err == nil || errors.Is(err, ErrReplay) {
				t.Fatalf("tampered %#x/%d: want authentication failure, got %v", kind, seq, err)
			}
		}
		checkOpen(t, receiver, packets[2], nil)
		checkOpen(t, receiver, packets[3], ErrReplay)
		checkOpen(t, receiver, packets[70], nil)
	}
}

func sealPackets(t *testing.T, sender *Session, kind byte, count int) [][]byte {
	t.Helper()

	packets := make([][]byte, count+1)
	for seq := 1; seq <= count; seq++ {
		packet, err := sender.Seal(kind, nil)
		if err != nil {
			t.Fatal(err)
		}
		packets[seq] = packet
	}
	return packets
}

func checkOpen(t *testing.T, receiver *Session, packet []byte, want error) {
	t.Helper()

	kind, seq, _, err := receiver.Open(packet)
	if !errors.Is(err, want) {
		t.Fatalf("open %#x/%d: got %v, want %v", kind, seq, err, want)
	}
}

func sessionPair(t *testing.T) (*Session, *Session) {
	t.Helper()

	a := keyPair(t)
	b := keyPair(t)
	publicA := a.Public()
	publicB := b.Public()
	salt := proto.ChannelKey("test channel")
	keysA, err := a.Derive(publicB[:], salt[:])
	if err != nil {
		t.Fatal(err)
	}

	keysB, err := b.Derive(publicA[:], salt[:])
	if err != nil {
		t.Fatal(err)
	}

	sessionA, err := SessionNew(keysA)
	if err != nil {
		t.Fatal(err)
	}

	sessionB, err := SessionNew(keysB)
	if err != nil {
		t.Fatal(err)
	}

	return sessionA, sessionB
}

func keyPair(t *testing.T) *KeyPair {
	t.Helper()

	pair, err := KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}

	return pair
}

package main

import (
	"fmt"
	"time"

	"github.com/reconquest/karma-go"
	"github.com/tphakala/go-opus/opus"

	"chirik/internal/proto"
)

const (
	voiceFrameDuration    = time.Second / proto.AudioPacketsPerSecond
	voicePrefillDelay     = 3 * voiceFrameDuration
	voicePacketCapacity   = 8
	voiceConcealmentLimit = 5
)

type voicePlayout struct {
	packets           map[uint64][]byte
	decoder           *opus.Decoder
	nextSeq           uint64
	retiredSeq        uint64
	nextDeadline      time.Time
	active            bool
	playing           bool
	consecutiveLosses int
	concealedTotal    uint64
	lateTotal         uint64
}

func (playout *voicePlayout) reset() {
	*playout = voicePlayout{}
}

func (playout *voicePlayout) add(
	seq uint64,
	payload []byte,
	now time.Time,
) {
	if playout.tooLate(seq) {
		playout.lateTotal++

		return
	}

	if _, exists := playout.packets[seq]; exists {
		return
	}

	if !playout.active {
		playout.restart(seq, now)
	}

	if playout.expired(seq, now) {
		playout.lateTotal++

		return
	}

	if seq < playout.nextSeq {
		if playout.playing || !playout.prefillFits(seq) {
			return
		}

		playout.nextSeq = seq
	}

	if seq-playout.nextSeq >= voicePacketCapacity {
		playout.retireBefore(seq)
		playout.restart(seq, now)
	}

	playout.packets[seq] = append([]byte(nil), payload...)
}

func (playout *voicePlayout) tooLate(seq uint64) bool {
	return seq <= playout.retiredSeq ||
		(playout.active && playout.playing && seq < playout.nextSeq)
}

func (playout *voicePlayout) expired(seq uint64, now time.Time) bool {
	if !playout.active {
		return false
	}

	if seq < playout.nextSeq {
		return !now.Before(playout.nextDeadline)
	}

	distance := seq - playout.nextSeq
	if distance >= voicePacketCapacity {
		return false
	}

	deadline := playout.nextDeadline.Add(
		time.Duration(distance) * voiceFrameDuration,
	)

	return !now.Before(deadline)
}

func (playout *voicePlayout) prefillFits(seq uint64) bool {
	if len(playout.packets) >= voicePacketCapacity {
		return false
	}

	for existing := range playout.packets {
		if existing > seq && existing-seq >= voicePacketCapacity {
			return false
		}
	}

	return true
}

func (playout *voicePlayout) restart(seq uint64, now time.Time) {
	if playout.packets == nil {
		playout.packets = make(map[uint64][]byte, voicePacketCapacity)
	} else {
		clear(playout.packets)
	}

	playout.decoder = nil
	playout.nextSeq = seq
	playout.nextDeadline = now.Add(voicePrefillDelay)
	playout.active = true
	playout.playing = false
	playout.consecutiveLosses = 0
}

func (playout *voicePlayout) resync(now time.Time) {
	latestSeq := uint64(0)

	var latestPayload []byte

	for seq, payload := range playout.packets {
		if latestPayload == nil || seq > latestSeq {
			latestSeq = seq
			latestPayload = payload
		}
	}

	if latestPayload == nil {
		playout.retireThrough(playout.nextSeq)
		playout.stop()

		return
	}

	playout.retireBefore(latestSeq)
	playout.restart(latestSeq, now)

	playout.packets[latestSeq] = latestPayload
}

func (playout *voicePlayout) expire() {
	latestSeq := playout.nextSeq
	for seq := range playout.packets {
		if seq > latestSeq {
			latestSeq = seq
		}
	}

	playout.retireThrough(latestSeq)
	playout.stop()
}

func (playout *voicePlayout) retireBefore(seq uint64) {
	if seq > 0 {
		playout.retireThrough(seq - 1)
	}
}

func (playout *voicePlayout) retireThrough(seq uint64) {
	if seq > playout.retiredSeq {
		playout.retiredSeq = seq
	}
}

func (playout *voicePlayout) stop() {
	retiredSeq := playout.retiredSeq
	lateTotal := playout.lateTotal
	concealedTotal := playout.concealedTotal

	*playout = voicePlayout{
		retiredSeq:     retiredSeq,
		lateTotal:      lateTotal,
		concealedTotal: concealedTotal,
	}
}

func (playout *voicePlayout) deadline() (time.Time, bool) {
	return playout.nextDeadline, playout.active
}

func (playout *voicePlayout) due(now time.Time) bool {
	return playout.active && !now.Before(playout.nextDeadline)
}

func (playout *voicePlayout) play(
	now time.Time,
) ([]int16, bool, error) {
	if !playout.due(now) {
		return nil, false, nil
	}

	if !now.Before(playout.nextDeadline.Add(voiceFrameDuration)) {
		playout.expire()

		return nil, false, nil
	}

	payload, received := playout.packets[playout.nextSeq]
	if !received && playout.consecutiveLosses >= voiceConcealmentLimit {
		playout.resync(now)

		return nil, false, nil
	}

	delete(playout.packets, playout.nextSeq)

	pcm := make([]int16, proto.FrameSamples)

	if !received && playout.decoder == nil {
		playout.consecutiveLosses++
		playout.advance()

		return pcm, true, nil
	}

	samples, err := playout.decode(payload, received, pcm)

	if err == nil && samples != proto.FrameSamples {
		err = fmt.Errorf(
			"decoded %d samples, want %d", samples, proto.FrameSamples,
		)
	}

	playout.advance()

	if err != nil {
		clear(pcm)

		playout.decoder = nil
		playout.consecutiveLosses = 0

		return pcm, true, err
	}

	return pcm, true, nil
}

func (playout *voicePlayout) decode(
	payload []byte,
	received bool,
	pcm []int16,
) (int, error) {
	if received {
		decoder, err := playout.decoderEnsure()
		if err != nil {
			return 0, err
		}

		samples, err := decoder.Decode(payload, pcm)
		if err != nil {
			return 0, karma.Format(err, "decode Opus packet")
		}

		playout.consecutiveLosses = 0

		return samples, nil
	}

	samples, err := playout.decoder.Decode(nil, pcm)
	if err != nil {
		return 0, karma.Format(err, "conceal lost Opus packet")
	}

	playout.consecutiveLosses++

	playout.concealedTotal++

	return samples, nil
}

func (playout *voicePlayout) decoderEnsure() (*opus.Decoder, error) {
	if playout.decoder != nil {
		return playout.decoder, nil
	}

	decoder, err := opus.NewDecoder(proto.SampleRate, proto.Channels)
	if err != nil {
		return nil, karma.Format(err, "create Opus decoder")
	}

	playout.decoder = decoder

	return decoder, nil
}

func (playout *voicePlayout) advance() {
	playout.retireThrough(playout.nextSeq)

	playout.playing = true
	if playout.nextSeq == ^uint64(0) {
		playout.stop()

		return
	}

	playout.nextSeq++

	playout.nextDeadline = playout.nextDeadline.Add(voiceFrameDuration)
}

func (client *client) audioPlayout(now time.Time) {
	for _, links := range client.links {
		for _, item := range links {
			if !item.playout.due(now) {
				continue
			}

			pcm, played, err := item.playout.play(now)
			if err != nil && client.logger != nil {
				client.logger.Print("ERROR ", err)
			}

			if !played {
				continue
			}

			client.peerPlaybackWrite(item, audioPCMBytes(pcm))
		}
	}
}

func audioTimerChannel(
	timer *time.Timer,
	deadline time.Time,
	active bool,
) <-chan time.Time {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}

	if !active {
		return nil
	}

	timer.Reset(time.Until(deadline))

	return timer.C
}

func (client *client) audioPlayoutDeadline() (time.Time, bool) {
	var earliest time.Time

	found := false

	for _, links := range client.links {
		for _, item := range links {
			deadline, active := item.playout.deadline()
			if active && (!found || deadline.Before(earliest)) {
				earliest = deadline
				found = true
			}
		}
	}

	return earliest, found
}

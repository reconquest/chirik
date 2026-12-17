package main

import "time"

const packetLossWindow = 10 * time.Second

type packetLoss struct {
	packets map[uint64]time.Time
}

func (loss *packetLoss) add(seq uint64, now time.Time) {
	if loss.packets == nil {
		loss.packets = make(map[uint64]time.Time)
	}

	loss.packets[seq] = now
	loss.expire(now)
}

func (loss *packetLoss) percent(now time.Time) float64 {
	loss.expire(now)

	if len(loss.packets) == 0 {
		return 0
	}

	first := ^uint64(0)
	last := uint64(0)

	for seq := range loss.packets {
		if seq < first {
			first = seq
		}

		if seq > last {
			last = seq
		}
	}

	expected := last - first + 1
	missing := expected - uint64(len(loss.packets))

	return float64(missing) * 100 / float64(expected)
}

func (loss *packetLoss) expire(now time.Time) {
	cutoff := now.Add(-packetLossWindow)
	for seq, received := range loss.packets {
		if received.Before(cutoff) {
			delete(loss.packets, seq)
		}
	}
}

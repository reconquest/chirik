package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tphakala/go-opus/opus"

	"chirik/internal/audio"
	"chirik/internal/proto"
)

type audioQualityPlayback struct {
	bytes.Buffer
}

func (*audioQualityPlayback) Close() {}

func TestAudioQuality(t *testing.T) {
	if proto.SampleRate != 48000 || proto.Channels != 1 {
		t.Fatal("audio quality fixture requires 48000 Hz mono PCM")
	}

	reference := audioQualitySignal()
	received, concealed := audioQualityRoundTrip(t, reference, nil)
	if concealed != 0 {
		t.Fatalf("lossless playout concealed %d frames", concealed)
	}
	if len(received) != len(reference) {
		t.Fatalf("received %d bytes, want %d", len(received), len(reference))
	}

	delay := (proto.SampleRate/400 + proto.SampleRate/250) * pcmSampleBytes
	alignedReference := reference[:len(reference)-delay]
	alignedReceived := received[delay:]

	var signal, noise, energy, peak float64
	clipped := 0
	for offset := 0; offset < len(alignedReference); offset += pcmSampleBytes {
		original := float64(
			int16(binary.LittleEndian.Uint16(alignedReference[offset:])),
		)
		sample := int16(binary.LittleEndian.Uint16(alignedReceived[offset:]))
		value := float64(sample)
		difference := original - value
		signal += original * original
		noise += difference * difference
		energy += value * value
		peak = math.Max(peak, math.Abs(value))
		if sample == -32768 || sample == 32767 {
			clipped++
		}
	}

	samples := len(alignedReference) / pcmSampleBytes
	snr := 10 * math.Log10(signal/noise)
	peakDBFS := 20 * math.Log10(peak/32768)
	rmsDBFS := 20 * math.Log10(math.Sqrt(energy/float64(samples))/32768)
	t.Logf(
		"synthetic delay-aligned full-pipeline fidelity: SNR=%.2f dB, "+
			"received peak=%.2f dBFS, RMS=%.2f dBFS, "+
			"clipped=%d, duration=%.2f s",
		snr, peakDBFS, rmsDBFS, clipped,
		float64(samples)/proto.SampleRate,
	)
	if math.IsNaN(snr) || math.IsInf(snr, 0) || snr < 20 {
		t.Errorf("SNR = %v dB, want finite and >= 20 dB", snr)
	}
	if clipped != 0 {
		t.Errorf("clipped output samples = %d, want 0", clipped)
	}
	if energy == 0 {
		t.Error("received output is silent")
	}

	if directory := os.Getenv("CHIRIK_AUDIO_TEST_DIR"); directory != "" {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("create audio artifact directory: %v", err)
		}
		audioQualityWAV(t, filepath.Join(directory, "reference.wav"), reference)
		audioQualityWAV(t, filepath.Join(directory, "received.wav"), received)
	}
}

func TestAudioQualityPacketLoss(t *testing.T) {
	reference := audioQualitySignal()
	payloads := audioQualityEncode(t, reference)
	decoded := audioQualitySkipDecode(t, payloads, nil)

	isolated := make(map[int]bool)
	for sequence := 5; sequence <= 195; sequence += 10 {
		isolated[sequence] = true
	}

	bursts := make(map[int]bool)
	for _, start := range []int{41, 81, 121, 161} {
		for sequence := start; sequence < start+5; sequence++ {
			bursts[sequence] = true
		}
	}

	for _, testcase := range []struct {
		name   string
		losses map[int]bool
	}{
		{name: "isolated", losses: isolated},
		{name: "bursts", losses: bursts},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			received, concealed := audioQualityRoundTrip(
				t, reference, testcase.losses,
			)
			if concealed != uint64(len(testcase.losses)) {
				t.Fatalf("concealed frames = %d, want %d",
					concealed, len(testcase.losses))
			}
			if len(received) != len(reference) {
				t.Fatalf("received %d bytes, want %d",
					len(received), len(reference))
			}

			skipped := audioQualitySkipDecode(t, payloads, testcase.losses)
			receivedSNR := audioQualitySNR(t, decoded, received)
			skippedSNR := audioQualitySNR(t, decoded, skipped)
			t.Logf("%d%% packet loss: PLC SNR=%.2f dB, skipped SNR=%.2f dB",
				len(testcase.losses)*100/(len(reference)/
					(proto.FrameSamples*pcmSampleBytes)),
				receivedSNR, skippedSNR)
			if receivedSNR <= skippedSNR {
				t.Fatalf("PLC SNR %.2f dB does not improve skipped SNR %.2f dB",
					receivedSNR, skippedSNR)
			}

			if directory := os.Getenv("CHIRIK_AUDIO_TEST_DIR"); directory != "" {
				if err := os.MkdirAll(directory, 0o755); err != nil {
					t.Fatalf("create audio artifact directory: %v", err)
				}
				audioQualityWAV(t, filepath.Join(directory,
					"decoded-reference.wav"), decoded)
				audioQualityWAV(t, filepath.Join(directory,
					"received-"+testcase.name+"-loss.wav"), received)
				audioQualityWAV(t, filepath.Join(directory,
					"skipped-"+testcase.name+"-loss.wav"), skipped)
			}
		})
	}
}

func TestAudioPlayoutReorderingAndLateFrames(t *testing.T) {
	frameBytes := proto.FrameSamples * pcmSampleBytes
	signal := audioQualitySignal()[20*frameBytes : 26*frameBytes]
	payloads := audioQualityEncode(t, signal)
	sender, receiver := sessionTestPair(t, 42)
	packets := make([][]byte, len(payloads))
	for index, payload := range payloads {
		packet, err := sender.Seal(proto.Type_Audio, payload)
		if err != nil {
			t.Fatal(err)
		}
		packets[index] = packet
	}

	playback := &audioQualityPlayback{}
	defer playback.Close()
	item := &link{
		state:         linkState_Active,
		audioEligible: true,
		playback:      playback,
	}
	client := &client{links: map[string][]*link{"test": {item}}}
	start := time.Unix(0, 0)

	deliver := func(seq int, now time.Time) {
		t.Helper()
		kind, sequence, payload, err := receiver.Open(packets[seq-1])
		if err != nil {
			t.Fatal(err)
		}
		if kind != proto.Type_Audio || !client.audioReceive(
			item, sequence, payload, now,
		) {
			t.Fatalf("audio packet %d rejected", seq)
		}
	}

	deliver(1, start)
	deliver(3, start.Add(20*time.Millisecond))
	deliver(2, start.Add(61*time.Millisecond))

	client.audioPlayout(start.Add(61 * time.Millisecond))
	client.audioPlayout(start.Add(80 * time.Millisecond))
	client.audioPlayout(start.Add(100 * time.Millisecond))
	if playback.Len() != 3*frameBytes || item.playout.concealedTotal != 0 {
		t.Fatalf("reordered playout = %d bytes, %d concealed",
			playback.Len(), item.playout.concealedTotal)
	}

	deliver(6, start.Add(110*time.Millisecond))
	deliver(4, start.Add(120*time.Millisecond))
	client.audioPlayout(start.Add(120 * time.Millisecond))
	client.audioPlayout(start.Add(140 * time.Millisecond))
	deliver(5, start.Add(141*time.Millisecond))
	client.audioPlayout(start.Add(160 * time.Millisecond))
	if item.playout.lateTotal != 2 || item.playout.concealedTotal != 2 {
		t.Fatalf("final playout = %d late, %d concealed",
			item.playout.lateTotal, item.playout.concealedTotal)
	}

	expected := audioQualityPLCDecode(t, payloads, map[int]bool{4: true, 5: true})
	if !bytes.Equal(playback.Bytes(), expected) {
		t.Fatal("late frame changed ordered PLC decoder output")
	}
}

func TestVoicePlayoutRetainsRetiredSequences(t *testing.T) {
	payload := audioQualityEncode(t, audioQualitySignal())[20]
	start := time.Unix(0, 0)
	var playout voicePlayout
	playout.add(1, payload, start)

	_, played, err := playout.play(start.Add(60 * time.Millisecond))
	if !played || err != nil {
		t.Fatalf("first play = %v, %v", played, err)
	}

	for _, offset := range []int{80, 100, 120, 140, 160} {
		_, played, err = playout.play(start.Add(time.Duration(offset) * time.Millisecond))
		if !played || err != nil {
			t.Fatalf("PLC at %d ms = %v, %v", offset, played, err)
		}
	}

	_, played, err = playout.play(start.Add(180 * time.Millisecond))
	if played || err != nil || playout.active || playout.retiredSeq != 7 {
		t.Fatalf("exhaustion = played %v, err %v, active %v, retired %d",
			played, err, playout.active, playout.retiredSeq)
	}

	playout.add(2, payload, start.Add(181*time.Millisecond))
	if playout.active || playout.lateTotal != 1 {
		t.Fatalf("retired packet revived playout: active=%v late=%d",
			playout.active, playout.lateTotal)
	}

	playout.add(8, payload, start.Add(181*time.Millisecond))
	_, played, err = playout.play(start.Add(241 * time.Millisecond))
	if !played || err != nil || playout.concealedTotal != 5 {
		t.Fatalf("fresh play = %v, %v, concealed %d",
			played, err, playout.concealedTotal)
	}
}

func TestVoicePlayoutWriterClosePreservesRetirement(t *testing.T) {
	playback := &audioQualityPlayback{}
	item := &link{playback: playback}
	item.playout.retiredSeq = 7
	item.playout.nextSeq = 8
	item.playout.active = true

	linkPlaybackStreamClose(item)
	if item.playout.active || item.playout.retiredSeq != 7 {
		t.Fatalf("writer close = active %v, retired %d",
			item.playout.active, item.playout.retiredSeq)
	}

	item.playout.add(7, nil, time.Unix(0, 0))
	if item.playout.active || item.playout.lateTotal != 1 {
		t.Fatal("writer close allowed a retired frame to revive")
	}
}

func TestVoicePlayoutBoundsDescendingPrefill(t *testing.T) {
	payload := audioQualityEncode(t, audioQualitySignal())[20]
	start := time.Unix(0, 0)
	var playout voicePlayout

	for sequence := 16; sequence >= 8; sequence-- {
		playout.add(uint64(sequence), payload, start)
	}

	if len(playout.packets) != voicePacketCapacity || playout.nextSeq != 9 {
		t.Fatalf("prefill = %d packets starting at %d",
			len(playout.packets), playout.nextSeq)
	}
	if _, exists := playout.packets[8]; exists {
		t.Fatal("prefill exceeded its sequence span")
	}
}

func TestVoicePlayoutDropsStalledTimeline(t *testing.T) {
	payload := audioQualityEncode(t, audioQualitySignal())[20]
	start := time.Unix(0, 0)
	var playout voicePlayout
	playout.add(1, payload, start)
	playout.add(2, payload, start.Add(20*time.Millisecond))

	_, played, err := playout.play(start.Add(100 * time.Millisecond))
	if played || err != nil || playout.active || playout.retiredSeq != 2 {
		t.Fatalf("stall = played %v, err %v, active %v, retired %d",
			played, err, playout.active, playout.retiredSeq)
	}

	playout.add(2, payload, start.Add(101*time.Millisecond))
	if playout.active || playout.lateTotal != 1 {
		t.Fatal("stalled packet restarted its old timeline")
	}

	playout.add(3, payload, start.Add(101*time.Millisecond))
	_, played, err = playout.play(start.Add(161 * time.Millisecond))
	if !played || err != nil {
		t.Fatalf("fresh post-stall play = %v, %v", played, err)
	}
}

func TestVoicePlayoutRecoversAfterMalformedFrame(t *testing.T) {
	payloads := audioQualityEncode(t, audioQualitySignal())[20:23]
	start := time.Unix(0, 0)
	var playout voicePlayout
	playout.add(1, payloads[0], start)
	playout.add(2, bytes.Repeat([]byte{0xff}, proto.PlainFrame),
		start.Add(20*time.Millisecond))
	playout.add(4, payloads[1], start.Add(40*time.Millisecond))
	playout.add(5, payloads[2], start.Add(50*time.Millisecond))

	_, played, err := playout.play(start.Add(60 * time.Millisecond))
	if !played || err != nil {
		t.Fatalf("first play = %v, %v", played, err)
	}

	pcm, played, err := playout.play(start.Add(80 * time.Millisecond))
	if !played || err == nil {
		t.Fatalf("malformed play = %v, %v", played, err)
	}
	for _, sample := range pcm {
		if sample != 0 {
			t.Fatal("malformed frame produced non-silent PCM")
		}
	}

	pcm, played, err = playout.play(start.Add(100 * time.Millisecond))
	if !played || err != nil {
		t.Fatalf("post-error gap = %v, %v", played, err)
	}
	for _, sample := range pcm {
		if sample != 0 {
			t.Fatal("unprimed gap produced non-silent PCM")
		}
	}

	for _, offset := range []int{120, 140} {
		_, played, err = playout.play(start.Add(time.Duration(offset) * time.Millisecond))
		if !played || err != nil {
			t.Fatalf("recovery at %d ms = %v, %v", offset, played, err)
		}
	}
	if playout.nextSeq != 6 {
		t.Fatalf("recovery next sequence = %d, want 6", playout.nextSeq)
	}
}

func audioQualitySignal() []byte {
	const (
		samples = 4 * proto.SampleRate
		silence = proto.SampleRate / 10
		ramp    = proto.SampleRate / 5
	)
	pcm := make([]byte, samples*pcmSampleBytes)
	for index := silence; index < samples-silence; index++ {
		progress := math.Min(1, float64(index-silence)/ramp)
		progress = math.Min(progress, float64(samples-silence-1-index)/ramp)
		envelope := 0.5 - 0.5*math.Cos(math.Pi*progress)
		phase := 2 * math.Pi * float64(index-silence) / proto.SampleRate
		value := 0.50*math.Sin(330*phase) + 0.25*math.Sin(770*phase) +
			0.15*math.Sin(1430*phase) + 0.10*math.Sin(2860*phase)
		sample := int16(math.Round(0.65 * 32767 * envelope * value))
		binary.LittleEndian.PutUint16(pcm[index*pcmSampleBytes:], uint16(sample))
	}

	return pcm
}

func audioQualityRoundTrip(
	t *testing.T,
	reference []byte,
	losses map[int]bool,
) ([]byte, uint64) {
	t.Helper()

	frameBytes := proto.FrameSamples * pcmSampleBytes
	if len(reference)%frameBytes != 0 {
		t.Fatal("reference does not contain whole PCM frames")
	}
	sender, receiver := sessionTestPair(t, 41)
	playback := &audioQualityPlayback{}
	defer playback.Close()
	item := &link{
		state:         linkState_Active,
		audioEligible: true,
		playback:      playback,
	}
	var client client
	client.links = map[string][]*link{"test": {item}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	frames := make(chan []byte)
	events := make(chan error, 1)
	done := make(chan struct{})
	var workers sync.WaitGroup
	var muted atomic.Bool
	workers.Add(1)
	go func() {
		defer close(done)
		defer close(frames)
		captureRun(ctx, &workers, events, frames, bytes.NewReader(reference), &muted)
	}()
	defer func() {
		cancel()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
			workers.Wait()
		case <-timer.C:
			t.Error("capture goroutine did not stop")
		}
	}()

	frameCount := 0
	now := time.Unix(0, 0)
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("capture timed out after %d frames", frameCount)
		case payload, ok := <-frames:
			if !ok {
				select {
				case err := <-events:
					if !errors.Is(err, io.EOF) {
						t.Fatalf("capture: %v", err)
					}
				default:
					t.Fatal("capture ended without EOF")
				}
				if frameCount != len(reference)/frameBytes {
					t.Fatalf("captured %d frames, want %d",
						frameCount, len(reference)/frameBytes)
				}
				audioQualityDrain(t, &client, playback, now, len(reference))
				return playback.Bytes(), item.playout.concealedTotal
			}
			frameCount++
			if frameCount > len(reference)/frameBytes {
				t.Fatal("capture produced excess frames")
			}
			if len(payload) != proto.PlainFrame {
				t.Fatalf("frame %d: payload length = %d", frameCount, len(payload))
			}
			packet, err := sender.Seal(proto.Type_Audio, payload)
			if err != nil {
				t.Fatalf("frame %d: seal audio: %v", frameCount, err)
			}
			if len(packet) != proto.AudioPacketBytes || packet[0] != proto.Type_Audio {
				t.Fatalf("frame %d: invalid audio envelope", frameCount)
			}

			now = time.Unix(0, 0).Add(time.Duration(frameCount) *
				voiceFrameDuration)
			client.audioPlayout(now)
			if losses[frameCount] {
				continue
			}

			kind, sequence, opened, err := receiver.Open(packet)
			if err != nil {
				t.Fatalf("frame %d: open audio: %v", frameCount, err)
			}
			if kind != proto.Type_Audio || sequence != uint64(frameCount) ||
				len(opened) != proto.PlainFrame || !bytes.Equal(opened, payload) {
				t.Fatalf("frame %d: invalid decrypted audio frame", frameCount)
			}
			if !client.audioReceive(item, sequence, opened, now) {
				t.Fatalf("frame %d: audioReceive rejected frame", frameCount)
			}
			if frameCount == 1 && playback.Len() != 0 {
				t.Fatal("first frame bypassed playout prefill")
			}
		}
	}
}

func audioQualityDrain(
	t *testing.T,
	client *client,
	playback *audioQualityPlayback,
	now time.Time,
	targetBytes int,
) {
	t.Helper()

	for step := 0; playback.Len() < targetBytes; step++ {
		if step > 1000 {
			t.Fatalf("playout stalled at %d bytes, want %d",
				playback.Len(), targetBytes)
		}

		now = now.Add(5 * time.Millisecond)
		client.audioPlayout(now)
	}

	if playback.Len() != targetBytes {
		t.Fatalf("playout bytes = %d, want %d", playback.Len(), targetBytes)
	}
}

func audioQualityEncode(t *testing.T, reference []byte) [][]byte {
	t.Helper()

	encoder, err := opus.NewEncoder(opus.EncoderConfig{
		SampleRate: proto.SampleRate,
		Channels:   proto.Channels,
		Bitrate:    proto.AudioCodecBitrate,
		CBR:        true,
	})
	if err != nil {
		t.Fatal(err)
	}

	frameBytes := proto.FrameSamples * pcmSampleBytes
	payloads := make([][]byte, 0, len(reference)/frameBytes)
	for offset := 0; offset < len(reference); offset += frameBytes {
		pcm := make([]int16, proto.FrameSamples)
		for index := range pcm {
			pcm[index] = int16(binary.LittleEndian.Uint16(
				reference[offset+pcmSampleBytes*index:],
			))
		}

		payload := make([]byte, proto.PlainFrame)
		encoded, err := encoder.Encode(pcm, payload)
		if err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, payload[:encoded])
	}

	return payloads
}

func audioQualitySkipDecode(
	t *testing.T,
	payloads [][]byte,
	losses map[int]bool,
) []byte {
	t.Helper()

	decoder, err := opus.NewDecoder(proto.SampleRate, proto.Channels)
	if err != nil {
		t.Fatal(err)
	}

	var concealer audio.Concealer
	missing := false
	output := make([]byte, 0, len(payloads)*proto.FrameSamples*pcmSampleBytes)
	for index, payload := range payloads {
		if losses[index+1] {
			output = append(output,
				make([]byte, proto.FrameSamples*pcmSampleBytes)...)
			missing = true

			continue
		}

		pcm := make([]int16, proto.FrameSamples)
		samples, err := decoder.Decode(payload, pcm)
		if err != nil || samples != proto.FrameSamples {
			t.Fatalf("decode frame %d = %d, %v", index+1, samples, err)
		}

		if missing {
			concealer.Recover(pcm)
		} else {
			concealer.Track(pcm)
		}
		missing = false

		for _, sample := range pcm {
			output = binary.LittleEndian.AppendUint16(output, uint16(sample))
		}
	}

	return output
}

func audioQualityPLCDecode(
	t *testing.T,
	payloads [][]byte,
	losses map[int]bool,
) []byte {
	t.Helper()

	decoder, err := opus.NewDecoder(proto.SampleRate, proto.Channels)
	if err != nil {
		t.Fatal(err)
	}

	output := make([]byte, 0, len(payloads)*proto.FrameSamples*pcmSampleBytes)
	for index, payload := range payloads {
		pcm := make([]int16, proto.FrameSamples)
		var samples int
		if losses[index+1] {
			samples, err = decoder.Decode(nil, pcm)
		} else {
			samples, err = decoder.Decode(payload, pcm)
		}
		if err != nil || samples != proto.FrameSamples {
			t.Fatalf("decode frame %d = %d, %v", index+1, samples, err)
		}

		for _, sample := range pcm {
			output = binary.LittleEndian.AppendUint16(output, uint16(sample))
		}
	}

	return output
}

func audioQualitySNR(t *testing.T, reference, received []byte) float64 {
	t.Helper()

	if len(received) != len(reference) {
		t.Fatalf("SNR lengths = %d and %d", len(reference), len(received))
	}

	var signal, noise float64
	for offset := 0; offset < len(reference); offset += pcmSampleBytes {
		original := float64(int16(binary.LittleEndian.Uint16(reference[offset:])))
		sample := float64(int16(binary.LittleEndian.Uint16(received[offset:])))
		difference := original - sample
		signal += original * original
		noise += difference * difference
	}

	return 10 * math.Log10(signal/noise)
}

func audioQualityWAV(t *testing.T, path string, pcm []byte) {
	t.Helper()

	wav := make([]byte, 44+len(pcm))
	copy(wav[0:4], "RIFF")
	binary.LittleEndian.PutUint32(wav[4:8], uint32(len(wav)-8))
	copy(wav[8:16], "WAVEfmt ")
	binary.LittleEndian.PutUint32(wav[16:20], 16)
	binary.LittleEndian.PutUint16(wav[20:22], 1)
	binary.LittleEndian.PutUint16(wav[22:24], proto.Channels)
	binary.LittleEndian.PutUint32(wav[24:28], proto.SampleRate)
	binary.LittleEndian.PutUint32(wav[28:32], proto.SampleRate*pcmSampleBytes)
	binary.LittleEndian.PutUint16(wav[32:34], pcmSampleBytes)
	binary.LittleEndian.PutUint16(wav[34:36], 16)
	copy(wav[36:40], "data")
	binary.LittleEndian.PutUint32(wav[40:44], uint32(len(pcm)))
	copy(wav[44:], pcm)
	if err := os.WriteFile(path, wav, 0o644); err != nil {
		t.Fatalf("write audio artifact %s: %v", path, err)
	}
}

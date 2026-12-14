package shaper

import (
	"context"
	"testing"
	"time"
)

func TestTokenBucketRateAccuracy(t *testing.T) {
	const targetRate = 200 * 1024 // 200 KB/s
	tb := NewTokenBucket(targetRate)

	ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
	defer cancel()

	// Drain initial burst first so steady-state pacing is measured cleanly.
	_ = tb.Wait(ctx, minBurstBytes/2)

	start := time.Now()
	const pktSize = 1400
	var sent int64
	for tb.Wait(ctx, pktSize) {
		sent += pktSize
	}
	elapsed := time.Since(start).Seconds()
	if elapsed < 0.25 {
		t.Fatalf("test ran too short: %v", elapsed)
	}

	measured := float64(sent) / elapsed
	// Allow generous +/- 25% tolerance for Windows timer granularity (~15.6ms) plus initial burst.
	low := float64(targetRate) * 0.70
	high := float64(targetRate) * 1.35
	if measured < low || measured > high {
		t.Fatalf("measured throughput %.0f B/s outside [%.0f, %.0f] (sent=%d in %.3fs)", measured, low, high, sent, elapsed)
	}
}

func TestTokenBucketUnlimitedAndCancel(t *testing.T) {
	tb := NewTokenBucket(0)
	if !tb.Wait(context.Background(), 100000) {
		t.Fatalf("unlimited bucket should return immediately")
	}

	tb.SetRate(100) // tiny rate
	// Drain initial half-burst tokens (8192 bytes)
	_ = tb.Wait(context.Background(), minBurstBytes/2)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if tb.Wait(ctx, 4096) {
		t.Fatalf("expected false when context already cancelled")
	}
}

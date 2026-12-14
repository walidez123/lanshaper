package shaper

import (
	"context"
	"sync"
	"time"
)

const minBurstBytes = 16 * 1024

// TokenBucket paces packet transmission to a target byte/sec rate.
type TokenBucket struct {
	mu          sync.Mutex
	rateBps     int64
	burstBytes  float64
	tokens      float64
	lastRefill  time.Time
}

// NewTokenBucket creates a token bucket initialized at bytesPerSec (<= 0 means unlimited).
func NewTokenBucket(bytesPerSec int64) *TokenBucket {
	tb := &TokenBucket{
		lastRefill: time.Now(),
	}
	tb.SetRate(bytesPerSec)
	return tb
}

// SetRate updates the target rate in bytes/sec (<= 0 disables limiting).
func (tb *TokenBucket) SetRate(bytesPerSec int64) {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	tb.rateBps = bytesPerSec
	if bytesPerSec <= 0 {
		tb.burstBytes = 0
		tb.tokens = 0
		return
	}
	burst := float64(bytesPerSec) / 4.0 // 250ms burst window
	if burst < minBurstBytes {
		burst = minBurstBytes
	}
	tb.burstBytes = burst
	if tb.tokens > tb.burstBytes {
		tb.tokens = tb.burstBytes
	} else if tb.tokens <= 0 {
		// Start with half-burst so initial packets flow smoothly without big spikes.
		tb.tokens = tb.burstBytes * 0.5
	}
	tb.lastRefill = time.Now()
}

// Rate returns the current rate limit in bytes/sec (<= 0 means unlimited).
func (tb *TokenBucket) Rate() int64 {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.rateBps
}

// Wait blocks until n bytes of tokens are available or ctx is cancelled.
// Returns false if ctx was cancelled before tokens became available.
func (tb *TokenBucket) Wait(ctx context.Context, n int) bool {
	if n <= 0 {
		return true
	}
	for {
		if ctx.Err() != nil {
			return false
		}
		tb.mu.Lock()
		if tb.rateBps <= 0 {
			tb.mu.Unlock()
			return true
		}

		now := time.Now()
		elapsed := now.Sub(tb.lastRefill).Seconds()
		if elapsed > 0 {
			tb.tokens += elapsed * float64(tb.rateBps)
			if tb.tokens > tb.burstBytes {
				tb.tokens = tb.burstBytes
			}
			tb.lastRefill = now
		}

		need := float64(n)
		if tb.tokens >= need {
			tb.tokens -= need
			tb.mu.Unlock()
			return true
		}

		deficit := need - tb.tokens
		waitDur := time.Duration((deficit / float64(tb.rateBps)) * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		tb.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

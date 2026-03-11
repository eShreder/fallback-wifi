package push

import (
	"sync"
	"time"
)

const (
	maxHandshakeFailures = 5
	rateLimitWindow      = 60 * time.Second
	maxTrackedDevices    = 1000
)

// handshakeRateLimit tracks per-device handshake failures and blocks
// devices that exceed maxHandshakeFailures within rateLimitWindow.
type handshakeRateLimit struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	now      func() time.Time // for testing; defaults to time.Now
}

func newHandshakeRateLimit() *handshakeRateLimit {
	return &handshakeRateLimit{
		failures: make(map[string][]time.Time),
		now:      time.Now,
	}
}

// isBlocked returns true if the device has reached the failure limit.
func (r *handshakeRateLimit) isBlocked(device string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.cleanupLocked(device)
	return len(r.failures[device]) >= maxHandshakeFailures
}

// recordFailure records a failed handshake attempt for the device.
// If the map exceeds maxTrackedDevices, a full sweep removes expired entries.
func (r *handshakeRateLimit) recordFailure(device string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.failures) >= maxTrackedDevices {
		r.sweepAllLocked()
	}
	if len(r.failures) >= maxTrackedDevices {
		// Still at capacity after sweep — skip recording to bound memory
		return
	}
	r.cleanupLocked(device)
	r.failures[device] = append(r.failures[device], r.now())
}

// sweepAllLocked iterates all devices and removes expired entries to bound
// memory growth under adversarial conditions (many unique device addresses).
// Must be called with r.mu held.
func (r *handshakeRateLimit) sweepAllLocked() {
	cutoff := r.now().Add(-rateLimitWindow)
	for device, times := range r.failures {
		n := 0
		for _, t := range times {
			if t.After(cutoff) {
				times[n] = t
				n++
			}
		}
		if n == 0 {
			delete(r.failures, device)
		} else {
			r.failures[device] = times[:n]
		}
	}
}

// cleanupLocked removes entries older than rateLimitWindow for the given device.
// Must be called with r.mu held.
func (r *handshakeRateLimit) cleanupLocked(device string) {
	times, ok := r.failures[device]
	if !ok {
		return
	}
	cutoff := r.now().Add(-rateLimitWindow)
	n := 0
	for _, t := range times {
		if t.After(cutoff) {
			times[n] = t
			n++
		}
	}
	if n == 0 {
		delete(r.failures, device)
	} else {
		r.failures[device] = times[:n]
	}
}

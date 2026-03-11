package push

import (
	"testing"
	"time"
)

func TestHandshakeRateLimit_AllowsUnderLimit(t *testing.T) {
	rl := newHandshakeRateLimit()
	device := "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"

	for i := 0; i < maxHandshakeFailures-1; i++ {
		rl.recordFailure(device)
	}

	if rl.isBlocked(device) {
		t.Error("device should not be blocked under failure limit")
	}
}

func TestHandshakeRateLimit_BlocksAtLimit(t *testing.T) {
	rl := newHandshakeRateLimit()
	device := "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"

	for i := 0; i < maxHandshakeFailures; i++ {
		rl.recordFailure(device)
	}

	if !rl.isBlocked(device) {
		t.Error("device should be blocked at failure limit")
	}
}

func TestHandshakeRateLimit_ExpiresAfterWindow(t *testing.T) {
	now := time.Now()
	rl := newHandshakeRateLimit()
	rl.now = func() time.Time { return now }

	device := "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"

	for i := 0; i < maxHandshakeFailures; i++ {
		rl.recordFailure(device)
	}

	if !rl.isBlocked(device) {
		t.Fatal("device should be blocked initially")
	}

	// Advance past the window
	rl.now = func() time.Time { return now.Add(rateLimitWindow + time.Second) }

	if rl.isBlocked(device) {
		t.Error("device should be unblocked after rate limit window expires")
	}
}

func TestHandshakeRateLimit_IndependentDevices(t *testing.T) {
	rl := newHandshakeRateLimit()
	dev1 := "/org/bluez/hci0/dev_11_22_33_44_55_66"
	dev2 := "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"

	for i := 0; i < maxHandshakeFailures; i++ {
		rl.recordFailure(dev1)
	}

	if !rl.isBlocked(dev1) {
		t.Error("dev1 should be blocked")
	}
	if rl.isBlocked(dev2) {
		t.Error("dev2 should not be blocked")
	}
}

func TestHandshakeRateLimit_CleanupAll(t *testing.T) {
	now := time.Now()
	rl := newHandshakeRateLimit()
	rl.now = func() time.Time { return now }

	dev1 := "dev1"
	dev2 := "dev2"

	for i := 0; i < maxHandshakeFailures; i++ {
		rl.recordFailure(dev1)
		rl.recordFailure(dev2)
	}

	// Advance past window and cleanup
	rl.now = func() time.Time { return now.Add(rateLimitWindow + time.Second) }
	rl.cleanupAll()

	rl.mu.Lock()
	remaining := len(rl.failures)
	rl.mu.Unlock()

	if remaining != 0 {
		t.Errorf("expected 0 entries after cleanup, got %d", remaining)
	}
}

func TestHandshakeRateLimit_PartialExpiry(t *testing.T) {
	now := time.Now()
	rl := newHandshakeRateLimit()
	rl.now = func() time.Time { return now }

	device := "dev1"

	// Record 3 failures at time 0
	for i := 0; i < 3; i++ {
		rl.recordFailure(device)
	}

	// Advance 30s and record 2 more
	rl.now = func() time.Time { return now.Add(30 * time.Second) }
	for i := 0; i < 2; i++ {
		rl.recordFailure(device)
	}

	// All 5 in window -> blocked
	if !rl.isBlocked(device) {
		t.Fatal("should be blocked with 5 failures in window")
	}

	// Advance to 61s — first 3 expire, 2 remain
	rl.now = func() time.Time { return now.Add(rateLimitWindow + time.Second) }

	if rl.isBlocked(device) {
		t.Error("should be unblocked after early failures expire")
	}
}

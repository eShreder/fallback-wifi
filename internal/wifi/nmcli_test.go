package wifi

import (
	"testing"
	"time"
)

func TestCmdTimeoutConstant(t *testing.T) {
	if cmdTimeout != 15*time.Second {
		t.Errorf("cmdTimeout = %v, want 15s", cmdTimeout)
	}
}

package engine

import (
	"testing"
	"time"
)

func TestLaunchTimeout(t *testing.T) {
	if got := LaunchTimeout(Options{}); got != 3*time.Second {
		t.Errorf("no proxy = %s", got)
	}
	if got := LaunchTimeout(Options{Proxy: "http://127.0.0.1:8080"}); got != 20*time.Second {
		t.Errorf("proxy = %s", got)
	}
}

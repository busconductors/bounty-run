package runstore

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// An exited process stays queryable while anyone holds a handle to it (here
// exec.Cmd, until Wait). It must not read as alive.
func TestAliveExitedProcessWithOpenHandle(t *testing.T) {
	c := exec.Command(os.Args[0], "-test.run=^$")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Wait() })
	pid := c.Process.Pid
	start, err := PIDStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for Alive(pid, start) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if Alive(pid, start) {
		t.Fatal("exited process reads as alive")
	}
	if got, err := PIDStart(pid); err != nil || got != start {
		t.Fatalf("PIDStart of exited process = %d, %v; want %d", got, err, start)
	}
}

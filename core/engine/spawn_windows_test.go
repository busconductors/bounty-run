package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/busconductors/bounty-run/core/runstore"
)

// TestHelperProcess is not a test: it is the process tree for the test below.
// The "parent" starts a "child" and records its pid; both then sleep.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("ENGINE_HELPER") {
	case "parent":
		c := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		c.Env = append(os.Environ(), "ENGINE_HELPER=child")
		if err := c.Start(); err != nil {
			os.Exit(1)
		}
		_ = os.WriteFile(os.Getenv("ENGINE_HELPER_PID"), []byte(strconv.Itoa(c.Process.Pid)+"\n"), 0o644)
		time.Sleep(time.Minute)
	case "child":
		time.Sleep(time.Minute)
	}
}

func TestHardKillKillsProcessTree(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	pid, err := SpawnEnv(os.Args[0], []string{"-test.run=^TestHelperProcess$"}, dir,
		[]string{"ENGINE_HELPER=parent", "ENGINE_HELPER_PID=" + pidFile})
	if err != nil {
		t.Fatal(err)
	}
	start, err := runstore.PIDStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	info := runstore.RunInfo{Dir: dir, PID: pid, PIDStart: start}
	t.Cleanup(func() { _ = HardKill(info, dir) })
	var child int
	for deadline := time.Now().Add(10 * time.Second); child == 0; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil && len(b) > 1 {
			child, _ = strconv.Atoi(string(b[:len(b)-1]))
		}
		if time.Now().After(deadline) {
			t.Fatal("helper child never started")
		}
	}
	childStart, err := runstore.PIDStart(child)
	if err != nil {
		t.Fatal(err)
	}
	if err := HardKill(info, dir); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]runstore.RunInfo{"engine": info, "child": {PID: child, PIDStart: childStart}} {
		deadline := time.Now().Add(5 * time.Second)
		for runstore.Alive(p.PID, p.PIDStart) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if runstore.Alive(p.PID, p.PIDStart) {
			t.Errorf("%s still alive", name)
		}
	}
}

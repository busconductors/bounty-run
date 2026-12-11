//go:build !windows

package ui

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/teatest/v2"
)

func TestMonitorHardKillKillsEngine(t *testing.T) {
	dir := runningDir(t)
	c := exec.Command("sleep", "60")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
	waited := make(chan struct{})
	go func() { _ = c.Wait(); close(waited) }()
	writeRunJSON(t, dir, pid, pidStartOf(t, pid))

	tm := startControlMonitor(t, dir, 50*time.Millisecond)
	tm.Send(key('K')) // no banner yet: ignored
	select {
	case <-waited:
		t.Fatal("K killed without the banner")
	case <-time.After(300 * time.Millisecond):
	}
	tm.Send(key('c'))
	tm.Send(key('y'))
	teatest.WaitFor(t, tm.Output(), contains("K to hard kill"), teatest.WithDuration(5*time.Second))
	tm.Send(key('K'))
	select {
	case <-waited:
	case <-time.After(3 * time.Second):
		t.Fatal("engine not killed")
	}
	teatest.WaitFor(t, tm.Output(), contains("hard kill sent"), teatest.WithDuration(5*time.Second))
	tm.Send(key('s'))
	tm.Send(key('c'))
	v := finalView(t, tm)
	for _, w := range []string{"hard kill sent", "acme.com ─ killed"} {
		if !strings.Contains(v, w) {
			t.Fatalf("missing %q\n%s", w, v)
		}
	}
	for _, bad := range []string{"y/n", "s skip", "K to hard kill"} {
		if strings.Contains(v, bad) {
			t.Fatalf("%q offered after kill\n%s", bad, v)
		}
	}
}

func TestMonitorDetectsCrashWhileAttached(t *testing.T) {
	dir := runningDir(t)
	c := exec.Command("sleep", "60")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
	go func() { _ = c.Wait() }()
	writeRunJSON(t, dir, pid, pidStartOf(t, pid))

	tm := startControlMonitor(t, dir, time.Hour)
	tm.Send(key('c'))
	teatest.WaitFor(t, tm.Output(), contains("cancel run? y/n"), teatest.WithDuration(5*time.Second))
	_ = syscall.Kill(pid, syscall.SIGKILL) // the engine dies without run_end
	teatest.WaitFor(t, tm.Output(), contains("crashed"), teatest.WithDuration(5*time.Second))
	tm.Send(key('y')) // the stale prompt was withdrawn: no control write
	assertNoControl(t, finalView(t, tm), dir)
}

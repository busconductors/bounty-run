//go:build !windows

package engine

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/busconductors/bounty-run/core/runstore"
)

func killOnCleanup(t *testing.T, pid int) {
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL); _ = syscall.Kill(pid, syscall.SIGKILL) })
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-engine.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// Fake engine finds the events path as the arg following --events (ruling R3).
const findEvents = `ev=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--events" ]; then ev="$a"; fi
  prev="$a"
done
`

func sessionID(t *testing.T, pid int) int {
	t.Helper()
	if runtime.GOOS == "darwin" {
		// macOS has no /proc and ps exposes no session-id column. A setsid leader
		// (what Spawn makes the engine) has pgid == pid, so pgid is a faithful
		// proxy for the detachment this test checks.
		out, err := exec.Command("/bin/ps", "-o", "pgid=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	n, _ := strconv.Atoi(f[3]) // field 6 = session
	return n
}

func TestSpawnDetachedAndWaitStarted(t *testing.T) {
	dir := t.TempDir()
	bin := writeScript(t, findEvents+`echo '{"v":1,"t":1,"type":"run_start","target":"a.com"}' >> "$ev"
sleep 5
`)
	pid, err := Spawn(bin, Argv(Options{Target: "a.com"}, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	killOnCleanup(t, pid)
	if err := WaitStarted(dir, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if sid, mine := sessionID(t, pid), sessionID(t, os.Getpid()); sid == mine || sid != pid {
		t.Errorf("session id = %d, test = %d, pid = %d", sid, mine, pid)
	}
}

func TestWaitStartedTimeoutShowsLog(t *testing.T) {
	dir := t.TempDir()
	bin := writeScript(t, "echo boom\nexit 1\n")
	pid, err := Spawn(bin, Argv(Options{Target: "a.com"}, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	killOnCleanup(t, pid)
	err = WaitStarted(dir, 500*time.Millisecond)
	if !errors.Is(err, ErrNoStart) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("message lacks log: %v", err)
	}
}

func startGroup(t *testing.T) int {
	t.Helper()
	c := exec.Command("sleep", "60")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	killOnCleanup(t, pid)
	go func() { _ = c.Wait() }()
	return pid
}

func pidStart(t *testing.T, pid int) int64 {
	t.Helper()
	st, err := runstore.PIDStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func waitGone(t *testing.T, sig func() error, what string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for sig() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sig() == nil {
		t.Errorf("%s still alive", what)
	}
}

func alive(sig func() error) bool { return sig() == nil }

func TestHardKillKillsRecordedPgids(t *testing.T) {
	dir := t.TempDir()
	a := startGroup(t)
	time.Sleep(30 * time.Millisecond) // b starts at a later clock tick than a
	b := startGroup(t)
	if err := os.WriteFile(filepath.Join(dir, "pids"), []byte("garbage\n"+strconv.Itoa(b)+"\n\n12x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info := runstore.RunInfo{PID: a, PGID: a, PIDStart: pidStart(t, a)}
	if err := HardKill(info, dir); err != nil {
		t.Fatal(err)
	}
	for _, g := range []int{a, b} {
		waitGone(t, func() error { return syscall.Kill(-g, 0) }, "pgid "+strconv.Itoa(g))
	}
	// Already-dead groups are not an error; pgid <= 1 is never signalled.
	if err := HardKill(info, dir); err != nil {
		t.Errorf("second kill: %v", err)
	}
	if err := HardKill(runstore.RunInfo{PID: 1, PGID: 1}, t.TempDir()); err != nil {
		t.Errorf("pgid 1: %v", err)
	}
}

// tolerableKillErr classifies a failed kill: ESRCH is always benign (already
// gone); EPERM is benign only when a fresh check confirms the target is gone
// (macOS returns EPERM, not ESRCH, for a group that exited under us), so a real
// permission error on a live target still surfaces.
func TestTolerableKillErr(t *testing.T) {
	gone := func() bool { return true }
	live := func() bool { return false }
	if !tolerableKillErr(syscall.ESRCH, live) {
		t.Error("ESRCH is always tolerable (already gone)")
	}
	if !tolerableKillErr(syscall.EPERM, gone) {
		t.Error("EPERM on a confirmed-gone target must be tolerated")
	}
	if tolerableKillErr(syscall.EPERM, live) {
		t.Error("EPERM on a live target must surface, not be swallowed")
	}
	if tolerableKillErr(syscall.EINVAL, gone) {
		t.Error("errors other than ESRCH/EPERM must surface")
	}
}

// A recorded pgid whose only member started before the engine is a reused
// number belonging to some unrelated job: it must not be signalled.
func TestHardKillSkipsGroupsOlderThanEngine(t *testing.T) {
	dir := t.TempDir()
	old := startGroup(t)
	// old and fresh must land in different start-time ticks. Linux stat is
	// 10ms-granular, but macOS lstart is whole-second — so on darwin sleep past
	// a second boundary (cancel discrimination is second-granular there).
	gap := 30 * time.Millisecond
	if runtime.GOOS == "darwin" {
		gap = 1100 * time.Millisecond
	}
	time.Sleep(gap)
	fresh := startGroup(t)
	if err := os.WriteFile(filepath.Join(dir, "pids"), []byte(strconv.Itoa(old)+"\n"+strconv.Itoa(fresh)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The (dead) engine started after old and no later than fresh.
	info := runstore.RunInfo{PID: 999999999, PGID: 999999999, PIDStart: pidStart(t, old) + 1}
	if err := HardKill(info, dir); err != nil {
		t.Fatal(err)
	}
	waitGone(t, func() error { return syscall.Kill(-fresh, 0) }, "qualifying group")
	if !alive(func() error { return syscall.Kill(-old, 0) }) {
		t.Fatal("group whose only member predates the engine was killed")
	}
}

// An engine that does not lead its process group is killed alone; the group
// (e.g. the user's shell job) survives.
func TestHardKillNonLeaderKillsOnlyPid(t *testing.T) {
	leader := exec.Command("sleep", "60")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	lp := leader.Process.Pid
	killOnCleanup(t, lp)
	go func() { _ = leader.Wait() }()
	eng := exec.Command("sleep", "60")
	eng.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: lp}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	ep := eng.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(ep, syscall.SIGKILL) })
	waited := make(chan struct{})
	go func() { _ = eng.Wait(); close(waited) }()

	info := runstore.RunInfo{PID: ep, PGID: lp, PIDStart: pidStart(t, ep)}
	if err := HardKill(info, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		t.Fatal("engine pid not killed")
	}
	if syscall.Kill(lp, 0) != nil {
		t.Fatal("group leader killed")
	}
	// A dead (or reused) engine pid is not signalled either.
	info.PIDStart++
	if err := HardKill(info, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestHardKillSparesOwnGroup(t *testing.T) {
	dir := t.TempDir()
	own := syscall.Getpgrp()
	if err := os.WriteFile(filepath.Join(dir, "pids"), []byte(strconv.Itoa(own)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := HardKill(runstore.RunInfo{PGID: own}, dir); err != nil {
		t.Fatal(err)
	}
	// still alive if we get here
}

func TestSpawnEnvPassesProxy(t *testing.T) {
	dir := t.TempDir()
	bin := writeScript(t, findEvents+`echo "$BOUNTY_RUN_PROXY" > "$(dirname "$ev")/proxy.seen"
echo '{"v":1,"t":1,"type":"run_start","target":"a.com"}' >> "$ev"
sleep 5
`)
	o := Options{Target: "a.com", Proxy: "http://u:p@127.0.0.1:8080"}
	pid, err := SpawnEnv(bin, Argv(o, dir), dir, ProxyEnv(o))
	if err != nil {
		t.Fatal(err)
	}
	killOnCleanup(t, pid)
	if err := WaitStarted(dir, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "proxy.seen"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != o.Proxy {
		t.Errorf("child BOUNTY_RUN_PROXY = %q", got)
	}
	cmdline, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if strings.Contains(string(cmdline), "u:p@") {
		t.Errorf("proxy in cmdline: %q", cmdline)
	}
}

func TestSpawnDoesNotInheritHeadersEnv(t *testing.T) {
	t.Setenv(HeadersEnvVar, `["Leak: me"]`)
	t.Setenv(ProxyEnvVar, "http://inherited:1")
	dir := t.TempDir()
	bin := writeScript(t, findEvents+`echo "H=[$BOUNTY_RUN_HEADERS] P=[$BOUNTY_RUN_PROXY]" > "$(dirname "$ev")/env.seen"
echo '{"v":1,"t":1,"type":"run_start","target":"a.com"}' >> "$ev"
sleep 5
`)
	o := Options{Target: "a.com"}
	pid, err := SpawnEnv(bin, Argv(o, dir), dir, SpawnEnvFor(o))
	if err != nil {
		t.Fatal(err)
	}
	killOnCleanup(t, pid)
	if err := WaitStarted(dir, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "env.seen"))
	// Headers must not leak; the inherited proxy behaviour is unchanged.
	if strings.TrimSpace(string(got)) != "H=[] P=[http://inherited:1]" {
		t.Errorf("child env = %q", got)
	}
}

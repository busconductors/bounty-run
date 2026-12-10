package engine

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/busconductors/bounty-run/core/runstore"
)

func TestClassifyTarget(t *testing.T) {
	cases := []struct {
		in, kind, val string
		ok            bool
	}{
		{"10.0.0.5", "ip", "10.0.0.5", true},
		{"10.0.0.0/24", "cidr", "10.0.0.0/24", true},
		{"10.0.0.5/24", "cidr", "10.0.0.0/24", true}, // normalized
		{"Example.COM", "domain", "example.com", true},
		{"https://sub.example.com/x", "domain", "sub.example.com", true},
		{"10.0.0.5/33", "", "", false},   // malformed -> error
		{"2001:db8::/32", "", "", false}, // IPv6 -> error
		{"::1", "", "", false},
		{"not a target", "", "", false},
	}
	for _, c := range cases {
		kind, val, err := ClassifyTarget(c.in)
		if c.ok != (err == nil) || (c.ok && (kind != c.kind || val != c.val)) {
			t.Fatalf("ClassifyTarget(%q) = (%q,%q,%v)", c.in, kind, val, err)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	ok := map[string]string{
		"Example.COM":          "example.com",
		"  a.com  ":            "a.com",
		"https://a.com/x?y":    "a.com",
		"HTTP://A.com":         "a.com",
		"a.com.":               "a.com",
		"a.com:8443":           "a.com",
		"https://a.com:8443/p": "a.com",
		"sub.a-b.example.org":  "sub.a-b.example.org",
		"1.2.3.4:80":           "1.2.3.4", // IPs match the Python regex too
	}
	for in, want := range ok {
		got, err := NormalizeTarget(in)
		if err != nil || got != want {
			t.Errorf("NormalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "   ", "not a domain", "localhost", "-a.com", "a-.com", "a..com", "https://", "a_b.com", "user@a.com"} {
		if got, err := NormalizeTarget(in); err == nil {
			t.Errorf("NormalizeTarget(%q) = %q; want error", in, got)
		}
	}
}

func TestNewRunDirUnique(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 8, 12, 30, 45, 0, time.UTC)
	d1, err := NewRunDir(root, "a.com", now)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != filepath.Join(root, "a.com", "20261108-123045") {
		t.Errorf("d1 = %s", d1)
	}
	d2, err := NewRunDir(root, "a.com", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(d2, "-2") || d2 == d1 {
		t.Errorf("d2 = %s", d2)
	}
	d3, _ := NewRunDir(root, "a.com", now)
	if !strings.HasSuffix(d3, "-3") {
		t.Errorf("d3 = %s", d3)
	}
}

func TestArgv(t *testing.T) {
	a := Argv(Options{Target: "a.com", TLS: true, Skip: []string{"dork", "param"}}, "/r/d")
	if a[0] != "a.com" {
		t.Errorf("a[0] = %s", a[0])
	}
	for _, p := range [][]string{{"-o", "/r/d"}, {"--events", "/r/d/events.jsonl"}, {"--skip", "dork,param"}} {
		i := slices.Index(a, p[0])
		if i < 0 || i+1 >= len(a) || a[i+1] != p[1] {
			t.Errorf("missing %v in %v", p, a)
		}
	}
	for _, f := range []string{"--tls", "--no-banner"} {
		if !slices.Contains(a, f) {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"--timeout", "--max-param-urls", "--amass", "--nmap-full", "--allow-private", "--allow-public"} {
		if slices.Contains(a, f) {
			t.Errorf("unexpected %s in %v", f, a)
		}
	}
	b := Argv(Options{Target: "a.com", Timeout: 30, MaxParamURLs: 5, Amass: true, Nikto: true, Nmap: true, Metis: true, Headi: true, Noauth: true, NmapFull: true}, "/d")
	for _, f := range []string{"--timeout", "--max-param-urls", "--amass", "--nikto", "--nmap", "--metis", "--headi", "--noauth", "--nmap-full"} {
		if !slices.Contains(b, f) {
			t.Errorf("missing %s in %v", f, b)
		}
	}
}

func TestArgvNmapFullNeedsNmap(t *testing.T) {
	if a := Argv(Options{Target: "a.com", NmapFull: true}, "/d"); slices.Contains(a, "--nmap-full") {
		t.Errorf("--nmap-full without --nmap: %v", a)
	}
}

func TestArgvNaabuNeedsNmap(t *testing.T) {
	if a := Argv(Options{Target: "a.com", Naabu: true}, "/d"); slices.Contains(a, "--naabu") {
		t.Errorf("--naabu without --nmap: %v", a)
	}
	if a := Argv(Options{Target: "a.com", Nmap: true, Naabu: true}, "/d"); !slices.Contains(a, "--naabu") {
		t.Errorf("--naabu with --nmap missing: %v", a)
	}
}

func TestArgvShots(t *testing.T) {
	if a := Argv(Options{Target: "a.com"}, "/d"); slices.Contains(a, "--shots") {
		t.Errorf("--shots emitted by default: %v", a)
	}
	if a := Argv(Options{Target: "a.com", Shots: true}, "/d"); !slices.Contains(a, "--shots") {
		t.Errorf("--shots missing: %v", a)
	}
}

func TestDeepPresetContainsShots(t *testing.T) {
	for _, p := range Presets() {
		has := slices.Contains(p.Stages, "shots")
		if has != (p.ID == "deep") {
			t.Errorf("preset %s contains shots = %v", p.ID, has)
		}
	}
}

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

func TestControlAtomic(t *testing.T) {
	dir := t.TempDir()
	if err := Skip(dir, "vuln"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "control"))
	if string(b) != "skip vuln\n" {
		t.Errorf("control = %q", b)
	}
	if err := Cancel(dir); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "control"))
	if string(b) != "skip vuln\ncancel\n" {
		t.Errorf("control = %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("leftover temp files: %v", ents)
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

func TestControlAppends(t *testing.T) {
	dir := t.TempDir()
	_ = Skip(dir, "vuln")
	_ = Cancel(dir)
	b, _ := os.ReadFile(filepath.Join(dir, "control"))
	if string(b) != "skip vuln\ncancel\n" {
		t.Errorf("control = %q", b)
	}
	d2 := t.TempDir()
	_ = Cancel(d2)
	_ = Skip(d2, "nikto")
	b, _ = os.ReadFile(filepath.Join(d2, "control"))
	if string(b) != "cancel\nskip nikto\n" {
		t.Errorf("control = %q", b)
	}
}

func TestControlConcurrentWritesKeepBoth(t *testing.T) {
	for range 1000 {
		dir := t.TempDir()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = Skip(dir, "vuln") }()
		go func() { defer wg.Done(); _ = Cancel(dir) }()
		wg.Wait()
		b, _ := os.ReadFile(filepath.Join(dir, "control"))
		if s := string(b); s != "skip vuln\ncancel\n" && s != "cancel\nskip vuln\n" {
			t.Fatalf("control = %q", s)
		}
	}
}

func TestNewRunDirSanitizesCIDRTarget(t *testing.T) {
	root := t.TempDir()
	dir, err := NewRunDir(root, "10.0.0.0/24", time.Date(2026, 11, 30, 1, 2, 3, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	// single sanitized leaf under root, not nested under "24"
	if filepath.Dir(filepath.Dir(dir)) != root {
		t.Fatalf("nested run dir: %s", dir)
	}
	if strings.Contains(dir, "/24/") || filepath.Base(filepath.Dir(dir)) != "10.0.0.0-24" {
		t.Fatalf("unsanitized leaf: %s", dir)
	}
}

func TestArgvSvcenum(t *testing.T) {
	if a := Argv(Options{Target: "a.com"}, "/d"); slices.Contains(a, "--svcenum") {
		t.Errorf("--svcenum emitted by default: %v", a)
	}
	if a := Argv(Options{Target: "a.com", Svcenum: true}, "/d"); !slices.Contains(a, "--svcenum") {
		t.Errorf("--svcenum missing: %v", a)
	}
	for _, a := range Argv(maxOptions(), "/d") {
		if a == "--svcenum-checks" {
			t.Errorf("--svcenum-checks is engine-only: %v", a)
		}
	}
}

func TestDeepPresetContainsSvcenum(t *testing.T) {
	for _, p := range Presets() {
		has := slices.Contains(p.Stages, "svcenum")
		if has != (p.ID == "deep") {
			t.Errorf("preset %s contains svcenum = %v", p.ID, has)
		}
	}
}

//go:build !windows

package ui

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/exp/teatest/v2"

	"github.com/busconductors/bounty-run/core/engine"
	"github.com/busconductors/bounty-run/core/runstore"
)

// fakeEngine writes a script that records its pid, appends run_start to the
// file after --events and sleeps (ruling R4: same behaviour as Task 11's fake).
func fakeEngine(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-engine.sh")
	body := `#!/bin/sh
ev=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--events" ]; then ev="$a"; fi
  prev="$a"
done
echo $$ > "$(dirname "$ev")/fake.pid"
echo '{"v":1,"t":1,"type":"run_start","target":"example.com","stages":["subs"]}' >> "$ev"
sleep 10
`
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLaunchBlockedAtCap(t *testing.T) {
	root := t.TempDir()
	ps, err := runstore.PIDStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for i := range 3 {
		writeRun(t, root, "busy"+strconv.Itoa(i)+".example.com", "1", os.Getpid(), ps, now,
			`{"v":1,"t":1,"type":"run_start"}`)
	}
	tm := startLaunch(t, Config{OutputsRoot: root, EngineBin: fakeEngine(t)})
	submitForm(tm, "example.com")
	teatest.WaitFor(t, tm.Output(), contains("3 runs already active"), teatest.WithDuration(5*time.Second))
	r := finalRoot(t, tm)
	if r.Screen() != "launch" {
		t.Fatalf("screen = %s", r.Screen())
	}
	if _, err := os.Stat(filepath.Join(root, "example.com")); !os.IsNotExist(err) {
		t.Fatalf("a run dir was created: %v", err)
	}
}

func TestLaunchInvalidTarget(t *testing.T) {
	root := t.TempDir()
	tm := startLaunch(t, Config{OutputsRoot: root, EngineBin: fakeEngine(t)})
	submitForm(tm, "not a domain")
	teatest.WaitFor(t, tm.Output(), contains("not a valid domain"), teatest.WithDuration(5*time.Second))
	r := finalRoot(t, tm)
	if r.Screen() != "launch" {
		t.Fatalf("screen = %s", r.Screen())
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Fatalf("spawned anyway: %v", ents)
	}
}

func TestLaunchSpawnsAndAttaches(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { // kill the fake engine even if the test fails
		pids, _ := filepath.Glob(filepath.Join(root, "example.com", "*", "fake.pid"))
		for _, p := range pids {
			b, _ := os.ReadFile(p)
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}
	})
	tm := startLaunch(t, Config{OutputsRoot: root, EngineBin: fakeEngine(t)})
	submitForm(tm, "HTTPS://Example.COM/path")
	teatest.WaitFor(t, tm.Output(), contains("example.com ─ running"), teatest.WithDuration(8*time.Second))
	r := finalRoot(t, tm)
	if r.Screen() != "monitor" || r.monitor == nil {
		t.Fatalf("screen = %s", r.Screen())
	}
	if filepath.Dir(r.monitor.dir) != filepath.Join(root, "example.com") {
		t.Fatalf("monitor dir = %s", r.monitor.dir)
	}
}

func TestLaunchNoStartShowsLogAndEscReturns(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bad.sh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf 'boom \\033[2Jhere\\n'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tm := startLaunch(t, Config{OutputsRoot: root, EngineBin: bin})
	submitForm(tm, "example.com")
	teatest.WaitFor(t, tm.Output(), contains("boom here"), teatest.WithDuration(8*time.Second))
	tm.Send(tea.KeyPressMsg{Code: tea.KeyEscape})
	teatest.WaitFor(t, tm.Output(), contains("active"), teatest.WithDuration(5*time.Second))
	r := finalRoot(t, tm)
	if r.Screen() != "runs" {
		t.Fatalf("screen = %s", r.Screen())
	}
}

func TestLaunchNoStartStopsEngine(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "silent.sh")
	// Never writes run_start; records its pid next to events.jsonl and hangs.
	body := `#!/bin/sh
ev=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--events" ]; then ev="$a"; fi
  prev="$a"
done
echo $$ > "$(dirname "$ev")/fake.pid"
echo "warming up forever"
sleep 30
`
	if err := os.WriteFile(bin, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	fakePID := func() int {
		pids, _ := filepath.Glob(filepath.Join(root, "example.com", "*", "fake.pid"))
		for _, p := range pids {
			b, _ := os.ReadFile(p)
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				return pid
			}
		}
		return 0
	}
	t.Cleanup(func() { // kill the fake engine even if the test fails
		if pid := fakePID(); pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
	})
	tm := startLaunch(t, Config{OutputsRoot: root, EngineBin: bin})
	submitForm(tm, "example.com")
	teatest.WaitFor(t, tm.Output(), contains("stopped"), teatest.WithDuration(8*time.Second))
	r := finalRoot(t, tm)
	v := plain(r.launch.View())
	for _, w := range []string{"engine did not start within 3s — stopped", "warming up forever"} {
		if !strings.Contains(v, w) {
			t.Fatalf("missing %q\n%s", w, v)
		}
	}
	pid := fakePID()
	if pid == 0 {
		t.Fatal("fake engine never ran")
	}
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Fatal("engine still running after the launch gave up")
	}
	if logs, _ := filepath.Glob(filepath.Join(root, "example.com", "*", "engine.log")); len(logs) != 1 {
		t.Fatalf("run dir not kept: %v", logs)
	}
}

// startRun hands the proxy to the engine via BOUNTY_RUN_PROXY, never argv.
func TestLaunchStartRunPassesProxyEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "env-engine.sh")
	body := `#!/bin/sh
ev=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--events" ]; then ev="$a"; fi
  prev="$a"
done
d="$(dirname "$ev")"
echo $$ > "$d/fake.pid"
printf '%s' "$BOUNTY_RUN_PROXY" > "$d/proxy.seen"
printf '%s\n' "$@" > "$d/argv.seen"
echo '{"v":1,"t":1,"type":"run_start","target":"example.com","stages":["subs"]}' >> "$ev"
sleep 10
`
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	o := engine.Options{Target: "example.com", Proxy: "http://u:secret@127.0.0.1:8080"}
	msg := startRun(Config{OutputsRoot: root, EngineBin: p}, o)()
	am, ok := msg.(AttachMsg)
	if !ok {
		t.Fatalf("msg = %#v", msg)
	}
	if b, err := os.ReadFile(filepath.Join(am.Dir, "fake.pid")); err == nil {
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
			t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
		}
	}
	seen, _ := os.ReadFile(filepath.Join(am.Dir, "proxy.seen"))
	if string(seen) != o.Proxy {
		t.Errorf("engine BOUNTY_RUN_PROXY = %q", seen)
	}
	argv, _ := os.ReadFile(filepath.Join(am.Dir, "argv.seen"))
	if strings.Contains(string(argv), "secret") || strings.Contains(string(argv), "--proxy") {
		t.Errorf("proxy in argv: %q", argv)
	}
}

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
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

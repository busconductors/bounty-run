<div align="center">

# Bounty Runner

**A recon-to-report orchestrator for bug bounty hunters.**
One target, one command — it chains your tools into a scan, dedupes the
results, and tracks the findings.

[![CI](https://github.com/busconductors/bounty-run/actions/workflows/ci.yml/badge.svg)](https://github.com/busconductors/bounty-run/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/busconductors/bounty-run?sort=semver)](https://github.com/busconductors/bounty-run/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#)

![Bounty Runner TUI](docs/tui.png)

</div>

---

## ⚡ Quick start

Three commands and a keypress — no manual tool-hunting.

```bash
git clone https://github.com/busconductors/bounty-run.git
cd bounty-run
make install        # builds the TUI, sets up Python, no sudo
bounty-run          # opens the interactive TUI
```

Then, inside the TUI, **press `s`** for the Setup screen — it checks every
external tool and installs the ones you're missing for you.

> **One-time PATH setup.** `make install` puts a `bounty-run` launcher in
> `~/.local/bin`. Add both of these to your shell rc so the launcher and your
> Go tools are found:
>
> ```bash
> export PATH="$PATH:$HOME/.local/bin:$(go env GOPATH)/bin"
> ```

<details>
<summary><b>What <code>make install</code> actually does</b> (no sudo, safe to re-run)</summary>

<br>

1. **Builds the TUI** binary (`bin/bounty-tui`).
2. **Sets up Python.** If your system `python3` already has `requests`, it uses
   it. If not (Kali / Debian 12+ refuse a plain `pip install`), it creates a
   repo-local `.venv` automatically — no sudo, nothing touched system-wide.
3. **Writes the launcher** `~/.local/bin/bounty-run`, pointing at this clone.

Then **press `s` in the TUI** (or run `bounty-run setup` headless). The Setup /
Readiness screen shows each tool's status and installs the missing ones with a
**hybrid, batched** installer: `go` / `pipx` tools install one at a time, while
**every `apt` package goes into a single `sudo apt install`, so you type your
password once.** A tool that installs but lands off your `PATH` is flagged, not
silently marked done.

**Requirements:** Python 3.10+ and (to build the TUI) Go 1.21+ with the default
`GOTOOLCHAIN=auto`, which fetches the pinned toolchain on its own.

</details>

## 🪟 Windows (experimental)

The engine runs natively on Windows 10/11 x64 (since 1.9.0); no WSL2 is needed.
Windows support is new and unsigned, so expect rough edges.

**Requirements:** Python 3.10+ (CI exercises 3.14) for running from source, and
Go to build the TUI and to install the Go-based tools (`winget install --exact
--id GoLang.Go`; the TUI module pins its own toolchain, which Go fetches
itself).

```powershell
git clone https://github.com/busconductors/bounty-run.git
cd bounty-run
python -m pip install -r requirements.txt
cd tui; go build -o ..\bin\bounty-tui.exe .\cmd\bounty-tui; cd ..
python bounty_run.py            # the engine CLI
.\bin\bounty-tui.exe           # the interactive TUI
```

- **Tools.** `python bounty_run.py setup` (or `s` in the TUI) checks the same
  external tools as on Linux and installs the Go-based ones (subfinder, nuclei,
  katana, ffuf, ...) with `go install`; pipx-based tools need `pipx`. Its
  apt installs are for Debian/Ubuntu and do not apply on Windows: install those
  tools (nmap, curl, sqlmap, ...) yourself and put them on `PATH`.
- **PATH.** `go install` puts binaries in `%USERPROFILE%\go\bin`. The engine
  finds `.exe` binaries there even when it is off `PATH`, but flags them as
  "installed, needs PATH": add that directory to your user `PATH`
  (Settings > Edit environment variables for your account) and open a new
  terminal.
- **Wordlist.** There is no system wordlist; the `content` stage looks for
  `%LOCALAPPDATA%\bounty-run\wordlists\common.txt`, or pass `--wordlist`.
- **Screenshots.** Chrome or Edge is detected in its standard install location.
- **Releases.** Tagged releases are intended to publish a
  `bounty-run-engine-<version>-windows-amd64.zip` containing the engine and
  `bounty-tui.exe`, unsigned (Windows SmartScreen will warn).

## ⚠️ Authorized use only

> **Only run Bounty Runner against targets you own or have explicit, written
> permission to test** (for example, an in-scope bug bounty program). Several
> stages are active and intrusive — port scans, nuclei templates, sqlmap,
> nikto, header injection — and can disrupt services or break program rules and
> computer-misuse law. You are responsible for staying within scope and rate
> limits. The authors accept no liability for misuse.

## Using it — the TUI

A bare `bounty-run` on a terminal opens the interactive UI. It has three
screens — **Runs** (everything you've scanned), **Launch** (start a new run),
and **Monitor** (live stages, streaming output, findings table).

Pick a **preset** on the Launch screen:

| Preset | Time | What runs |
|--------|------|-----------|
| **Quick** | ~5 min | Light & passive: subs, panels, live hosts, Cloudflare + origin hunt, WAF, dorks, secrets, headers, CORS, tech |
| **Standard** *(default)* | ~20–30 min | Quick + nmap top-1000, nuclei, ffuf, katana |
| **Deep** | hours | Standard + sqlmap, sslyze, nikto, Metis, headi, noauth, amass, nmap all ports *(active / intrusive)* |
| **Custom** | varies | Pick stages individually |

Your **target can be a domain, a single IP, or a CIDR block.** A CIDR is
expanded into hosts and swept directly (the subdomain / Cloudflare / origin /
dork stages are skipped). Scanning a private range needs `--allow-private`, and
a public block needs `--allow-public` — authorization gates you set on purpose.

Runs are **detached**: quitting the TUI never stops a run, and you can re-attach
from the Runs screen. Essential keys:

| Key | Action |
|-----|--------|
| `n` | new run · `enter` open run / submit |
| `space` / `x` | toggle a stage (Launch) |
| `tab` | switch output ↔ findings (Monitor) |
| `f` | cycle severity filter · `o` open report |
| `s` | skip the current stage · `c` cancel the run |
| `q` / `esc` | detach (run keeps going) · `ctrl+c` quit |

### Full key reference & screen notes

The outputs root defaults to `$BOUNTY_OUTPUTS` or `~/tools/bounty-run/outputs`.
If you cloned elsewhere, point the TUI at your CLI output so runs show up:

```bash
export BOUNTY_OUTPUTS=/path/to/bounty-run/outputs
```

The TUI refuses to start a 4th run while 3 are active (a TUI-only cap, not
enforced by the engine). Cancel writes a partial report and exits 130.

| Screen  | Key | Action |
|---------|-----|--------|
| Runs    | up/k, down/j | move selection |
| Runs    | enter | open run in Monitor |
| Runs    | n | new run (Launch) |
| Runs    | q, ctrl+c | quit |
| Launch  | enter | next field / submit |
| Launch  | shift+tab | previous field |
| Launch  | space, x | toggle a stage |
| Launch  | esc | back to Runs |
| Monitor | tab | switch focus between output and findings |
| Monitor | f | cycle severity filter |
| Monitor | enter | finding detail (esc closes) |
| Monitor | o | open report in `$PAGER` after the run ends |
| Monitor | s | skip current stage (y to confirm) |
| Monitor | c | cancel run (y to confirm) |
| Monitor | K | hard kill; only while the "engine not responding" banner shows |
| Monitor | q, esc | detach (run keeps going) |

You can also run the binary directly: `bin/bounty-tui`,
`bin/bounty-tui --outputs results/`, or
`BOUNTY_RUN=/path/to/engine bin/bounty-tui`. If the binary is missing, run
`make tui`.

## 🖥️ Desktop app

Prefer a point-and-click launcher? **Bounty Runner Desktop** is a standalone
GUI that wraps this same engine — the same stages, presets, and live monitor,
without the terminal. It ships separately from this repository; public releases
here are the **engine and TUI** only.

## What it runs

Bounty Runner drives a **21-stage pipeline** (recon → scan → report → track).
It chains tools you already use — subfinder, nuclei, ffuf, sqlmap, nmap and
others — normalizes their output into one deduplicated, severity-ordered
report, and records findings in a local SQLite tracker. Missing tools are
skipped with a warning, so you can install only what you need.

<div align="center">

![Bounty Runner pipeline](docs/pipeline.png)

<sub>Green = default-on · dashed red = opt-in · an IP/CIDR seed skips the recon stages and sweeps the expanded hosts directly.</sub>

</div>

### The 21 stages, in order

Stages marked opt-in only run when their flag is set. These ids are also the
`--skip` tokens.

1. `subs` — subdomain enum: `subfinder` (plus `amass` with `--amass`)
2. `panel` — flag cPanel / webmail / phpMyAdmin-style subdomains (no network)
3. `live` — HTTP/HTTPS probe (status, server, Cloudflare flag)
4. `cf` — Cloudflare detection from `cf-ray` / `server` / `cf-cache-status` headers and resolved IP
5. `origin` — when Cloudflare is detected: leak-subdomain sweep and MX records, filtered against Cloudflare's ranges and verified with `curl --resolve`; surviving IPs are graded by `runner/ipintel.py`. **Only CONFIRMED origin IPs are admitted into scope and scanned.** Everything else is listed for manual review. Also runs `origin_deep` (crt.sh certificate-transparency history).
6. `nmap` — port scan (opt-in `--nmap`, `--nmap-full` for all 65535 ports)
7. `waf` — `wafw00f` fingerprint against live hosts
8. `dork` — passive Mojeek / DuckDuckGo queries for exposed files and panels
9. `tls` — `sslyze` protocols, weak ciphers, Heartbleed, ROBOT, certs (opt-in `--tls`)
10. `nikto` — `nikto` per host, time-bounded (opt-in `--nikto`)
11. `vuln` — `nuclei` against live hosts
12. `content` — `ffuf` content discovery (auto-calibrated)
13. `api` — `katana` crawl for API endpoints
14. `param` — Wayback CDX parameter discovery and `sqlmap` injection testing
15. `secret` — secret and JavaScript leak scan
16. `metis` — Metis autocheck CVE sweep (opt-in `--metis`)
17. `headers` — security header checks (vendored `shcheck`)
18. `cors` — CORS misconfiguration checks
19. `tech` — technology fingerprint (`whatweb`)
20. `headi` — header-injection scan (opt-in `--headi`)
21. `noauth` — unauthenticated-interface exposure: probes discovered web hosts for admin / API / debug interfaces reachable without auth, and risk-scores each (opt-in `--noauth`; in the Deep preset)

After the stages, a report step dedupes findings by (template, host) and writes
a severity-ordered `FINDINGS.md`, `findings.json`, `SUMMARY.md`, and a
triage-first `summary.html`.

For the full offline range-feed and ASN / WHOIS grading behind origin-IP
confirmation, see [PLAYBOOK.md](PLAYBOOK.md).

## CLI

The engine is a plain CLI too — useful for scripting and one-offs.

<details>
<summary><b>Common commands & flags</b></summary>

<br>

```bash
bounty-run example.com                 # default sweep → outputs/<target>/<timestamp>/
bounty-run 203.0.113.0/24 --allow-public   # scan a CIDR block (authorized)
bounty-run example.com -o results/     # custom output dir
bounty-run example.com --timeout 5     # faster HTTP probe (default 8s)
bounty-run example.com --skip param    # skip sqlmap (slow, active stage)
bounty-run example.com --skip dork,cors
bounty-run example.com --max-param-urls 10   # cap sqlmap targets (default 50)
bounty-run example.com --no-track      # do not ingest findings into the tracker

# Opt-in stages (off by default; most are intrusive or slow)
bounty-run example.com --amass         # also run amass passive enum
bounty-run example.com --nmap          # nmap top-1000 ports (intrusive)
bounty-run example.com --nmap --nmap-full   # all 65535 ports (can take hours)
bounty-run example.com --tls           # sslyze TLS/SSL deep scan (slow)
bounty-run example.com --nikto         # nikto web-server scan (intrusive, slow)
bounty-run example.com --metis         # Metis autocheck CVE sweep
bounty-run example.com --headi         # headi header-injection scan (intrusive)
```

Other flags: `--threads` (default 30), `--max-hosts` (default 1000; only the
first N subdomains are probed, raise it for big scopes), `--wordlist`,
`--nuclei-severity`, `--nuclei-c`, `--nuclei-timeout` (default 1800s),
`--allow-private` / `--allow-public` (range-scan gates), `--interactive`,
`--no-banner`, `--events PATH`. Run `bounty-run --help` for the full list.

`--skip` takes a comma-separated list of these tokens:

| Token | Stage | Token | Stage |
|-------|-------|-------|-------|
| `subs` | subdomain enumeration | `api` | API endpoint discovery (katana) |
| `panel` | panel detection | `param` | param testing (Wayback + sqlmap) |
| `live` | live host probing | `secret` | secret / JS leak scan |
| `cf` | Cloudflare detection | `metis` | Metis CVE autocheck (opt-in) |
| `origin` | origin hunt (CF only) | `headers` | security headers |
| `origin_deep` | crt.sh deep origin | `cors` | CORS misconfiguration |
| `nmap` | port scan (opt-in) | `tech` | technology fingerprint |
| `waf` | WAF fingerprint | `headi` | header injection (opt-in) |
| `dork` | search-engine dorking | `vuln` | nuclei vulnerability scan |
| `tls` | TLS/SSL analysis (opt-in) | `content` | content discovery (ffuf) |
| `nikto` | nikto scan (opt-in) | `noauth` | unauth interface exposure (opt-in) |

</details>

<details>
<summary><b>Findings tracker</b></summary>

<br>

Findings are ingested into a SQLite database at `outputs/tracker.db` unless you
pass `--no-track`. Manage them with `track`:

```bash
bounty-run track add-target example.com --program "Acme Bug Bounty"
bounty-run track add-finding example.com --title "SQLi" --severity high --url "https://x/?id=1"
bounty-run track list --status new
bounty-run track update 1 --status submitted --bounty 500
bounty-run track stats
```

`bounty-run dashboard` renders a static cross-run `dashboard.html` under
`outputs/`.

</details>

## Installing the external tools

The in-app **Setup screen (`s`)** installs these for you. This table is the
manual reference if you'd rather do it by hand or need a specific tool.

<details>
<summary><b>Full tool list & manual install commands</b></summary>

<br>

| Tool | Stage(s) | Required? | Install |
|------|----------|-----------|---------|
| subfinder | `subs` | core | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| nuclei | `vuln` | core | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| katana | `api` | core | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| ffuf | `content` | core | `go install github.com/ffuf/ffuf/v2@latest` |
| sqlmap | `param` | core | `sudo apt install sqlmap` |
| whatweb | `tech` | core | `sudo apt install whatweb` |
| dig | `origin` | core | `sudo apt install dnsutils` |
| curl | `origin`, `param` | core | `sudo apt install curl` |
| wafw00f | `waf` | core | Kali: `sudo apt install wafw00f`; else `pipx install wafw00f` |
| shcheck | `headers` | core | vendored — nothing to install |
| nmap | `nmap` | opt-in (`--nmap`) | `sudo apt install nmap` |
| sslyze | `tls` | opt-in (`--tls`) | Kali: `sudo apt install sslyze`; else `pipx install sslyze` |
| nikto | `nikto` | opt-in (`--nikto`) | `sudo apt install nikto` |
| headi | `headi` | opt-in (`--headi`) | `go install github.com/mlcsec/headi@latest` |
| amass | subdomain add-on | opt-in (`--amass`) | see [amass](https://github.com/owasp-amass/amass); needs API keys |
| metis-autocheck | `metis` | opt-in (`--metis`) | `metis-autocheck` shim inside a local Metis install; must be on `PATH` |

One-shot install of the common tools (apt names are Kali/Debian; on Debian 12+
and Kali a plain `pip install` fails, so use apt or `pipx`):

```bash
sudo apt install nmap whatweb nikto sqlmap dnsutils curl
sudo apt install wafw00f sslyze      # Kali; elsewhere: pipx install wafw00f sslyze
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/mlcsec/headi@latest
export PATH="$PATH:$(go env GOPATH)/bin"   # add to your shell rc
```

The `content` stage uses `/usr/share/wordlists/dirb/common.txt` by default
(present on Kali). Elsewhere, `sudo apt install dirb` and pass
`--wordlist /usr/share/dirb/wordlists/common.txt`, or point `--wordlist` at a
SecLists file. The `dork` stage needs outbound access to the Mojeek and
DuckDuckGo HTML endpoints.

</details>

## Output & scripting

Every run writes to `outputs/<target>/<timestamp>/` — raw tool output plus the
deduped reports (`FINDINGS.md`, `findings.json`, `SUMMARY.md`, `summary.html`).
`outputs/tracker.db` holds the findings tracker and `outputs/dashboard.html` the
cross-run dashboard.

<details>
<summary><b>All output files</b></summary>

<br>

```
outputs/<target>/<timestamp>/
├── subfinder.txt           # raw subfinder output
├── amass.txt               # amass output (--amass)
├── subdomains.txt          # deduped subdomain list
├── panels.txt              # panel-style subdomains
├── live_hosts.txt          # host, status, server, CF flag
├── cloudflare.json         # Cloudflare detection result + evidence
├── origin_candidates.txt   # origin IPs behind Cloudflare (tier, reason)
├── origin_deep.txt         # crt.sh deep-origin candidates
├── nmap.xml / nmap_open_ports.txt   # (--nmap)
├── wafw00f_targets.txt / wafw00f.json
├── dork_urls.txt / dork.txt
├── sslyze/<host>.json / tls_scan.txt   # (--tls)
├── nikto/<host>.json       # (--nikto)
├── nuclei_targets.txt / nuclei.jsonl
├── content_discovery.txt   # ffuf-discovered paths
├── api_endpoints.txt       # endpoints found by katana
├── param_urls.txt / sqlmap_report.txt
├── metis_targets.txt       # (--metis)
├── headi_raw.txt           # (--headi)
├── whatweb.json / security_headers.json / cors_results.csv
├── findings.json           # deduped, structured findings
├── FINDINGS.md             # human-readable, severity-ordered
├── SUMMARY.md              # run summary
├── summary.html            # triage-first HTML summary
├── run.json                # engine pid/pgid/target/flags (--events or TUI)
├── events.jsonl            # JSON-lines event stream (--events or TUI)
├── control                 # pending skip/cancel commands
├── pids                    # child-tool process groups
└── engine.log              # TUI's capture of engine stdout/stderr
```

Files for skipped or opt-out stages are not created.

</details>

<details>
<summary><b>Events mode (<code>--events</code>) for your own tooling</b></summary>

<br>

With `--events`, the engine writes a machine-readable progress stream the TUI —
or your own tooling — can follow. Without it, CLI output is unchanged.

- `run.json` — engine pid, pgid, start time, target, flags, version
- `events.jsonl` — schema v1 events (`run_start`, `stage_start`, `stage_end`,
  `progress`, `log`, `output`, `finding`, `run_end`), one JSON object per line
- `control` — the TUI appends `skip <stage>` / `cancel` lines; the engine
  consumes the file atomically
- `pids` — process groups of running child tools (used for hard kill)

The events file must sit inside the `-o` dir (`run.json`, `control` and `pids`
are written to its parent):

```bash
bounty-run example.com -o outputs/example.com/manual \
  --events outputs/example.com/manual/events.jsonl
tail -f outputs/example.com/manual/events.jsonl | jq -c .
```

</details>

## Documentation

- **[PLAYBOOK.md](PLAYBOOK.md)** — step-by-step operational guide: install,
  presets, stage-by-stage reference, reading the results. Also a
  [PDF](docs/PLAYBOOK.pdf).
- **[CHANGELOG.md](CHANGELOG.md)** — release history.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — how to contribute.
- **[SECURITY.md](SECURITY.md)** — report a vulnerability in Bounty Runner itself.

## Contributing & tests

```bash
python3 -m pytest              # Python engine tests
cd core && go test ./...       # shared Go core tests
cd tui  && go test ./...       # TUI tests
```

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) first, and keep changes covered by tests.

## License

MIT — see [LICENSE](LICENSE). Copyright busconductors.

---

> **Reminder:** use this tool only on systems you are authorized to test.
> Respect program scope, rate limits, and applicable law.

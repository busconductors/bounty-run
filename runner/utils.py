"""Shared helpers: subprocess running, logging, tool detection, colorization."""
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from runner import events, paths


def _color_enabled() -> bool:
    """True when stdout is a TTY and NO_COLOR is unset."""
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def colorize(text: str, code: str) -> str:
    """Wrap `text` in an ANSI color escape; pass through when color is off."""
    if not _color_enabled():
        return text
    return f"\033[{code}m{text}\033[0m"


SEVERITY_COLOR = {
    "critical": "31",
    "high": "38;5;208",
    "medium": "33",
    "low": "90",
    "info": "34",
    "unknown": "90",
}


def stage_header(num: int, total: int, name: str, width: int = 64) -> None:
    """Print a red-accented, rule-style boxed stage transition header.

    Renders a top rule, a centered ``STAGE n/total - NAME`` line and a closing
    rule.  The accent color is applied via ``colorize`` (itself gated by
    ``_color_enabled``), so piped / redirected output carries no escape codes.
    """
    label = f"STAGE {num}/{total} - {name}"
    rule = "─" * width
    centered = label.center(width)
    print(colorize(rule, "91"), flush=True)
    print(colorize(centered, "1;91"), flush=True)
    print(colorize(rule, "91"), flush=True)


# Strings (proxy credentials) scrubbed from every log line and output event.
_secrets: tuple = ()


def set_secrets(secrets) -> None:
    """Register strings that must never be printed or emitted (``()`` clears)."""
    global _secrets
    _secrets = tuple(sorted({s for s in (secrets or ()) if s}, key=len, reverse=True))


def _redact(text: str, extra=()) -> str:
    for s in (*extra, *_secrets):
        if s and s in text:
            text = text.replace(s, "***")
    return text


def log(msg: str) -> None:
    msg = _redact(msg)
    print(colorize(f"[+] {msg}", "2"), flush=True)
    events.log("info", msg)


def warn(msg: str) -> None:
    msg = _redact(msg)
    print(colorize(f"[!] {msg}", "33"), flush=True)
    events.log("warn", msg)


def err(msg: str) -> None:
    msg = _redact(msg)
    print(colorize(f"[-] {msg}", "31"), flush=True)
    events.log("error", msg)


def have(tool: str) -> bool:
    """True if `tool` is on PATH."""
    return shutil.which(tool) is not None


_POLL_S = 0.25        # control-file poll interval while a tool runs
_TERM_GRACE_S = 5     # SIGTERM -> SIGKILL grace on cancel/skip
_JOIN_S = 5           # bounded reader join after a kill


# A command is one shell string (shell=True), one argv list (shell=False), or a
# list of argv lists run like ``a && b``.
Command = str | list[str] | list[list[str]]


def _steps(cmd: Command) -> list:
    if isinstance(cmd, str) or isinstance(cmd[0], str):
        return [cmd]
    return list(cmd)


def _display(steps: list, stdin, redirect) -> str:
    """The command as logged: argv lists rendered in POSIX shell syntax."""
    text = " && ".join(s if isinstance(s, str) else shlex.join(s) for s in steps)
    if stdin == subprocess.DEVNULL:
        text += " </dev/null"
    if redirect is not None:
        text += f" > {shlex.quote(str(redirect))} 2>&1"
    return text


def _tool_name(cmd: str | list[str]) -> str:
    if isinstance(cmd, str):
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = cmd.split()
    else:
        argv = cmd
    return os.path.basename(argv[0]) if argv else ""


def _pump(stream, sink: list | None, stream_name: str, stage: str, tool: str,
          on_line: Callable[[str], None] | None, extra_secrets=()) -> None:
    """Drain one pipe line by line: keep raw text, emit events, call on_line.

    ``sink`` is ``None`` when the caller does not want the aggregate output
    retained (``run(capture=False)``): the line is still emitted as an event and
    handed to ``on_line``, but it is not accumulated in memory. This is what
    keeps a gigabyte-scale tool stream (nuclei/katana JSONL) from ballooning the
    engine's RSS when the output is already persisted to disk / streamed.
    """
    try:
        for raw in stream:
            if sink is not None:
                sink.append(raw)
            line = raw[:-1] if raw.endswith("\n") else raw
            events.output(stage, tool, stream_name, _redact(line, extra_secrets))
            if on_line is not None:
                try:
                    on_line(line)
                except Exception as e:  # noqa: BLE001
                    warn(f"  on_line failed: {e}")
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _killpg(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, OSError):
        if proc.poll() is None:
            try:
                proc.send_signal(sig)
            except OSError:
                pass


def _join(readers: list, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    for t in readers:
        t.join(max(0.0, deadline - time.monotonic()))


def _spawn(step, env, stdin, redirect) -> subprocess.Popen:
    kwargs = dict(
        shell=isinstance(step, str),
        env=env,
        stdin=stdin,
        start_new_session=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    if redirect is None:
        return subprocess.Popen(step, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    with open(redirect, "wb") as fh:  # the child keeps its own handle
        return subprocess.Popen(step, stdout=fh, stderr=subprocess.STDOUT, **kwargs)


def _supervise(proc: subprocess.Popen, readers: list, deadline: float, timeout: int) -> bool:
    """Wait for ``proc`` and its readers. False on timeout or internal failure."""
    registered = False
    try:
        for t in readers:
            t.start()
        events.register_child(proc.pid)
        registered = True
        while True:
            # Done only once the child exited AND both pipes hit EOF, like
            # communicate(): background grandchildren may still hold a pipe.
            if proc.poll() is not None and not any(t.is_alive() for t in readers):
                return True
            events.check_control()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Kill the entire process group so grandchildren (the actual
                # tool spawned by the shell) don't leak as orphans.
                _killpg(proc, signal.SIGKILL)
                proc.wait()
                _join(readers, _JOIN_S)
                warn(f"  timed out after {timeout}s")
                return False
            slice_s = min(_POLL_S, remaining)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=slice_s)
                except subprocess.TimeoutExpired:
                    pass
            else:
                alive = [t for t in readers if t.is_alive()]
                if alive:
                    alive[0].join(slice_s)
    except (events.RunCancelled, events.StageSkipped):
        _killpg(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=_TERM_GRACE_S)
        except subprocess.TimeoutExpired:
            pass
        _killpg(proc, signal.SIGKILL)
        proc.wait()
        _join(readers, _JOIN_S)
        raise
    except BaseException as e:
        _killpg(proc, signal.SIGKILL)
        proc.wait()
        _join(readers, _JOIN_S)
        if not isinstance(e, Exception):
            raise
        warn(f"  failed: {e}")
        return False
    finally:
        if registered:
            events.unregister_child(proc.pid)


def run(cmd: Command, outfile: str = None, timeout: int = 180,
        on_line: Callable[[str], None] | None = None, proxy=None,
        capture: bool = True, stdin=None, redirect=None) -> str:
    """Run a command, return stdout only; surface stderr on failure.

    ``cmd`` is a shell string (run with ``shell=True``), an argv list
    (``shell=False``: nothing is interpreted) or a list of argv lists, run like
    ``a && b``: the next one starts only if the previous exited 0, their output
    is concatenated and they share ``timeout``. Prefer argv lists; ``cmd.exe``
    does not honour POSIX quoting.

    ``stdin`` is passed to the child (``subprocess.DEVNULL`` for ``</dev/null``).
    ``redirect`` is a path that receives stdout and stderr merged
    (``> path 2>&1``); nothing is streamed or returned then.

    Both pipes are drained line by line on reader threads (each line becomes
    an `output` event; stdout lines also go to `on_line`).  The control file
    is polled every 250 ms; RunCancelled / StageSkipped kill the tool's
    process group and propagate.

    ``capture`` (default ``True``) keeps today's behaviour: the full stdout is
    accumulated and returned. Pass ``capture=False`` for a streaming caller that
    consumes every line via ``on_line`` and does not need the aggregate (nuclei,
    katana): stdout is then neither buffered in a list nor joined into a second
    full copy, so a multi-hundred-MB/GB tool stream no longer balloons the
    engine's RSS. ``run`` returns ``""`` in that mode. stderr is always captured
    (it is small and needed for the failure message).

    ``proxy`` (a ``runner.proxy.ProxyConfig``): the child gets every proxy env
    var (defence in depth for env-reading tools; ``NO_PROXY`` cleared), and the
    proxy's secrets are redacted from the logged command, output events and
    the stderr warning. Without it the child env is left untouched.
    """
    extra = tuple(proxy.secrets) if proxy is not None else ()
    env = {**os.environ, **proxy.env()} if proxy is not None else None
    if paths.is_frozen():  # frozen: child tools must not inherit the bundle's library path
        env = paths.child_env(env)
    steps = _steps(cmd)
    log(f"  $ {_redact(_display(steps, stdin, redirect), extra)}")

    stage = events.current_stage() or ""
    # out_raw is None when not capturing: stdout lines are still emitted and fed
    # to on_line by _pump, but never retained (the balloon fix).
    out_raw: list[str] | None = [] if capture else None
    err_raw: list[str] = []
    deadline = time.monotonic() + timeout
    returncode = 0
    for step in steps:
        try:
            proc = _spawn(step, env, stdin, redirect)
        except Exception as e:  # noqa: BLE001
            warn(f"  failed: {_redact(str(e), extra)}")
            if isinstance(step, str):
                return ""
            returncode = 127  # what the shell reports for a command it can't start
            break
        tool = _tool_name(step)
        readers = []
        if redirect is None:
            readers = [
                threading.Thread(target=_pump, daemon=True,
                                 args=(proc.stdout, out_raw, "stdout", stage, tool, on_line, extra)),
                threading.Thread(target=_pump, daemon=True,
                                 args=(proc.stderr, err_raw, "stderr", stage, tool, None, extra)),
            ]
        if not _supervise(proc, readers, deadline, timeout):
            return ""
        returncode = proc.returncode
        if returncode != 0:
            break

    stdout = "".join(out_raw) if out_raw is not None else ""
    stderr = "".join(err_raw)
    if returncode != 0 and stderr:
        warn(f"  exit {returncode}: {_redact(stderr.strip(), extra)[:200]}")
    text = stdout
    if outfile:
        p = Path(outfile)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return text

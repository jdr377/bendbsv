#!/usr/bin/env python3
"""
scripts/run_bounded.py -- bounded subprocess runner for WSL experiments.

Runs an argv array in a dedicated WSL process group with a wall-clock
timeout and an address-space cap, kills and reaps the whole group on
timeout, and emits a JSON report with the exit code, wall/user/system
times, bounded stdout/stderr retention and peak-RSS evidence.

Windows delegation: when this script runs on Windows (os.name == "nt"),
it re-execs itself inside WSL (`wsl.exe`), passing its arguments through
unchanged, and propagates the WSL child's exit code. The WSL copy then
does the real work. This makes the script the single Windows entrypoint
for bounded WSL runs; no other Windows tool needs to know the WSL layout.

Usage (inside WSL):

  python3 scripts/run_bounded.py [options] -- ARGV...

Usage (from Windows, delegates automatically):

  python scripts\\run_bounded.py [options] -- ARGV...

Options:
  --label LABEL       Phase label for the report (e.g. checker, compiler,
                      native, tooling). Use separate invocations for
                      compiler / checker / native timing.
  --timeout SECONDS   Deadlock-only wall-clock backstop (default 1800).
  --mem-mb MB         Virtual address-space cap for the child (RLIMIT_AS) and
                      its future children (default 65536). Also sets
                      RLIMIT_CORE=0 and RLIMIT_STACK up to 64 MiB. Virtual
                      reservations (MAP_NORESERVE) cost zero physical RAM/swap.
  --max-rss-mb MB     Physical + swap residency watchdog (VmRSS + VmSwap) for
                      the child's process group (default 12288; 0 disables).
                      Polled every ~50 ms; SIGKILLs the group (exit 123,
                      killed_for_rss=true) on breach.
  --max-swap-mb MB    Direct swap-thrash fuse on summed VmSwap for the child's
                      process group (default 512; 0 disables). Immediately
                      SIGKILLs the group (exit 123, killed_for_swap=true and
                      killed_for_rss=true) if runaway memory pushes pages into
                      Linux swap, protecting disk from memswap thrash without
                      artificially constricting normal RAM-resident runs.
  --max-output BYTES  Bytes retained per stream (default 65536). Retention
                      keeps the first and last halves; totals are always
                      counted and streams are drained so the child never
                      blocks on a full pipe.
  --drain-grace SECONDS
                      Extra time to drain pipes after the child exits or
                      is killed, before the group is killed again
                      (default 2).
  --cwd DIR           Working directory for the child (default: the repo
                      root, i.e. the parent of the scripts/ directory).
  --distro DISTRO     WSL distro used by Windows delegation (default:
                      env BSV_WSL_DISTRO, else the system default WSL distro).
  --env KEY=VALUE     Add or override one environment entry for the child
                      (repeatable). Overridden keys are listed in the
                      report; values are not recorded.
  --no-verify-dead    Skip the post-kill process-group liveness probe
                      (not recommended; the probe is cheap).
  --pretty            Pretty-print the JSON report.

Exit codes (the child's shell convention, unless noted):
  Child exit code     The child exited normally, or 128+N when the child
                      was killed by signal N (including our timeout kill).
  124                 Wall-clock timeout hit; the process group was
                      SIGKILLed and reaped.
  123                 RSS watchdog fired; the process group exceeded
                      --max-rss-mb and was SIGKILLed and reaped.
  126                 Exec failed because the program exists but cannot
                      be executed.
  127                 Exec failed because the program was not found, or
                      the Windows delegation target (wsl.exe) is missing.
  125                 The runner itself failed (fork failed, reap
                      deadline exceeded, or internal error).
  0                   Success.

The report (JSON, written to stdout) records all caps, versions and
timings so results can be pasted into evidence ledgers:

  tool, label, argv, cwd, platform {system, release, machine},
  python_version, command_not_found,
  limits {timeout_seconds, mem_bytes, max_rss_kb, max_output_bytes,
          drain_grace_seconds, rlimit_core},
  child_pid, process_group_id, timed_out, killed_for_rss,
  group_rss_hwm_kb (polled high-water mark of the group's VmRSS;
  an estimate, not a wait4(2) measurement),
  exit_code, signal,
  wall_seconds, user_seconds, sys_seconds, peak_rss_kb (child only,
  from wait4(2); grandchildren are not folded in),
  stdout/stderr {total_bytes, retained_bytes, truncated, head, tail},
  process_group_alive (probe after kill/reap; null when not probed),
  exec_error (errno/message when execve failed).
"""

import argparse
import json
import os
import platform
import sys

TOOL = "scripts/run_bounded.py"


def _default_repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _windows_path_to_wsl(path):
    """Translate an absolute Windows path to its /mnt/<drive> WSL form."""
    import re

    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if not m:
        return None
    drive = m.group(1).lower()
    rest = m.group(2).replace("\\", "/")
    return "/mnt/%s/%s" % (drive, rest)


def _delegate_to_wsl():
    """Re-exec this script inside WSL; return the child's exit code."""
    import subprocess

    distro = os.environ.get("BSV_WSL_DISTRO", "").strip()
    wsl_self = _windows_path_to_wsl(os.path.abspath(__file__))
    if wsl_self is None:
        sys.stderr.write(
            "run_bounded.py: cannot map %r into a /mnt/<drive> path; "
            "invoke from a drive-letter path or run inside WSL directly\n"
            % os.path.abspath(__file__)
        )
        return 127
    cmd = ["wsl.exe"] + (["-d", distro] if distro else []) + ["--", "python3", wsl_self] + sys.argv[1:]
    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        sys.stderr.write("run_bounded.py: wsl.exe not found on PATH\n")
        return 127
    except OSError as exc:
        sys.stderr.write("run_bounded.py: delegation failed: %s\n" % exc)
        return 125


def _build_report(**fields):
    report = {
        "tool": TOOL,
        "python_version": platform.python_version(),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
    }
    report.update(fields)
    return report


class _BoundedBuffer:
    """Retain at most `limit` bytes per stream: the first and last halves.

    Bytes at or below the half-limit live only in `head` (nothing is
    stored twice). Above the full limit, the middle is dropped and
    `truncated` is set; both ends are kept.
    """

    def __init__(self, limit):
        self._limit = max(2, limit)
        self._half = self._limit // 2
        self.total = 0
        self.head = bytearray()
        self.tail = bytearray()

    def extend(self, data):
        previous_total = self.total
        self.total += len(data)
        if previous_total + len(data) <= self._half:
            self.head += data
            return
        room = self._half - len(self.head)
        if room > 0:
            self.head += data[:room]
        self.tail += data
        if len(self.tail) > self._half:
            del self.tail[: len(self.tail) - self._half]

    def as_stream(self):
        retained = len(self.head) + len(self.tail)
        return {
            "total_bytes": self.total,
            "retained_bytes": retained,
            "truncated": self.total > self._limit,
            "head": self.head.decode("utf-8", errors="replace"),
            "tail": self.tail.decode("utf-8", errors="replace"),
        }


def _parse_timespec(value):
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected seconds, got %r" % value)
    if seconds < 0:
        raise argparse.ArgumentTypeError("timeout must be >= 0 (0 disables wall-clock cutoff)")
    return seconds


def _parse_positive_timespec(value):
    seconds = _parse_timespec(value)
    if not seconds > 0:
        raise argparse.ArgumentTypeError("duration must be > 0")
    return seconds


def _positive_int(value):
    try:
        number = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an integer, got %r" % value)
    if number < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return number


def _vm_footprint_kb(pid):
    """Current (VmRSS, VmSwap) of one process from /proc/<pid>/status (kB), or None."""
    rss = None
    swap = 0
    try:
        with open("/proc/%s/status" % pid, "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmSwap:"):
                    swap = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return (rss, swap) if rss is not None else None


def _group_rss_kb(pgid):
    """Summed (VmRSS + VmSwap, VmSwap) of every live process in the group (kB).

    Including VmSwap ensures a runaway process cannot evade the residency cap by
    paging out into Linux swap space (preventing system memswap thrash).
    """
    total = 0
    total_swap = 0
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    found = False
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % name, "rb") as fh:
                raw = fh.read()
            close = raw.rindex(b")")
            fields = raw[close + 2:].split()
            pgrp = int(fields[2])
        except (OSError, ValueError, IndexError):
            continue
        if pgrp != pgid:
            continue
        fp = _vm_footprint_kb(name)
        if fp is None:
            continue
        rss, swap = fp
        found = True
        total += rss + swap
        total_swap += swap
    return (total, total_swap) if found else None


def _run_posix(args):
    import errno
    import fcntl
    import selectors
    import signal
    import time

    import resource

    argv = args.argv
    timeout = args.timeout
    mem_bytes = args.mem_mb * 1024 * 1024
    max_rss_kb = args.max_rss_mb * 1024 if args.max_rss_mb else 0
    max_swap_kb = args.max_swap_mb * 1024 if getattr(args, "max_swap_mb", 0) else 0
    max_output = args.max_output
    drain_grace = args.drain_grace

    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    exec_r, exec_w = os.pipe()
    # The child must not leak the handshake / write ends across exec(2),
    # or draining would never see EOF.
    for fd in (out_w, err_w, exec_w):
        fcntl.fcntl(fd, fcntl.F_SETFD, fcntl.FD_CLOEXEC)

    child_pid = os.fork()
    if child_pid == 0:
        # Child: dedicated process group, resource caps, exec.
        os.close(out_r)
        os.close(err_r)
        os.close(exec_r)
        try:
            os.setsid()
        except OSError:
            os._exit(125)
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            try:
                _, stack_hard = resource.getrlimit(resource.RLIMIT_STACK)
                want_stack = 64 * 1024 * 1024
                if stack_hard != resource.RLIM_INFINITY:
                    want_stack = min(want_stack, stack_hard)
                resource.setrlimit(resource.RLIMIT_STACK, (want_stack, stack_hard))
            except (ValueError, resource.error):
                pass
        except (ValueError, resource.error):
            os._exit(125)
        if args.cwd:
            try:
                os.chdir(args.cwd)
            except OSError:
                os._exit(126)
        env = dict(os.environ)
        home = env.get("HOME") or os.path.expanduser("~")
        extra_bins = [p for p in (os.path.join(home, ".bend", "bin"), os.path.join(home, ".elan", "bin")) if os.path.isdir(p)]
        if extra_bins:
            cur_path = env.get("PATH", "/usr/local/bin:/usr/bin:/bin")
            cur_parts = cur_path.split(":")
            prepend = [p for p in extra_bins if p not in cur_parts]
            if prepend:
                env["PATH"] = ":".join(prepend + [cur_path])
        for entry in args.env or []:
            key, sep, value = entry.partition("=")
            if sep:
                env[key] = value
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        try:
            os.execvpe(argv[0], argv, env)
        except OSError as exc:
            message = ("%d %s" % (exc.errno, exc.strerror)).encode("utf-8", "replace")
            try:
                os.write(exec_w, message)
            except OSError:
                pass
            os._exit(127)
        os._exit(125)  # unreachable

    # Parent.
    os.close(out_w)
    os.close(err_w)
    os.close(exec_w)
    pgid = child_pid  # setsid() makes the child its own group leader

    started = time.monotonic()
    started_epoch = time.time()
    deadline = (started + timeout) if timeout > 0 else None

    out_buf = _BoundedBuffer(max_output)
    err_buf = _BoundedBuffer(max_output)
    sel = selectors.DefaultSelector()
    for fd, buf in ((out_r, out_buf), (err_r, err_buf)):
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ, buf)

    child_status = None
    rusage = None
    timed_out = False
    killed_for_rss = False
    killed_for_swap = False
    group_rss_hwm_kb = 0
    group_swap_hwm_kb = 0
    reap_deadline = None

    def reap_once(flags):
        nonlocal child_status, rusage
        if child_status is not None:
            return
        try:
            pid, status, usage = os.wait4(child_pid, flags)
        except ChildProcessError:
            child_status = 0
            rusage = None
            return
        if pid == 0:
            return
        child_status = status
        rusage = usage

    while True:
        now = time.monotonic()
        reap_once(os.WNOHANG)

        if child_status is None and deadline is not None and now >= deadline:
            timed_out = True
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            if reap_deadline is None:
                reap_deadline = now + drain_grace + 5.0

        if child_status is None and (max_rss_kb or max_swap_kb):
            fp_now = _group_rss_kb(pgid)
            if fp_now is not None:
                rss_now, swap_now = fp_now
                if rss_now > group_rss_hwm_kb:
                    group_rss_hwm_kb = rss_now
                if swap_now > group_swap_hwm_kb:
                    group_swap_hwm_kb = swap_now
                rss_breach = bool(max_rss_kb and rss_now > max_rss_kb)
                swap_breach = bool(max_swap_kb and swap_now > max_swap_kb)
                if rss_breach or swap_breach:
                    killed_for_rss = True
                    if swap_breach:
                        killed_for_swap = True
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                    if reap_deadline is None:
                        reap_deadline = now + drain_grace + 5.0

        if child_status is not None and reap_deadline is None:
            # Child is gone; allow the pipes a short grace to drain,
            # then drop any grandchildren still holding them open.
            reap_deadline = now + drain_grace
        if reap_deadline is not None and now >= reap_deadline and sel.get_map():
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            # Absolute stop: do not wait for unkillable stragglers.
            if now >= reap_deadline + 5.0:
                break

        if not sel.get_map():
            break
        active_deadline = reap_deadline if reap_deadline is not None else deadline
        remaining = 0.05 if active_deadline is None else max(0.0, active_deadline - time.monotonic())
        events = sel.select(min(0.05, remaining) if remaining else 0.0)
        if not events:
            if child_status is not None and not sel.get_map():
                break
            # If nothing is selected and we have no map yet, keep polling;
            # the reap/deadline logic above terminates the loop.
            if active_deadline is not None and now >= active_deadline and sel.get_map():
                # One last kill attempt happened above; drain what remains.
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            continue
        for key, _ in events:
            fd = key.fd
            buf = key.data
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                data = b""
            if not data:
                sel.unregister(fd)
                os.close(fd)
                continue
            buf.extend(data)

    reap_once(os.WNOHANG)
    if child_status is None:
        try:
            pid, status, usage = os.wait4(child_pid, 0)
            child_status = status
            rusage = usage
        except ChildProcessError:
            child_status = 0
            rusage = None

    # Drain the execve handshake, if any (non-blocking read).
    exec_error = None
    try:
        os.set_blocking(exec_r, False)
        message = os.read(exec_r, 4096)
    except OSError:
        message = b""
    os.close(exec_r)
    if message:
        errno_text, _, strerror = message.decode("utf-8", "replace").partition(" ")
        exec_error = {"errno": int(errno_text) if errno_text.isdigit() else None,
                      "message": strerror.strip()}

    # Verify the process group is gone after kill/reap handling.
    group_alive = None
    if not args.no_verify_dead:
        deadline_poll = time.monotonic() + 2.0
        while True:
            try:
                os.killpg(pgid, 0)
                group_alive = True
            except ProcessLookupError:
                group_alive = False
                break
            except PermissionError:
                group_alive = True
                break
            if time.monotonic() >= deadline_poll:
                break
            time.sleep(0.1)

    # Final reap loop: anything left in the group beyond the leader is not
    # our child; it was killed with the group and reaped by init.
    finished = time.monotonic()

    signal_number = None
    if child_status is not None and os.WIFSIGNALED(child_status):
        signal_number = os.WTERMSIG(child_status)
        exit_code = 128 + signal_number
    elif child_status is not None and os.WIFEXITED(child_status):
        exit_code = os.WEXITSTATUS(child_status)
    else:
        exit_code = 125
    if timed_out:
        exit_code = 124
    elif killed_for_rss:
        exit_code = 123

    report = _build_report(
        label=args.label,
        argv=argv,
        cwd=args.cwd,
        child_pid=child_pid,
        process_group_id=pgid,
        limits={
            "timeout_seconds": timeout,
            "mem_bytes": mem_bytes,
            "max_rss_kb": max_rss_kb,
            "max_swap_kb": max_swap_kb,
            "rlimit_core": 0,
            "max_output_bytes": max_output,
            "drain_grace_seconds": drain_grace,
        },
        env_overrides=[e.partition("=")[0] for e in args.env or []],
        started_at_epoch=started_epoch,
        wall_seconds=finished - started,
        user_seconds=(rusage.ru_utime if rusage else None),
        sys_seconds=(rusage.ru_stime if rusage else None),
        peak_rss_kb=(rusage.ru_maxrss if rusage else None),
        timed_out=timed_out,
        killed_for_rss=killed_for_rss,
        killed_for_swap=killed_for_swap,
        group_rss_hwm_kb=group_rss_hwm_kb if (max_rss_kb or max_swap_kb) else None,
        group_swap_hwm_kb=group_swap_hwm_kb if (max_rss_kb or max_swap_kb) else None,
        exit_code=exit_code,
        signal=signal_number,
        stdout=out_buf.as_stream(),
        stderr=err_buf.as_stream(),
        process_group_alive=group_alive,
        exec_error=exec_error,
    )
    return exit_code, report


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="run_bounded.py",
        description="Run ARGV in a dedicated WSL process group with a "
                    "wall-clock timeout, a resident-set watchdog and an "
                    "address-space cap; emit a JSON report with exit code, "
                    "timings, bounded output and peak-RSS evidence.",
    )
    parser.add_argument("--label", default="command",
                        help="phase label (e.g. checker, compiler, native, tooling)")
    parser.add_argument("--timeout", type=_parse_timespec, default=0.0,
                        help="optional wall-clock timeout in seconds (default 0 = disabled; swap/RSS watchdog protects host)")
    parser.add_argument("--mem-mb", type=_positive_int, default=65536,
                        help="child virtual address-space cap in MiB (default 65536)")
    parser.add_argument("--max-rss-mb", type=_positive_int, default=12288,
                        help="VmRSS+VmSwap watchdog for the child's process group "
                             "in MiB (default 12288; 0 disables). The group is "
                             "SIGKILLed on breach; exit 123, killed_for_rss=true")
    parser.add_argument("--max-swap-mb", type=_positive_int, default=512,
                        help="direct VmSwap thrash fuse for the child's process group "
                             "in MiB (default 512; 0 disables). Protects disk from "
                             "memswap thrash; exit 123, killed_for_swap=true")
    parser.add_argument("--max-output", type=_positive_int, default=65536,
                        help="bytes retained per stream (default 65536)")
    parser.add_argument("--drain-grace", type=_parse_positive_timespec, default=2.0,
                        help="seconds to drain pipes after child exit (default 2)")
    parser.add_argument("--cwd", default=None,
                        help="working directory (default: repo root)")
    parser.add_argument("--distro", default=None,
                        help="WSL distro for Windows delegation "
                             "(default: env BSV_WSL_DISTRO, else system default)")
    parser.add_argument("--env", action="append", default=[],
                        help="KEY=VALUE environment entry for the child (repeatable)")
    parser.add_argument("--no-verify-dead", action="store_true",
                        help="skip the post-kill process-group liveness probe")
    parser.add_argument("--pretty", action="store_true",
                        help="pretty-print the JSON report")
    parser.add_argument("argv", nargs=argparse.REMAINDER,
                        help="the command to run; must follow '--'")

    args = parser.parse_args(argv)
    if args.argv and args.argv[0] == "--":
        args.argv = args.argv[1:]
    if not args.argv:
        parser.error("no command given; usage: run_bounded.py [options] -- ARGV...")
    if args.cwd is None:
        args.cwd = _default_repo_root()

    if os.name == "nt":
        # Windows entrypoint: delegate the whole invocation to WSL.
        distro = (args.distro or os.environ.get("BSV_WSL_DISTRO", "")).strip()
        if distro:
            os.environ["BSV_WSL_DISTRO"] = distro
        return _delegate_to_wsl()

    exit_code, report = _run_posix(args)
    stream = sys.stdout
    if args.pretty:
        json.dump(report, stream, indent=2, sort_keys=False)
    else:
        json.dump(report, stream, separators=(",", ":"), sort_keys=False)
    stream.write("\n")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

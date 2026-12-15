#!/usr/bin/env python3
"""Outer Linux/WSL wall-clock fence for one unattended agent job.

Run from the repository root. Keep run_bounded/proof_groups/conformance inside
this fence with their normal resource guards. Never use this for the full gate.
"""
import ctypes
import os
from pathlib import Path
import signal
import sys
import time

LIMITS = {"probe": 120, "job": 600}


def supervise(argv, seconds):
    # run_bounded starts a separate session. A timeout on the original
    # process group alone can strand the compiler. Become its nearest reaper.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot supervise descendants")
    children = Path(f"/proc/self/task/{os.getpid()}/children")
    children.read_text()  # require procfs before launching anything
    cancelled = 0

    def cancel(sig, frame):
        nonlocal cancelled
        cancelled = sig

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    for sig in signals:
        signal.signal(sig, cancel)
    start = time.monotonic()
    root = os.fork()
    if root == 0:
        try:
            os.setsid()
            for sig in signals + (signal.SIGPIPE,):
                signal.signal(sig, signal.SIG_DFL)
            os.execvp(argv[0], argv)
        except BaseException as exc:
            print(f"agent deadline: launch failed: {exc}", file=sys.stderr, flush=True)
            os._exit(127)

    result = None
    reason = None
    try:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == root:
                result = os.waitstatus_to_exitcode(status)
            if cancelled:
                reason = f"cancelled by signal {cancelled}"
                break
            if time.monotonic() - start >= seconds:
                reason = f"wall limit {seconds}s reached"
                break
            if pid == 0:
                if result is not None:
                    reason = "command exited with live descendants"
                    break
                time.sleep(0.05)
    finally:
        # Terminate only unreaped direct children. Orphans from deeper levels
        # become direct children in turn, even after setsid/double-fork.
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid:
                continue
            for child in children.read_text().split():
                try:
                    os.kill(int(child), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(0.02)
    if reason:
        print(f"agent deadline: {reason}; tree stopped after {time.monotonic()-start:.1f}s",
              file=sys.stderr, flush=True)
        if cancelled:
            return 128 + cancelled
        return 125 if result is not None and reason.startswith("command exited") else 124
    return 128 - result if result < 0 else result


if __name__ == "__main__":
    if sys.platform != "linux" or len(sys.argv) < 4 or sys.argv[1] not in LIMITS or sys.argv[2] != "--":
        sys.exit("Linux/WSL usage: python3 scripts/agent_deadline.py {probe|job} -- COMMAND [ARGS...]")
    if sys.argv[3].lower().endswith(".exe") or any(arg.lower().endswith("verify.ps1") for arg in sys.argv[3:]):
        sys.exit("Only Linux worker commands are supported")
    sys.exit(supervise(sys.argv[3:], LIMITS[sys.argv[1]]))

#!/usr/bin/env python3
"""Emit a compact GitHub Actions annotation from a CI log.

Actions logs require a signed-in session, while annotations are
visible through the public API.  This keeps the decisive test or
failure lines available to maintainers and automation without
changing any test verdict: the caller always preserves the original
exit code.
"""

import re
import sys
from pathlib import Path


def escape(text: str) -> str:
    return (
        text.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: ci-annotation.py <trojan|tail> <log> <exit-code>", file=sys.stderr)
        return 2
    mode, log_path, rc = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3])
    lines = log_path.read_text(errors="replace").splitlines() if log_path.exists() else []

    if mode == "trojan":
        keep = []
        for line in lines:
            if "TestTrojanRig" in line and re.search(r"(=== RUN|--- PASS|--- FAIL|--- SKIP)", line):
                keep.append(line.strip())
            elif re.search(r"(UDP loopback unavailable|plane UDP legs skipped|server A leg skipped|empty-packet adjudication|C-2 evidence)", line):
                keep.append(line.strip())
        if rc != 0:
            # Include the first concrete failures, not just names.
            for line in lines:
                if re.search(r"(_test\.go:[0-9]+:|panic:|FAIL\s)", line):
                    stripped = line.strip()
                    if stripped not in keep:
                        keep.append(stripped)
        title = "Trojan differential rig evidence"
        body = "\n".join(keep) or "No Trojan rig result lines found in log."
    elif mode == "tail":
        if rc == 0:
            return 0
        interesting = [
            line.rstrip()
            for line in lines
            if re.search(r"(error|failed|failure|fatal|not found|no such|cannot|denied|undefined|CMake Error)", line, re.I)
        ]
        selected = interesting[-40:]
        tail = lines[-40:]
        for line in tail:
            if line.rstrip() not in selected:
                selected.append(line.rstrip())
        title = "CI failure log tail"
        body = "\n".join(selected) or "Log was empty."
    else:
        print(f"unknown mode {mode}", file=sys.stderr)
        return 2

    # Stay comfortably below annotation limits while retaining the
    # beginning (test inventory) and end (verdict/failure).
    if len(body) > 7500:
        body = body[:3500] + "\n... [annotation truncated] ...\n" + body[-3500:]
    level = "error" if rc != 0 else "notice"
    print(f"::{level} title={escape(title)}::{escape(body)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

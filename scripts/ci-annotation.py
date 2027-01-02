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
        priority = []
        for line in lines:
            stripped = line.strip()
            # VLESS G6 median/verdict lines are the decisive numbers
            # for the VLESS slice re-check; emit them first so the
            # annotation truncation below can never bury them in
            # the middle (observed on run 53229981874).
            if re.search(r"G6 VLESS (throughput|latency|tls-connect) (median|verdict):", line):
                priority.append(stripped)
                continue
            # Top-level Trojan verdicts plus the UDP subtests: the
            # full verbose inventory exceeds annotation limits.
            if re.search(r"^--- (PASS|FAIL|SKIP): TestTrojanRig\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestTrojanRigInteropUDP/", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestVMessRig\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestVLESSRig\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestVLESSRigFallbackDrillG7/", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestVLESSG7InternalErrorNoBackendSwap \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestVLESSS0\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestHy2Rig\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestHy2Rig\w+/", stripped):
                keep.append(stripped)
            elif re.search(
                r"(empty-packet adjudication|udp=false plane|UDP loopback unavailable|plane UDP legs skipped|server A leg skipped|C-2 evidence|G6 (throughput|latency|tls-connect) median:|G6 latency raw)",
                line,
            ):
                keep.append(stripped)
        if rc != 0:
            # Put the context immediately before each failure first,
            # so truncation can never hide the concrete error.
            contexts = []
            for i, line in enumerate(lines):
                if re.search(r"^--- FAIL", line.strip()) or "panic:" in line:
                    contexts.extend(x.strip() for x in lines[max(0, i - 18) : i + 1])
                    contexts.append("--")
            keep = contexts + keep
        keep = priority + keep
        title = "Selfdev differential rig evidence (Trojan + VMess + VLESS + Hysteria2)"
        body = "\n".join(keep) or "No rig result lines found in log."
    elif mode == "quics0":
        keep = []
        for line in lines:
            stripped = line.strip()
            if re.search(r"^--- (PASS|FAIL|SKIP): TestQUICS0\w+ \(", stripped):
                keep.append(stripped)
            elif re.search(r"^--- (PASS|FAIL|SKIP): TestQUICS0\w+/", stripped):
                keep.append(stripped)
            elif "QUICS0-EVIDENCE:" in line:
                keep.append(stripped)
        if rc != 0:
            contexts = []
            for i, line in enumerate(lines):
                if re.search(r"^--- FAIL", line.strip()) or "panic:" in line:
                    contexts.extend(x.strip() for x in lines[max(0, i - 18) : i + 1])
                    contexts.append("--")
            keep = contexts + keep
        title = "QUIC family S0 supplement evidence (Hysteria2 + TUIC)"
        body = "\n".join(keep) or "No QUICS0 result lines found in log."
    elif mode == "gotest":
        if rc == 0:
            return 0
        contexts = []
        for i, line in enumerate(lines):
            if re.search(r"^--- FAIL", line.strip()) or "panic:" in line:
                contexts.extend(x.strip() for x in lines[max(0, i - 18) : i + 1])
                contexts.append("--")
        title = "Go test failure"
        body = "\n".join(contexts) or "\n".join(lines[-40:])
    elif mode == "tail":
        if rc == 0:
            return 0
        # The caller appends the failing sub-build logs last, so
        # the final lines are the decisive ones.
        selected = [line.rstrip() for line in lines[-90:]]
        title = "CI failure log tail"
        body = "\n".join(selected) or "Log was empty."
    else:
        print(f"unknown mode {mode}", file=sys.stderr)
        return 2

    # Stay comfortably below annotation limits while retaining the
    # beginning (test inventory) and end (verdict/failure). The
    # quics0 mode carries a whole protocol family's closing
    # evidence per step, so it gets a larger budget. The trojan
    # (rig) mode budget grew when the Hysteria2 rig inventory
    # joined it; still well below the quics0 budget.
    limit = 20000 if mode == "quics0" else 8000
    if len(body) > limit:
        head = limit // 2
        body = body[:head] + "\n... [annotation truncated] ...\n" + body[-(limit - head - 40):]
    level = "error" if rc != 0 else "notice"
    print(f"::{level} title={escape(title)}::{escape(body)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

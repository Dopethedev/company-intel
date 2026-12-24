"""Minimal Python standard-library client example for the Company Intel CLI.

Uses argument lists (never shell=True), parses strict JSON/JSONL stdout,
and handles documented CLI exit codes 0, 2, 3, and 5 explicitly.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any


class IntelClientError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"intel exited {code}: {message}")
        self.code = code


class IntelClient:
    def __init__(self, binary: str | Path, data_dir: str | Path, *, offline: bool = True) -> None:
        self.binary = str(binary)
        self.data_dir = str(data_dir)
        self.offline = offline

    def call_json(self, *args: str, replay: str | Path | None = None) -> tuple[int, Any]:
        cmd = [self.binary, "--data-dir", self.data_dir, "--format", "json"]
        if replay is not None:
            cmd += ["--replay", str(replay)]
        elif self.offline:
            cmd.append("--offline")
        cmd += list(args)
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", timeout=60)
        if proc.returncode in (0, 2, 5):
            return proc.returncode, json.loads(proc.stdout)
        if proc.returncode == 3:
            raise IntelClientError(3, proc.stderr.strip() or "invalid invocation / verification failed")
        raise IntelClientError(proc.returncode, proc.stderr.strip() or "fatal error")

    def call_jsonl(self, *args: str, replay: str | Path | None = None) -> tuple[int, list[dict[str, Any]]]:
        cmd = [self.binary, "--data-dir", self.data_dir, "--format", "jsonl"]
        if replay is not None:
            cmd += ["--replay", str(replay)]
        elif self.offline:
            cmd.append("--offline")
        cmd += list(args)
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", timeout=60)
        if proc.returncode in (0, 2, 5):
            raw = proc.stdout.rstrip("\r\n")
            if not raw:
                return proc.returncode, []
            return proc.returncode, [json.loads(line) for line in raw.split("\n")]
        if proc.returncode == 3:
            raise IntelClientError(3, proc.stderr.strip() or "invalid invocation / verification failed")
        raise IntelClientError(proc.returncode, proc.stderr.strip() or "fatal error")


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3:
        print("Usage: python3 examples/intel_client.py <intel-bin> <data-dir>")
        raise SystemExit(2)
    client = IntelClient(sys.argv[1], sys.argv[2], offline=True)
    rc, runs = client.call_jsonl("runs", "list")
    print(f"exit={rc} runs={len(runs)}")

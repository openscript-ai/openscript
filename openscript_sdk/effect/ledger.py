"""An append-only, hash-chained record of every call the effect side saw.

Each line is one JSON entry that carries the hash of the line before it, so a
line cannot be changed, dropped or put in without every later hash changing.
The last hash is the head. Publish the head somewhere the gateway cannot
write, and a ledger rewritten afterwards no longer matches it.

The ledger is also the spent set. An ask is spent when its `intent` entry is
written, which is before the effect is attempted and after an fsync. A crash
between the two leaves an intent with no outcome: the ask stays spent and the
effect may or may not have happened. That is at most once, by choice. The
upstream service's own record says which.

Keep the file where no agent can write. On a disk an agent can reach, the
agent can delete it.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class ChainBroken(ValueError):
    """The file is not the chain it claims to be."""


class Spent(RuntimeError):
    """An intent was already recorded for this ask."""


def _hash(prev: str, body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


def verify_chain(lines: list[str]) -> str:
    """The head of a ledger given as lines, or ChainBroken at the first bad one."""
    prev = GENESIS
    for number, line in enumerate(lines):
        try:
            entry = json.loads(line)
            body = {key: value for key, value in entry.items() if key != "hash"}
            good = entry["prev"] == prev and entry["seq"] == number
            good = good and entry["hash"] == _hash(prev, body)
        except (ValueError, KeyError, TypeError) as error:
            raise ChainBroken(f"line {number} cannot be read: {error}") from error
        if not good:
            raise ChainBroken(f"line {number} does not follow line {number - 1}")
        prev = entry["hash"]
    return prev


class Ledger:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        lines = self.path.read_text().splitlines() if self.path.exists() else []
        # A line cut short by a crash was never acknowledged, so it is dropped.
        if lines and not lines[-1].endswith("}"):
            lines.pop()
            self.path.write_text("".join(line + "\n" for line in lines))
        self._head = verify_chain(lines)
        self._seq = len(lines)
        self._spent = {
            entry["ask"] for entry in map(json.loads, lines) if entry["kind"] == "intent"
        }

    @property
    def head(self) -> str:
        return self._head

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def spent(self, ask: str) -> bool:
        return ask in self._spent

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            return self._append(kind, fields)

    def intent(self, ask: str, **fields: Any) -> dict[str, Any]:
        """Spend the ask and record what is about to be done, as one step."""
        with self._lock:
            if ask in self._spent:
                raise Spent(ask)
            entry = self._append("intent", {"ask": ask, **fields})
            self._spent.add(ask)
            return entry

    def _append(self, kind: str, fields: dict[str, Any]) -> dict[str, Any]:
        body = {"seq": self._seq, "prev": self._head, "kind": kind, **fields}
        entry = {**body, "hash": _hash(self._head, body)}
        with self.path.open("a") as file:
            file.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
            file.flush()
            os.fsync(file.fileno())
        self._head, self._seq = entry["hash"], self._seq + 1
        return entry

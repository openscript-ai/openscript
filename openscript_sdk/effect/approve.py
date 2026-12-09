"""The person's side: see exactly what is asked, and sign it or not.

    python -m openscript_sdk.effect.approve keygen approver.key
    python -m openscript_sdk.effect.approve list
    python -m openscript_sdk.effect.approve yes ASK
    python -m openscript_sdk.effect.approve no ASK

The private key is a file on this machine and goes nowhere. `list` prints
each waiting ask with the bytes it would send. `yes` signs the call and the
bytes as this machine received them, and computes both digests itself. So a
gateway that shows one thing and stores another gets a signature that does
not verify for what it stored.

Every yes and no is appended to approvals.jsonl beside the key. That file is
the person's own record, kept apart from the gateway's ledger so the two can
be counted against each other.

OPENSCRIPT_EFFECT_URL, OPENSCRIPT_EFFECT_ADMIN and OPENSCRIPT_APPROVER_KEY
(the key file's path) say where everything is.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from openscript_sdk.effect.claims import Claim, content_digest, new_key, sign
from openscript_sdk.effect.gateway import Ask, call_digest

#: An approval is good for this long. An agent that waits longer asks again.
TTL_SECONDS = 3600


def _call(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        os.environ["OPENSCRIPT_EFFECT_URL"].rstrip("/") + path,
        data=None if payload is None else json.dumps(payload).encode(),
        method=method,
        headers={
            "Content-Type": "application/json",
            "x-openscript-admin": os.environ.get("OPENSCRIPT_EFFECT_ADMIN", ""),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            answer: dict[str, Any] = json.loads(response.read())
    except urllib.error.HTTPError as error:
        answer = json.loads(error.read() or b"{}")
    return answer


def pending() -> list[Ask]:
    return [Ask.from_json(item) for item in _call("GET", "/v1/pending").get("asks", [])]


def claim_for(ask: Ask, expires: int) -> Claim:
    """The claim for what this machine was shown, digests computed here."""
    return Claim(
        ask.id,
        ask.agent,
        ask.sandbox,
        call_digest(ask.tool, ask.args),
        content_digest(ask.body),
        expires,
    )


def show(ask: Ask) -> str:
    return (
        f"ask {ask.id} from {ask.agent} (sandbox {ask.sandbox or 'not reported'})\n"
        f"  call: {ask.tool} {json.dumps(ask.args, sort_keys=True)}\n"
        f"  bytes: {len(ask.body)}, sha256 {content_digest(ask.body)}\n"
        f"----- the exact bytes -----\n{ask.body.decode('utf-8', 'replace')}\n----- end -----"
    )


def decide(ask: Ask, yes: bool, key_file: Path, now: float | None = None) -> bool:
    """Sign and post a yes, or post a no. Either way, write it down here first."""
    expires = int((time.time() if now is None else now) + TTL_SECONDS)
    record = {
        "at": int(time.time() if now is None else now),
        "ask": ask.id,
        "agent": ask.agent,
        "decision": "yes" if yes else "no",
        "call": call_digest(ask.tool, ask.args),
        "content": content_digest(ask.body),
    }
    with (key_file.parent / "approvals.jsonl").open("a") as log:
        log.write(json.dumps(record) + "\n")
    if not yes:
        return bool(_call("POST", "/v1/deny", {"ask": ask.id}).get("denied"))
    signature = sign(key_file.read_text().strip(), claim_for(ask, expires))
    answer = _call(
        "POST", "/v1/approve", {"ask": ask.id, "expires": expires, "signature": signature}
    )
    return bool(answer.get("approved"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="See what agents ask for, and sign it or not.")
    parser.add_argument("command", choices=["keygen", "list", "yes", "no"])
    parser.add_argument("target", nargs="?")
    args = parser.parse_args(argv)
    if args.command == "keygen":
        path = Path(args.target or "approver.key")
        if path.exists():
            print(f"{path} exists; not overwriting it", file=sys.stderr)
            return 1
        private, public = new_key()
        path.touch(mode=0o600)
        path.write_text(private + "\n")
        print(public)
        return 0
    waiting = pending()
    if args.command == "list":
        print("\n\n".join(show(ask) for ask in waiting) or "nothing is waiting")
        return 0
    chosen = [ask for ask in waiting if ask.id == args.target]
    if not chosen:
        print(f"no waiting ask {args.target}", file=sys.stderr)
        return 1
    print(show(chosen[0]))
    done = decide(chosen[0], args.command == "yes", Path(os.environ["OPENSCRIPT_APPROVER_KEY"]))
    print("recorded" if done else "the gateway refused it")
    return 0 if done else 1


if __name__ == "__main__":
    sys.exit(main())

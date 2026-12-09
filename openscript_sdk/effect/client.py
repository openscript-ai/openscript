"""The agent's side of the effect gateway, as one file with no dependencies.

Copy it into a sandbox and run it; it imports nothing from this package.

    python3 client.py ask send_report --arg title="Nightly report" --file report.md
    python3 client.py wait ASK --seconds 600
    python3 client.py send ASK send_report --arg title="Nightly report" --file report.md

`ask` shows a person the exact call and bytes. `send` must repeat them
exactly: the approval is for those and nothing else, and it works once.

OPENSCRIPT_EFFECT_URL is where the gateway is. Nothing here identifies the
caller. The platform does that outside the sandbox, so there is no secret in
here to steal. OPENSCRIPT_EFFECT_AGENT exists for runs on one machine, where
there is no platform to do it.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request


def call(
    method: str, path: str, payload: dict[str, object] | None = None
) -> tuple[int, dict[str, object]]:
    request = urllib.request.Request(
        os.environ["OPENSCRIPT_EFFECT_URL"].rstrip("/") + path,
        data=None if payload is None else json.dumps(payload).encode(),
        method=method,
        headers={"Content-Type": "application/json"},
    )
    if os.environ.get("OPENSCRIPT_EFFECT_AGENT"):
        request.add_header("x-openscript-agent", os.environ["OPENSCRIPT_EFFECT_AGENT"])
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read() or b"{}")
        except ValueError:
            return error.code, {}


def _payload(args: argparse.Namespace) -> dict[str, object]:
    with open(args.file, "rb") as file:
        body = file.read()
    pairs = dict(item.split("=", 1) for item in args.arg)
    return {"tool": args.tool, "args": pairs, "body": base64.b64encode(body).decode()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ask for, wait on and send one approved effect.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("ask", "send"):
        command = commands.add_parser(name)
        if name == "send":
            command.add_argument("ask")
        command.add_argument("tool")
        command.add_argument("--arg", action="append", default=[], metavar="KEY=VALUE")
        command.add_argument("--file", required=True)
    wait = commands.add_parser("wait")
    wait.add_argument("ask")
    wait.add_argument("--seconds", type=float, default=0)
    args = parser.parse_args(argv)

    if args.command == "ask":
        status, answer = call("POST", "/v1/ask", _payload(args))
    elif args.command == "send":
        status, answer = call("POST", "/v1/effect", {**_payload(args), "ask": args.ask})
    else:
        deadline = time.time() + args.seconds
        while True:
            status, answer = call("GET", f"/v1/ask/{args.ask}")
            if answer.get("state") != "pending" or time.time() >= deadline:
                break
            time.sleep(5)
    print(json.dumps(answer))
    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())

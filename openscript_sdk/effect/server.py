"""The gateway over HTTP, for callers that are not in its process.

Three kinds of caller, told apart by what the transport adds and not by what
they say:

- An agent. The platform adds a secret header to its requests on the way out
  of its sandbox, which the agent never sees. The gateway keeps only the
  SHA-256 of each agent's secret. Without a known one, every agent route
  answers 401.
- The person's tool, which lists what is waiting. It sends an admin secret.
- Anyone, for two routes that need no secret: the ledger's head, and
  /v1/approve. An approval is a signature, so it does not matter who posts
  it. One that does not verify changes nothing.

Standard library only. Bodies are JSON, with the effect's bytes in base64.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from openscript_sdk.effect.gateway import Ask, Gateway

AGENT_HEADER = "x-openscript-agent"
ADMIN_HEADER = "x-openscript-admin"
SANDBOX_HEADER = "archil-sandbox-id"
MAX_BODY = 1024 * 1024
#: A chunk size is hex digits and nothing else: not "-1", "0x10" or "1_0".
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")


def secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def serve(
    gateway: Gateway,
    *,
    agents: Mapping[str, str],
    admin: str,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    """A server for `gateway`, not yet started. `agents` maps secret_hash to agent."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes:
            """The request's bytes, framed by Content-Length or sent chunked.

            Archil's egress forwarding re-sends an agent's body chunked, with
            no Content-Length (measured 2026-12-09). Either way, no more than
            MAX_BODY is read.
            """
            if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= MAX_BODY:
                    raise ValueError("no body, or one too large")
                return self.rfile.read(length)
            body = b""
            while True:
                line = self.rfile.readline(64).split(b";")[0].strip()
                if not CHUNK_SIZE.fullmatch(line):
                    raise ValueError("a chunk size that is not hex digits")
                size = int(line, 16)
                if size == 0:
                    while self.rfile.readline(1024).strip():
                        pass  # trailers, which carry nothing this server reads
                    break
                if len(body) + size > MAX_BODY:
                    raise ValueError("a body too large")
                body += self.rfile.read(size)
                self.rfile.readline(8)
            if not body:
                raise ValueError("no body")
            return body

        def _json(self) -> dict[str, Any]:
            data = json.loads(self._body())
            if not isinstance(data, dict):
                raise ValueError("the body is not an object")
            return data

        def _agent(self) -> str | None:
            return agents.get(secret_hash(self.headers.get(AGENT_HEADER, "")))

        def _is_admin(self) -> bool:
            return secret_hash(self.headers.get(ADMIN_HEADER, "")) == admin

        def do_GET(self) -> None:
            if self.path == "/v1/head":
                return self._send(200, {"head": gateway.ledger.head})
            if self.path == "/v1/pending":
                if not self._is_admin():
                    return self._send(401, {"error": "admin only"})
                return self._send(200, {"asks": [ask.to_json() for ask in gateway.pending()]})
            if self.path.startswith("/v1/ask/"):
                agent = self._agent()
                if agent is None:
                    return self._send(401, {"error": "unknown caller"})
                return self._send(200, {"state": gateway.state(agent, self.path.split("/")[-1])})
            self._send(404, {"error": "no such route"})

        def do_POST(self) -> None:
            try:
                data = self._json()
                if self.path == "/v1/approve":
                    done = gateway.approve(
                        str(data["ask"]), int(data["expires"]), str(data["signature"])
                    )
                    return self._send(200 if done else 409, {"approved": done})
                if self.path == "/v1/deny":
                    if not self._is_admin():
                        return self._send(401, {"error": "admin only"})
                    return self._send(200, {"denied": gateway.deny(str(data["ask"]))})
                agent = self._agent()
                if agent is None:
                    return self._send(401, {"error": "unknown caller"})
                sandbox = self.headers.get(SANDBOX_HEADER, "")
                tool, args = str(data["tool"]), dict(data.get("args") or {})
                body = base64.b64decode(data.get("body", ""), validate=True)
                if self.path == "/v1/ask":
                    asked = gateway.ask(agent, sandbox, tool, args, body)
                    if isinstance(asked, Ask):
                        return self._send(200, {"ask": asked.id, "content": asked.content})
                    return self._send(429 if asked == "over_limit" else 400, {"refused": asked})
                if self.path == "/v1/effect":
                    outcome = gateway.effect(agent, sandbox, str(data["ask"]), tool, args, body)
                    status = 200 if outcome.applied else 403 if outcome.refusal else 502
                    return self._send(
                        status,
                        {
                            "applied": outcome.applied,
                            "refused": outcome.refusal,
                            "status": outcome.status,
                            "record": outcome.record,
                        },
                    )
            except (ValueError, KeyError, TypeError) as error:
                return self._send(400, {"error": f"bad request: {type(error).__name__}"})
            self._send(404, {"error": "no such route"})

    return ThreadingHTTPServer((host, port), Handler)

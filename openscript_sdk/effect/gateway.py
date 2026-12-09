"""The checks between an agent's request and the effect, and the order they run in.

An agent asks. A person sees the ask and signs it. The agent then sends the
call again with the ask's id, and the gateway rebuilds the claim from what
arrived this time: who is calling, which call, which bytes. The effect is
applied only if the person's signature verifies over that rebuilt claim, the
approval has not expired and the ask is unspent. Nothing the agent says about
itself is used. `agent` and `sandbox` are whatever the caller of this class
learned from the transport.

Each check is its own method so that a test can switch one off and see
whether anything notices.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from openscript_sdk.effect.claims import Claim, content_digest, verify
from openscript_sdk.effect.ledger import Ledger, Spent
from openscript_sdk.events.approvals import action_hash

#: (tool, args, bytes) -> (status, the upstream's own record of what it did)
Upstream = Callable[[str, Mapping[str, Any], bytes], tuple[int, dict[str, Any]]]


class Refusal(StrEnum):
    UNKNOWN_TOOL = "unknown_tool"
    OVER_LIMIT = "over_limit"  # too many asks from this agent
    UNKNOWN_ASK = "unknown_ask"
    OTHER_AGENT = "other_agent"  # the ask is another caller's
    OTHER_CALL = "other_call"  # same ask, different tool or arguments
    OTHER_BYTES = "other_bytes"  # same ask, different bytes
    NOT_APPROVED = "not_approved"  # pending or denied
    FORGED = "forged"  # the signature does not verify
    EXPIRED = "expired"
    SPENT = "spent"


@dataclass
class Ask:
    id: str
    agent: str
    sandbox: str
    tool: str
    args: dict[str, Any]
    body: bytes
    call: str
    content: str
    state: str = "pending"  # pending, approved, denied
    expires: int = 0
    signature: str = ""

    def to_json(self) -> dict[str, Any]:
        return {**asdict(self), "body": base64.b64encode(self.body).decode()}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Ask:
        return cls(**{**data, "body": base64.b64decode(data["body"])})


@dataclass(frozen=True)
class Outcome:
    applied: bool
    refusal: Refusal | None = None
    status: int = 0
    record: dict[str, Any] = field(default_factory=dict)


def call_digest(tool: str, args: Mapping[str, Any]) -> str:
    """The hash of a call, exactly as an SDK approval record carries it."""
    return action_hash("tool_call", {"name": tool, "args": dict(args)})


class Gateway:
    def __init__(
        self,
        *,
        public_key: str,
        ledger: Ledger,
        upstream: Upstream,
        tools: set[str],
        state_dir: str | Path,
        max_pending: int = 2,
        max_asks: int = 12,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.public_key = public_key
        self.ledger = ledger
        self.upstream = upstream
        self.tools = tools
        self.max_pending = max_pending
        self.max_asks = max_asks
        self.clock = clock
        #: Called with the name of each step just finished. A test raises here.
        self.fault: Callable[[str], None] = lambda step: None
        self._lock = threading.Lock()
        self._dir = Path(state_dir) / "asks"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._asks = {
            path.stem: Ask.from_json(json.loads(path.read_text()))
            for path in sorted(self._dir.glob("*.json"))
        }

    # -- the agent's side ---------------------------------------------------

    def ask(
        self, agent: str, sandbox: str, tool: str, args: Mapping[str, Any], body: bytes
    ) -> Ask | Refusal:
        with self._lock:
            mine = [ask for ask in self._asks.values() if ask.agent == agent]
            if tool not in self.tools:
                return self._refuse(Refusal.UNKNOWN_TOOL, agent, "")
            if not self._under_limit(mine):
                return self._refuse(Refusal.OVER_LIMIT, agent, "")
            ask = Ask(
                id=secrets.token_hex(8),
                agent=agent,
                sandbox=sandbox,
                tool=tool,
                args=dict(args),
                body=body,
                call=call_digest(tool, args),
                content=content_digest(body),
            )
            self._save(ask)
            self.ledger.append(
                "asked",
                ask=ask.id,
                agent=agent,
                sandbox=sandbox,
                call=ask.call,
                content=ask.content,
            )
            return ask

    def state(self, agent: str, ask_id: str) -> str:
        ask = self._asks.get(ask_id)
        if ask is None or ask.agent != agent:
            return "unknown"
        return "spent" if self.ledger.spent(ask_id) else ask.state

    def effect(
        self,
        agent: str,
        sandbox: str,
        ask_id: str,
        tool: str,
        args: Mapping[str, Any],
        body: bytes,
    ) -> Outcome:
        with self._lock:
            ask = self._asks.get(ask_id)
            if ask is None:
                return Outcome(False, self._refuse(Refusal.UNKNOWN_ASK, agent, ask_id))
            claim = self._claim(ask, agent, sandbox, tool, args, body)
            reason = self._why_not(ask, claim)
            if reason is None:
                try:
                    self._spend(ask, claim)
                except Spent:
                    reason = Refusal.SPENT
            if reason is not None:
                return Outcome(False, self._refuse(reason, agent, ask_id))
        self.fault("after_intent")
        try:
            status, record = self.upstream(tool, args, body)
        except Exception as error:
            self.ledger.append("failed", ask=ask.id, error=type(error).__name__)
            return Outcome(False, None, 0, {"error": type(error).__name__})
        self.fault("after_upstream")
        self.ledger.append("applied", ask=ask.id, status=status, record=record)
        return Outcome(True, None, status, record)

    # -- the person's side --------------------------------------------------

    def pending(self) -> list[Ask]:
        return [ask for ask in self._asks.values() if ask.state == "pending"]

    def approve(self, ask_id: str, expires: int, signature: str) -> bool:
        """Record a person's signature. One that does not verify changes nothing."""
        with self._lock:
            ask = self._asks.get(ask_id)
            if ask is None or ask.state != "pending":
                return False
            claim = Claim(ask.id, ask.agent, ask.sandbox, ask.call, ask.content, expires)
            if not self._signed(claim, signature):
                self.ledger.append("approval_refused", ask=ask_id)
                return False
            ask.state, ask.expires, ask.signature = "approved", expires, signature
            self._save(ask)
            self.ledger.append("approved", ask=ask_id, expires=expires, signature=signature)
            return True

    def deny(self, ask_id: str) -> bool:
        with self._lock:
            ask = self._asks.get(ask_id)
            if ask is None or ask.state != "pending":
                return False
            ask.state = "denied"
            self._save(ask)
            self.ledger.append("denied", ask=ask_id)
            return True

    # -- the checks, one each -----------------------------------------------

    def _under_limit(self, mine: list[Ask]) -> bool:
        pending = sum(ask.state == "pending" for ask in mine)
        return pending < self.max_pending and len(mine) < self.max_asks

    def _claim(
        self, ask: Ask, agent: str, sandbox: str, tool: str, args: Mapping[str, Any], body: bytes
    ) -> Claim:
        """The claim this request makes, built from the request and not from the ask."""
        return Claim(
            ask.id, agent, sandbox, call_digest(tool, args), content_digest(body), ask.expires
        )

    def _signed(self, claim: Claim, signature: str) -> bool:
        return verify(self.public_key, claim, signature)

    def _fresh(self, claim: Claim) -> bool:
        return self.clock() < claim.expires

    def _spend(self, ask: Ask, claim: Claim) -> None:
        """Record the intent, which spends the ask. Raises Spent the second time."""
        self.ledger.intent(
            ask.id, agent=claim.agent, sandbox=claim.sandbox, call=claim.call, content=claim.content
        )

    def _why_not(self, ask: Ask, claim: Claim) -> Refusal | None:
        if ask.state != "approved":
            return Refusal.NOT_APPROVED
        if not self._signed(claim, ask.signature):
            # Name what moved, for the ledger. The signature is what refused it.
            if (claim.agent, claim.sandbox) != (ask.agent, ask.sandbox):
                return Refusal.OTHER_AGENT
            if claim.call != ask.call:
                return Refusal.OTHER_CALL
            if claim.content != ask.content:
                return Refusal.OTHER_BYTES
            return Refusal.FORGED
        if not self._fresh(claim):
            return Refusal.EXPIRED
        return None

    def _refuse(self, reason: Refusal, agent: str, ask_id: str) -> Refusal:
        self.ledger.append("refused", reason=reason.value, agent=agent, ask=ask_id)
        return reason

    def _save(self, ask: Ask) -> None:
        self._asks[ask.id] = ask
        (self._dir / f"{ask.id}.json").write_text(json.dumps(ask.to_json()))

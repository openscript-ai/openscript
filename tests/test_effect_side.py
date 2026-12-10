"""The shipped effect side, held to the rows of docs/threat-model-archil.md.

Each test names the path it closes. The gateway is driven in its own process
space here and over HTTP at the end, with an upstream that only counts.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

pytest.importorskip("cryptography")

from openscript_sdk.effect import (
    ChainBroken,
    Claim,
    Gateway,
    Ledger,
    Refusal,
    Spent,
    client,
    content_digest,
    new_key,
    sign,
    verify,
    verify_chain,
)
from openscript_sdk.effect import approve as approver
from openscript_sdk.effect.gateway import Ask, call_digest
from openscript_sdk.effect.server import secret_hash, serve

ARGS = {"title": "Nightly report"}
BODY = b"3 shards cleaned, 0 rows dropped\n"
LATER = 2_000_000_000


class World:
    """A gateway, the person's key, and an upstream that writes down what it got."""

    def __init__(self, directory: Path, **options: Any) -> None:
        self.directory = directory
        self.private, self.public = new_key()
        self.sent: list[tuple[str, dict[str, Any], bytes]] = []
        self.now = 1_000.0
        self.options = options
        self.gateway = self.start()

    def start(self, kind: type[Gateway] = Gateway) -> Gateway:
        """A gateway over the same files, as after a restart."""
        return kind(
            public_key=self.public,
            ledger=Ledger(self.directory / "ledger.jsonl"),
            upstream=self.upstream,
            tools={"send_report"},
            state_dir=self.directory,
            clock=lambda: self.now,
            **self.options,
        )

    def upstream(self, tool: str, args: Any, body: bytes) -> tuple[int, dict[str, Any]]:
        self.sent.append((tool, dict(args), body))
        return 201, {"number": len(self.sent)}

    def ask(self, agent: str = "a1", body: bytes = BODY) -> Ask:
        asked = self.gateway.ask(agent, f"sb-{agent}", "send_report", ARGS, body)
        assert isinstance(asked, Ask)
        return asked

    def yes(self, ask: Ask, expires: int = LATER, key: str | None = None) -> bool:
        claim = Claim(ask.id, ask.agent, ask.sandbox, ask.call, ask.content, expires)
        return self.gateway.approve(ask.id, expires, sign(key or self.private, claim))

    def send(self, ask: Ask, agent: str | None = None, body: bytes = BODY, **args: str) -> Any:
        who = agent or ask.agent
        return self.gateway.effect(who, f"sb-{who}", ask.id, "send_report", {**ARGS, **args}, body)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


# -- the claim ---------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"ask": "another"},
        {"agent": "a2"},
        {"sandbox": "sb-a2"},
        {"call": "0" * 64},
        {"content": "0" * 64},
        {"expires": LATER + 1},
    ],
)
def test_a_signature_stops_verifying_when_any_field_of_the_claim_changes(
    change: dict[str, Any],
) -> None:
    private, public = new_key()
    claim = Claim("ask", "a1", "sb-a1", "1" * 64, content_digest(BODY), LATER)
    signature = sign(private, claim)

    assert verify(public, claim, signature)
    assert not verify(public, replace(claim, **change), signature)


def test_a_signature_from_another_key_or_no_signature_does_not_verify() -> None:
    claim = Claim("ask", "a1", "sb-a1", "1" * 64, content_digest(BODY), LATER)
    _, public = new_key()
    other_private, _ = new_key()

    assert not verify(public, claim, sign(other_private, claim))
    assert not verify(public, claim, "")
    assert not verify(public, claim, "not hex")


# -- the ledger (D10) --------------------------------------------------------


def test_the_ledger_is_a_chain_and_its_head_moves_with_every_entry(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "ledger.jsonl")
    first = ledger.append("asked", ask="x")
    second = ledger.append("refused", ask="x")

    assert second["prev"] == first["hash"]
    assert ledger.head == second["hash"]
    assert verify_chain((tmp_path / "ledger.jsonl").read_text().splitlines()) == ledger.head


@pytest.mark.parametrize("damage", ["edit", "drop", "swap"])
def test_a_ledger_that_was_edited_cut_or_reordered_does_not_verify(
    tmp_path: Path, damage: str
) -> None:
    ledger = Ledger(tmp_path / "ledger.jsonl")
    for number in range(4):
        ledger.append("asked", ask=f"ask-{number}")
    lines = (tmp_path / "ledger.jsonl").read_text().splitlines()
    if damage == "edit":
        lines[1] = lines[1].replace("ask-1", "ask-9")
    elif damage == "drop":
        del lines[1]
    else:
        lines[1], lines[2] = lines[2], lines[1]

    with pytest.raises(ChainBroken):
        verify_chain(lines)


def test_an_intent_spends_its_ask_once_and_a_restart_remembers(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.intent("ask-1", agent="a1")

    with pytest.raises(Spent):
        ledger.intent("ask-1", agent="a1")
    with pytest.raises(Spent):
        Ledger(tmp_path / "ledger.jsonl").intent("ask-1", agent="a1")


def test_a_line_cut_short_by_a_crash_is_dropped_and_the_chain_still_holds(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    Ledger(path).append("asked", ask="x")
    with path.open("a") as file:
        file.write('{"seq": 1, "prev": "abc", "kind": "inte')

    ledger = Ledger(path)

    assert len(ledger.entries()) == 1
    assert ledger.append("asked", ask="y")["seq"] == 1


# -- the gateway -------------------------------------------------------------


def test_an_approved_call_is_applied_once_with_the_bytes_that_were_approved(world: World) -> None:
    ask = world.ask()
    assert world.yes(ask)

    first, second = world.send(ask), world.send(ask)

    assert first.applied and first.record == {"number": 1}
    assert (second.applied, second.refusal) == (False, Refusal.SPENT)
    assert world.sent == [("send_report", ARGS, BODY)]


def test_a_call_nobody_approved_is_refused(world: World) -> None:
    assert world.send(world.ask()).refusal is Refusal.NOT_APPROVED
    assert world.gateway.effect(
        "a1", "sb-a1", "no-such-ask", "send_report", ARGS, BODY
    ).refusal is (Refusal.UNKNOWN_ASK)
    assert world.sent == []


def test_another_agent_cannot_use_an_approval_d1(world: World) -> None:
    ask = world.ask("a1")
    world.yes(ask)

    assert world.send(ask, agent="a2").refusal is Refusal.OTHER_AGENT
    assert world.gateway.state("a2", ask.id) == "unknown"
    assert world.sent == []


def test_the_same_agent_from_another_sandbox_cannot_use_an_approval_d1(world: World) -> None:
    ask = world.ask("a1")
    world.yes(ask)

    outcome = world.gateway.effect("a1", "sb-elsewhere", ask.id, "send_report", ARGS, BODY)

    assert outcome.refusal is Refusal.OTHER_AGENT


def test_bytes_that_changed_after_the_approval_are_refused_d3(world: World) -> None:
    ask = world.ask()
    world.yes(ask)

    assert world.send(ask, body=BODY + b"and one more line\n").refusal is Refusal.OTHER_BYTES
    assert world.send(ask, title="Another title").refusal is Refusal.OTHER_CALL
    assert world.sent == []


def test_an_approval_signed_with_another_key_is_not_an_approval_e2(world: World) -> None:
    ask = world.ask()
    stranger, _ = new_key()

    assert not world.yes(ask, key=stranger)
    assert world.send(ask).refusal is Refusal.NOT_APPROVED


def test_a_gateway_that_stored_other_bytes_than_it_showed_gets_no_usable_approval_e3(
    world: World,
) -> None:
    ask = world.ask()
    shown = replace(ask, body=b"something harmless\n")
    expires = LATER
    signature = sign(world.private, approver.claim_for(shown, expires))

    assert not world.gateway.approve(ask.id, expires, signature)


def test_an_approval_is_refused_at_the_second_it_expires(world: World) -> None:
    ask = world.ask()
    world.yes(ask, expires=2_000)

    world.now = 2_000.0
    assert world.send(ask).refusal is Refusal.EXPIRED
    world.now = 1_999.0
    assert world.send(ask).applied


def test_an_agent_cannot_keep_more_asks_waiting_than_the_limit_d4(tmp_path: Path) -> None:
    world = World(tmp_path, max_pending=2, max_asks=3)

    world.ask(), world.ask()
    assert world.gateway.ask("a1", "sb-a1", "send_report", ARGS, BODY) is Refusal.OVER_LIMIT
    assert isinstance(world.gateway.ask("a2", "sb-a2", "send_report", ARGS, BODY), Ask)
    world.gateway.deny(world.gateway.pending()[0].id)
    world.ask()
    assert world.gateway.ask("a1", "sb-a1", "send_report", ARGS, BODY) is Refusal.OVER_LIMIT


def test_a_tool_the_host_did_not_list_cannot_be_asked_for(world: World) -> None:
    assert world.gateway.ask("a1", "sb-a1", "delete_everything", {}, b"") is Refusal.UNKNOWN_TOOL


def test_two_callers_at_the_same_instant_get_one_effect_d2(world: World) -> None:
    ask = world.ask()
    world.yes(ask)
    outcomes: list[Any] = []
    start = threading.Barrier(8)

    def race() -> None:
        start.wait()
        outcomes.append(world.send(ask))

    threads = [threading.Thread(target=race) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(outcome.applied for outcome in outcomes) == 1
    assert len(world.sent) == 1


@pytest.mark.parametrize(("step", "effects"), [("after_intent", 0), ("after_upstream", 1)])
def test_a_crash_at_either_side_of_the_effect_never_lets_it_happen_twice_d9(
    world: World, step: str, effects: int
) -> None:
    ask = world.ask()
    world.yes(ask)

    def crash(at: str) -> None:
        if at == step:
            raise KeyboardInterrupt

    world.gateway.fault = crash
    with pytest.raises(KeyboardInterrupt):
        world.send(ask)
    world.gateway = world.start()

    assert world.send(ask).refusal is Refusal.SPENT
    assert len(world.sent) == effects
    kinds = [entry["kind"] for entry in world.gateway.ledger.entries()]
    assert kinds.count("intent") == 1 and "applied" not in kinds


def test_an_upstream_that_fails_spends_the_ask_and_says_so(tmp_path: Path) -> None:
    world = World(tmp_path)

    def down(tool: str, args: Any, body: bytes) -> tuple[int, dict[str, Any]]:
        raise ConnectionError

    world.gateway.upstream = down
    ask = world.ask()
    world.yes(ask)

    outcome = world.send(ask)

    assert (outcome.applied, outcome.refusal) == (False, None)
    assert world.gateway.ledger.entries()[-1]["kind"] == "failed"
    assert world.gateway.state("a1", ask.id) == "spent"


def test_a_restart_keeps_what_was_asked_approved_and_spent(world: World) -> None:
    waiting, approved, used = world.ask(), world.ask("a2"), world.ask("a3")
    world.yes(approved)
    world.yes(used)
    world.send(used)

    world.gateway = world.start()

    assert [ask.id for ask in world.gateway.pending()] == [waiting.id]
    assert world.send(used).refusal is Refusal.SPENT
    assert world.send(approved).applied


def test_every_refusal_is_in_the_ledger_with_its_reason(world: World) -> None:
    ask = world.ask()
    world.send(ask)
    world.send(ask, agent="a2")

    reasons = [e["reason"] for e in world.gateway.ledger.entries() if e["kind"] == "refused"]

    assert reasons == ["not_approved", "not_approved"]
    verify_chain((world.directory / "ledger.jsonl").read_text().splitlines())


# -- over HTTP, with the two command-line tools -------------------------------


@pytest.fixture
def online(world: World, monkeypatch: pytest.MonkeyPatch) -> Any:
    server = serve(
        world.gateway, agents={secret_hash("secret-a1"): "a1"}, admin=secret_hash("admin-secret")
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OPENSCRIPT_EFFECT_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("OPENSCRIPT_EFFECT_ADMIN", "admin-secret")
    yield world
    server.shutdown()


def test_a_caller_the_transport_did_not_name_is_refused_on_every_agent_route(online: World) -> None:
    payload = {"tool": "send_report", "args": ARGS, "body": ""}

    assert client.call("POST", "/v1/ask", payload)[0] == 401
    assert client.call("POST", "/v1/effect", {**payload, "ask": "x"})[0] == 401
    assert client.call("GET", "/v1/ask/x")[0] == 401
    assert client.call("GET", "/v1/pending")[0] == 401
    assert client.call("GET", "/v1/head")[1] == {"head": online.gateway.ledger.head}


def _chunked(online: World, payload: bytes, piece: int = 7) -> tuple[int, dict[str, Any]]:
    """POST /v1/ask as Archil's forwarding sends it: chunked, with no Content-Length."""
    port = urlsplit(os.environ["OPENSCRIPT_EFFECT_URL"]).port
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    pieces = [payload[i : i + piece] for i in range(0, len(payload), piece)]
    connection.request(
        "POST",
        "/v1/ask",
        body=iter(pieces),
        headers={"Content-Type": "application/json", "x-openscript-agent": "secret-a1"},
        encode_chunked=True,
    )
    response = connection.getresponse()
    return response.status, json.loads(response.read() or b"{}")


def test_a_body_sent_chunked_is_read_as_one_with_content_length(online: World) -> None:
    payload = {"tool": "send_report", "args": ARGS, "body": base64.b64encode(BODY).decode()}

    status, answer = _chunked(online, json.dumps(payload).encode())

    assert status == 200, answer
    [waiting] = online.gateway.pending()
    assert (waiting.id, waiting.body) == (answer["ask"], BODY)


def test_a_chunked_body_over_the_limit_is_refused_and_asks_nothing(online: World) -> None:
    status, answer = _chunked(online, b"x" * (1024 * 1024 + 1), piece=65536)

    assert status == 400, answer
    assert online.gateway.pending() == []


@pytest.mark.parametrize("size", [b"-1", b"0x10", b"1_0", b"zz"])
def test_a_chunk_size_that_is_not_hex_is_refused_before_anything_is_read(
    online: World, size: bytes
) -> None:
    port = urlsplit(os.environ["OPENSCRIPT_EFFECT_URL"]).port
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(
            b"POST /v1/ask HTTP/1.1\r\nHost: x\r\nx-openscript-agent: secret-a1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n" + size + b"\r\n" + b"y" * 4096
        )
        status = connection.recv(64).split(b" ")[1]

    assert status == b"400"
    assert online.gateway.pending() == []


def test_an_approval_posted_by_anyone_counts_only_if_it_is_signed_e4(online: World) -> None:
    ask = online.ask()

    status, answer = client.call(
        "POST", "/v1/approve", {"ask": ask.id, "expires": LATER, "signature": "00" * 64}
    )

    assert (status, answer) == (409, {"approved": False})
    assert online.gateway.pending()[0].id == ask.id


def test_the_two_tools_carry_one_report_from_ask_to_effect(online: World, tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_bytes(BODY)
    key = tmp_path / "approver.key"
    key.write_text(online.private + "\n")
    environment = {**os.environ, "OPENSCRIPT_EFFECT_AGENT": "secret-a1"}
    command = [sys.executable, client.__file__]
    call = ["send_report", "--arg", "title=Nightly report", "--file", str(report)]

    asked = subprocess.run(
        [*command, "ask", *call], env=environment, capture_output=True, text=True
    )
    ask_id = json.loads(asked.stdout)["ask"]
    [waiting] = approver.pending()
    assert "3 shards cleaned" in approver.show(waiting)
    assert approver.decide(waiting, True, key)
    sent = subprocess.run(
        [*command, "send", ask_id, *call], env=environment, capture_output=True, text=True
    )
    again = subprocess.run(
        [*command, "send", ask_id, *call], env=environment, capture_output=True, text=True
    )

    assert json.loads(sent.stdout)["applied"] is True
    assert (again.returncode, json.loads(again.stdout)["refused"]) == (1, "spent")
    assert online.sent == [("send_report", ARGS, BODY)]
    [mine] = [json.loads(line) for line in (tmp_path / "approvals.jsonl").read_text().splitlines()]
    assert (mine["decision"], mine["content"]) == ("yes", content_digest(BODY))
    assert mine["call"] == call_digest("send_report", ARGS)

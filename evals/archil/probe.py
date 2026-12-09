"""What an Archil account, sandbox and shared disk do, measured and not read.

docs/raw-material-archil.md quotes the files this writes under
evals/archil/results/. Each command answers one question the design needs
settled before it exists:

    python -m evals.archil.probe account   which plan, and may I set egress and a 24 h session
    python -m evals.archil.probe reach     what root in a sandbox sees and can reach
    python -m evals.archil.probe race      does one name have one winner across sandboxes
    python -m evals.archil.probe crash     does an fsynced file outlive a killed kernel
    python -m evals.archil.probe show      print the results as tables

`race --local` runs the same workers as processes on this machine, which
checks the probe and says nothing about Archil.

Needs ARCHIL_API_KEY and ARCHIL_REGION, and `pip install -e ".[archil]"`.
The key stays on this machine: no command passes it, or anything made from
it, into a sandbox. Every sandbox and disk made here is deleted before the
command returns, and one that could not be is named on stderr.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from evals.archil import guest

HERE = Path(__file__).parent
RESULTS = HERE / "results"
GUEST = HERE / "guest.py"
#: A public image that has python3. Archil's own exec image is not described.
IMAGE = "python:3.12-slim"
MOUNT = "/mnt/shared"
IN_SANDBOX = {"OPENSCRIPT_IN_SANDBOX": "1"}


def judge(rows: list[dict[str, Any]], files: dict[str, str]) -> dict[str, Any]:
    """Count, for each way of claiming a name, the rounds that had one winner.

    `rows` are the workers' own reports. `files` is what the disk holds
    afterwards, read by a client that took no part. A claim is only as good
    as their agreement: a worker that was told it won, on a file that names
    another worker, is counted in `disagrees`.
    """
    verdict: dict[str, Any] = {}
    for op in guest.OPS:
        by_round: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            if row["op"] == op:
                by_round[row["round"]].append(row)
        winners = {
            n: [r["worker"] for r in rs if r["result"] == "won"] for n, rs in by_round.items()
        }
        losses = [r for rs in by_round.values() for r in rs if r["result"] == "lost"]
        spread = [
            1000 * (max(r["at"] for r in rs) - min(r["at"] for r in rs)) for rs in by_round.values()
        ]
        verdict[op] = {
            "rounds": len(by_round),
            "one_winner": sum(len(w) == 1 for w in winners.values()),
            "no_winner": sum(len(w) == 0 for w in winners.values()),
            "many_winners": sum(len(w) > 1 for w in winners.values()),
            "errors": dict(
                Counter(
                    r["result"]
                    for rs in by_round.values()
                    for r in rs
                    if r["result"].startswith("error")
                )
            ),
            "loser_did_not_see_file": sum(not r["exists"] for r in losses),
            "loser_did_not_list_file": sum(not r["listed"] for r in losses),
            "median_spread_ms": round(statistics.median(spread), 1) if spread else None,
            # One worker winning every round means its clock runs ahead and
            # nothing was contested. Wins spread across workers mean real races.
            "wins": dict(sorted(Counter(w for ws in winners.values() for w in ws).items())),
        }
        if op in ("excl", "link"):
            verdict[op]["disagrees"] = sum(
                files.get(f"{op}-{n}", "").strip() not in w for n, w in winners.items() if w
            )
        if op == "rename":
            # Every worker's rename succeeds, so it is no claim. What it must
            # be is whole: the file is one worker's body, never a mixture.
            verdict[op]["torn"] = sum(
                len(set(files.get(f"{op}-{n}", "").split())) != 1 for n in by_round
            )
    return verdict


def _rows(stdout: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]


def race_local(workers: int, rounds: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as directory:
        start = time.time() + 1
        running = [
            subprocess.Popen(
                [sys.executable, str(GUEST), "race", directory, f"w{i}", str(start), str(rounds)],
                stdout=subprocess.PIPE,
                text=True,
            )
            for i in range(workers)
        ]
        rows = [row for process in running for row in _rows(process.communicate()[0])]
        files = {
            path.name: path.read_text()
            for path in Path(directory).iterdir()
            if path.is_file() and not path.name.startswith(".")
        }
    return {"where": "this machine", "workers": workers, "verdict": judge(rows, files)}


def _client() -> Any:
    from archil import Archil

    return Archil()


def _refusal(error: Exception) -> dict[str, Any]:
    return {
        "refused": str(error),
        "status": getattr(error, "status", None),
        "code": getattr(error, "code", None),
    }


def _discard(sandbox: Any) -> None:
    """Stop and delete. A sandbox left running is billed, so a failure is loud."""
    with contextlib.suppress(Exception):
        sandbox.stop()
    try:
        sandbox.delete()
    except Exception as error:
        print(f"LEFT BEHIND: sandbox {sandbox.id}: {error}", file=sys.stderr)


def _in_guest(sandbox: Any, *arguments: str, seconds: int = 120) -> dict[str, Any]:
    sandbox.files.upload_file(str(GUEST), "/root/guest.py")
    done = sandbox.exec(
        "python3 /root/guest.py " + shlex.join(arguments), env=IN_SANDBOX, timeout_seconds=seconds
    )
    return {
        "status": done.status,
        "exit": done.exit_code,
        "rows": _rows(done.stdout),
        "stderr": done.stderr[-400:],
    }


def _api(path: str) -> Any:
    """Two billing endpoints the 0.26.1 SDK does not wrap."""
    import httpx
    from archil._regions import resolve_base_url

    base = os.environ.get("ARCHIL_BASE_URL") or resolve_base_url(os.environ["ARCHIL_REGION"])
    response = httpx.get(
        base + path, headers={"Authorization": "Bearer " + os.environ["ARCHIL_API_KEY"]}, timeout=30
    )
    if response.status_code != 200:
        return {"refused": response.text[:200], "status": response.status_code}
    return response.json().get("data", {})


def _try_sandbox(client: Any, **asked: Any) -> dict[str, Any]:
    try:
        sandbox = client.sandboxes.create(name="os-probe-" + os.urandom(3).hex(), **asked)
    except Exception as error:
        return _refusal(error)
    try:
        try:
            policy = sandbox.get_network().to_json()
        except Exception as error:
            policy = _refusal(error)
        return {
            "max_ttl_seconds": sandbox.max_ttl_seconds,
            "idle_ttl_seconds": sandbox.idle_ttl_seconds,
            "on_timeout": sandbox.on_timeout,
            "vcpu_count": sandbox.vcpu_count,
            "mem_size_mib": sandbox.mem_size_mib,
            "policy": policy,
        }
    finally:
        _discard(sandbox)


def _deny_all() -> Any:
    from archil import SandboxEgressPolicy, SandboxNetwork

    return SandboxNetwork(egress=SandboxEgressPolicy(default="deny"))


def account() -> dict[str, Any]:
    client = _client()
    subscription = _api("/api/billing/subscription")
    summary = _api("/api/billing/summary")
    return {
        # Named fields only: the full answers carry the billing owner.
        "plan": subscription.get("plan", subscription),
        "subscription_status": subscription.get("subscriptionStatus"),
        "credits": [
            {key: credit.get(key) for key in ("featureId", "unit", "granted", "remaining")}
            for credit in summary.get("credits", [])
        ],
        "sandbox, nothing asked": _try_sandbox(client),
        "sandbox, deny-all egress": _try_sandbox(client, network=_deny_all()),
        "sandbox, 24 h session and no idle pause": _try_sandbox(
            client, max_ttl_seconds=86400, idle_ttl_seconds=0
        ),
    }


def reach() -> dict[str, Any]:
    client = _client()
    seen: dict[str, Any] = {}
    for label, network in (("no policy asked", None), ("deny-all egress", _deny_all())):
        try:
            sandbox = client.sandboxes.create(
                name="os-probe-" + os.urandom(3).hex(),
                base_image=IMAGE,
                max_ttl_seconds=600,
                on_timeout="delete",
                network=network,
            )
        except Exception as error:
            seen[label] = _refusal(error)
            continue
        try:
            seen[label] = _in_guest(sandbox, "reach", seconds=300)
        finally:
            _discard(sandbox)
    return seen


def _shared(client: Any, count: int) -> tuple[Any, list[Any]]:
    """One new disk, mounted in `count` new sandboxes that may all write it."""
    from archil import SandboxMountSpec

    tag = os.urandom(3).hex()
    disk = client.disks.create(name=f"os-probe-{tag}").disk
    sandboxes: list[Any] = []
    try:
        for i in range(count):
            sandboxes.append(
                client.sandboxes.create(
                    name=f"os-probe-{tag}-{i}",
                    base_image=IMAGE,
                    max_ttl_seconds=900,
                    on_timeout="delete",
                    mounts=[SandboxMountSpec(disk=disk, path=MOUNT, conditional=True)],
                )
            )
            sandboxes[-1].files.upload_file(str(GUEST), "/root/guest.py")
    except Exception:
        _release(disk, sandboxes)
        raise
    return disk, sandboxes


def _release(disk: Any, sandboxes: list[Any]) -> None:
    for sandbox in sandboxes:
        _discard(sandbox)
    try:
        disk.delete()
    except Exception as error:
        print(f"LEFT BEHIND: disk {disk.id}: {error}", file=sys.stderr)


def race_archil(workers: int, rounds: int) -> dict[str, Any]:
    client = _client()
    disk, sandboxes = _shared(client, workers)
    try:
        start = time.time() + 20
        running = [
            sandbox.run(f"python3 /root/guest.py race {MOUNT}/race w{i} {start} {rounds}")
            for i, sandbox in enumerate(sandboxes)
        ]
        rows = [row for process in running for row in _rows(process.wait().stdout)]
        files = {}
        for op in ("excl", "link", "rename"):
            for number in range(rounds):
                with contextlib.suppress(Exception):
                    files[f"{op}-{number}"] = disk.get_object(f"race/{op}-{number}").decode()
        return {
            "where": "archil",
            "workers": workers,
            "mount": "conditional",
            "verdict": judge(rows, files),
            "one_guest_with_the_disk": _in_guest(sandboxes[0], "reach", MOUNT, seconds=300),
        }
    finally:
        _release(disk, sandboxes)


def crash() -> dict[str, Any]:
    client = _client()
    disk, sandboxes = _shared(client, 1)
    sandbox = sandboxes[0]
    try:
        try:
            guest_said: Any = _in_guest(sandbox, "crash", f"{MOUNT}/crash", seconds=60)
        except Exception as error:
            guest_said = _refusal(error)
        statuses: list[str] = []
        for _ in range(30):
            status = client.sandboxes.get(sandbox.id).status
            if not statuses or statuses[-1] != status:
                statuses.append(status)
            if status != "running":
                break
            time.sleep(2)
        try:
            uptime: Any = sandbox.exec("cat /proc/uptime", timeout_seconds=20).stdout.split()[:1]
        except Exception as error:
            uptime = _refusal(error)
        try:
            durable = hashlib.sha256(disk.get_object("crash/durable")).hexdigest()
        except Exception as error:
            durable = str(error)
        try:
            unsynced: Any = len(disk.get_object("crash/unsynced"))
        except Exception as error:
            unsynced = str(error)
        return {
            "guest_said": guest_said,
            "sandbox_statuses_after": statuses,
            "uptime_after": uptime,
            "durable_is_whole": durable == guest.DURABLE_SHA256,
            "durable_sha256": durable,
            "unsynced_bytes_on_disk": unsynced,
            "unsynced_bytes_written": 9 * 131072,
        }
    finally:
        _release(disk, sandboxes)


def _save(name: str, result: dict[str, Any]) -> Path:
    try:
        version: str | None = metadata.version("archil")
    except metadata.PackageNotFoundError:
        version = None
    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / f"{name}.json"
    stamped = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "command": "python -m evals.archil.probe " + " ".join(sys.argv[1:]),
        "archil": version,
        "region": os.environ.get("ARCHIL_REGION"),
        **result,
    }
    path.write_text(json.dumps(stamped, indent=2) + "\n")
    return path


def show() -> None:
    for path in sorted(RESULTS.glob("*.json")):
        result = json.loads(path.read_text())
        print(f"\n### {path.name}, {result['at']}, `{result['command']}`\n")
        if "verdict" in result:
            print(
                "| Claim | Rounds | One winner | None | Many | Disk disagrees | Loser saw no file | Wins |"
            )
            print("|---|---|---|---|---|---|---|---|")
            for op, v in result["verdict"].items():
                wins = " ".join(f"{worker}:{count}" for worker, count in v.get("wins", {}).items())
                print(
                    f"| {op} | {v['rounds']} | {v['one_winner']} | {v['no_winner']} | {v['many_winners']} "
                    f"| {v.get('disagrees', v.get('torn', ''))} | {v['loser_did_not_see_file']} | {wins} |"
                )
            continue
        ran = {k: v for k, v in result.items() if isinstance(v, dict) and "rows" in v}
        if ran:
            # Every sandbox gets a column, and one that recorded nothing says so.
            got = {
                k: {r["tried"]: r["got"] for r in v["rows"] if "tried" in r} for k, v in ran.items()
            }
            print("| Root tried | " + " | ".join(ran) + " |")
            print("|---|" + "---|" * len(ran))
            for name in dict.fromkeys(name for tried in got.values() for name in tried):
                print(
                    f"| {name} | "
                    + " | ".join(t.get(name, "not recorded") for t in got.values())
                    + " |"
                )
            print()
            for label, value in result.items():
                if isinstance(value, dict) and "rows" not in value:
                    print(f"- **{label}:** {json.dumps(value)}")
            for label, value in ran.items():
                print(
                    f"- **{label}:** the guest ended `{value['status']}`, {len(got[label])} tries recorded"
                )
            continue
        for key, value in result.items():
            if key not in ("at", "command"):
                print(f"- **{key}:** {json.dumps(value)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("what", choices=["account", "reach", "race", "crash", "show"])
    parser.add_argument("--local", action="store_true", help="race on this machine, not on Archil")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--rounds", type=int, default=50)
    args = parser.parse_args()
    if args.what == "show":
        show()
        return
    if args.what == "race":
        run = race_local if args.local else race_archil
        path = _save("race-local" if args.local else "race", run(args.workers, args.rounds))
    else:
        path = _save(args.what, {"account": account, "reach": reach, "crash": crash}[args.what]())
    print(path)


if __name__ == "__main__":
    main()

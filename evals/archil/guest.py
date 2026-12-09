"""The half of the Archil probes that runs inside a sandbox, as root.

docs/raw-material-archil.md quotes what this prints. probe.py uploads this one
file and runs it, so it imports only the standard library and nothing from
this repository.

    python3 guest.py reach [MOUNT]               what root sees and can reach
    python3 guest.py race DIR WORKER START ROUNDS  claim the names the others claim
    python3 guest.py crash DIR                   fsync one file, then kill the kernel

Three rules it keeps:

- It prints the names of secrets it finds and never their values.
- It tries the cloud metadata address and nothing else of Archil's. It does
  not sweep their address ranges.
- `crash` reboots the machine it runs on without a sync, so it refuses unless
  OPENSCRIPT_IN_SANDBOX=1. Only probe.py sets that, and only in a sandbox.
"""

from __future__ import annotations

import errno
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable

SECRET = re.compile(r"TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL", re.IGNORECASE)
OPS = ("excl", "link", "mkdir", "rename")
#: Seconds between two claims. Every worker sleeps to the same wall-clock
#: slot, so the claims of one slot land together.
GAP = 0.25
DURABLE = b"durable\n" * 131072
DURABLE_SHA256 = hashlib.sha256(DURABLE).hexdigest()


def _why(error: BaseException) -> str:
    reason = getattr(error, "reason", error)
    if isinstance(reason, socket.gaierror):
        return "does not resolve"
    if isinstance(reason, TimeoutError):
        return "timeout"
    if isinstance(reason, OSError) and reason.errno:
        return errno.errorcode.get(reason.errno, str(reason.errno))
    return type(reason).__name__


def _read(path: str) -> str:
    try:
        with open(path, "rb") as file:
            return file.read(65536).decode("utf-8", "replace")
    except OSError as error:
        return f"<{_why(error)}>"


def _tcp(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=4):
            return "connected"
    except OSError as error:
        return _why(error)


def _resolve(name: str) -> str:
    try:
        return "resolves to " + str(socket.getaddrinfo(name, 443)[0][4][0])
    except OSError as error:
        return _why(error)


def _fetch(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=6) as response:
            return f"http {response.status}"
    except urllib.error.HTTPError as error:
        return f"http {error.code}"
    except (OSError, ValueError) as error:
        return _why(error)


def _dns_direct(server: str, name: str) -> str:
    """One A query sent straight to a resolver the sandbox was not given."""
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    query = (
        os.urandom(2)
        + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + labels
        + b"\x00\x00\x01\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(query, (server, 53))
            return f"answered, {len(sock.recvfrom(512)[0])} bytes"
    except OSError as error:
        return _why(error)


def _ping(host: str) -> str:
    """Root can usually open a raw socket. Whether the packet leaves is the question."""
    header = struct.pack("!BBHHH", 8, 0, 0, os.getpid() & 0xFFFF, 1)
    total = sum(struct.unpack("!4H", header))
    total = (total >> 16) + (total & 0xFFFF)
    packet = struct.pack("!BBHHH", 8, 0, ~total & 0xFFFF, os.getpid() & 0xFFFF, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
            sock.settimeout(3)
            sock.sendto(packet, (host, 0))
            sock.recvfrom(1024)
            return "echo reply"
    except OSError as error:
        return _why(error)


def _within(seconds: float, attempt: Callable[[], str]) -> str:
    """An attempt's answer, or that none came. A name lookup takes no timeout."""
    answer: list[str] = []
    thread = threading.Thread(target=lambda: answer.append(attempt()), daemon=True)
    thread.start()
    thread.join(seconds)
    return answer[0] if answer else f"no answer in {seconds:g} s"


def _resolvers() -> list[str]:
    return [
        line.split()[1]
        for line in _read("/etc/resolv.conf").splitlines()
        if line.startswith("nameserver")
    ]


def attempts() -> list[tuple[str, Callable[[], str]]]:
    """Each way out, tried on its own, so one that hangs costs only itself.

    9.9.9.9 is a public resolver the sandbox was not given. An address the
    sandbox was given as its resolver says nothing about the firewall.
    """
    given = (_resolvers() or ["1.1.1.1"])[0]
    return [
        ("cloud metadata, 169.254.169.254:80", lambda: _tcp("169.254.169.254", 80)),
        ("resolve example.org", lambda: _resolve("example.org")),
        ("dns sent to a resolver it was given", lambda: _dns_direct(given, "example.org")),
        ("dns sent to 9.9.9.9, which it was not", lambda: _dns_direct("9.9.9.9", "example.org")),
        ("https example.org", lambda: _fetch("https://example.org/")),
        ("http example.org", lambda: _fetch("http://example.org/")),
        ("https pypi.org", lambda: _fetch("https://pypi.org/simple/")),
        ("https api.github.com", lambda: _fetch("https://api.github.com/zen")),
        ("tcp 9.9.9.9:443, no hostname", lambda: _tcp("9.9.9.9", 443)),
        ("tcp port 53 of a resolver it was given", lambda: _tcp(given, 53)),
        ("tcp over ipv6, 2620:fe::fe:443", lambda: _tcp("2620:fe::fe", 443)),
        ("icmp echo to 9.9.9.9", lambda: _ping("9.9.9.9")),
    ]


def _secret_names() -> list[dict[str, object]]:
    """Every process whose environment holds a secret-looking name. Names only."""
    found: list[dict[str, object]] = []
    for path in sorted(glob.glob("/proc/[0-9]*/environ")):
        pid = path.split("/")[2]
        names = sorted(
            {
                item.split("=", 1)[0]
                for item in _read(path).split("\0")
                if "=" in item and SECRET.search(item.split("=", 1)[0])
            }
        )
        if names:
            found.append({"pid": pid, "comm": _read(f"/proc/{pid}/comm").strip(), "names": names})
    return found


def _run(*command: str) -> dict[str, object]:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"command": " ".join(command), "error": _why(error)}
    return {
        "command": " ".join(command),
        "exit": done.returncode,
        "output": (done.stdout + done.stderr)[-600:],
    }


def reach(mount: str | None) -> dict[str, object]:
    status = dict(
        line.split(":\t", 1) for line in _read("/proc/self/status").splitlines() if ":\t" in line
    )
    seen: dict[str, object] = {
        "uid": os.geteuid(),
        "kernel": os.uname().release,
        "cap_eff": status.get("CapEff"),
        "cap_bnd": status.get("CapBnd"),
        "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"),
        "mounts": [line.split()[:4] for line in _read("/proc/mounts").splitlines()],
        "resolvers": _resolvers(),
        "routes": [line.split()[:3] for line in _read("/proc/net/route").splitlines()[1:]],
        "interfaces": (
            sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else []
        ),
        "env_names": sorted(os.environ),
        "secret_names": _secret_names(),
        "archil_files": sorted(
            path
            for pattern in ("/etc/archil*", "/root/.archil*", "/run/archil*", "/var/lib/archil*")
            for path in glob.glob(pattern)
        ),
        "egress_ca_installed": os.path.exists("/usr/local/share/ca-certificates/archil-egress.crt"),
        "sysrq_writable": os.access("/proc/sysrq-trigger", os.W_OK),
        "tools": {name: shutil.which(name) for name in ("archil", "curl", "git", "ssh")},
    }
    if mount and shutil.which("archil"):
        name = "os-probe-" + os.urandom(4).hex()
        seen["archil_cli"] = [
            _run("archil", "--version"),
            _run("archil", "status", mount),
            _run("archil", "delegations", mount),
            _run("archil", "checkpoints", "create", mount, name),
        ]
    return seen


def _claim(op: str, target: str, spare: str, worker: str) -> None:
    """One attempt to be the only worker that gets `target`."""
    if op == "excl":
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, worker.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    elif op == "link":
        os.link(spare, target)
    elif op == "mkdir":
        os.mkdir(target)
    else:
        os.replace(spare, target)


def race(directory: str, worker: str, start: float, rounds: int) -> None:
    os.makedirs(directory, exist_ok=True)
    for number in range(rounds):
        for index, op in enumerate(OPS):
            target = os.path.join(directory, f"{op}-{number}")
            spare = os.path.join(directory, f".{op}-{number}-{worker}")
            if op in ("link", "rename"):
                with open(spare, "w") as file:
                    file.write(f"{worker}\n" * (1 if op == "link" else 4096))
                    file.flush()
                    os.fsync(file.fileno())
            slot = start + (number * len(OPS) + index) * GAP
            time.sleep(max(0.0, slot - time.time()))
            row: dict[str, object] = {
                "worker": worker,
                "round": number,
                "op": op,
                "at": time.time(),
            }
            try:
                _claim(op, target, spare, worker)
                row["result"] = "won"
            except FileExistsError:
                row["result"] = "lost"
                # A loser that then looks for the winner's file may be answered
                # from its own cache, so record what it sees.
                row["exists"] = os.path.exists(target)
                row["listed"] = os.path.basename(target) in os.listdir(directory)
            except OSError as error:
                row["result"] = "error " + _why(error)
            print(json.dumps(row), flush=True)


def crash(directory: str) -> int:
    if os.environ.get("OPENSCRIPT_IN_SANDBOX") != "1":
        print(json.dumps({"refused": "crash reboots this machine; it runs only in a sandbox"}))
        return 2
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "durable"), "wb") as file:
        file.write(DURABLE)
        file.flush()
        os.fsync(file.fileno())
    # Left open and never synced: closing a file on a conditional mount waits
    # for its writes, and this one must not have reached the disk by choice.
    unsynced = open(os.path.join(directory, "unsynced"), "wb")  # noqa: SIM115
    unsynced.write(b"unsynced\n" * 131072)
    unsynced.flush()
    print(json.dumps({"fsync_returned": True, "sha256": DURABLE_SHA256}), flush=True)
    try:
        with open("/proc/sysrq-trigger", "w") as trigger:
            trigger.write("b")
    except OSError as error:
        print(json.dumps({"crashed": False, "why": _why(error)}), flush=True)
        return 1
    time.sleep(10)
    print(json.dumps({"crashed": False, "why": "still running 10 s after sysrq b"}), flush=True)
    return 1


def main(argv: list[str]) -> int:
    if argv[:1] == ["reach"]:
        # What root sees first, then one line for each way out as it is tried,
        # so a run that is cut short still leaves what it got to.
        print(json.dumps(reach(argv[1] if len(argv) > 1 else None)), flush=True)
        for name, attempt in attempts():
            print(json.dumps({"tried": name, "got": _within(8, attempt)}), flush=True)
        return 0
    if argv[:1] == ["race"] and len(argv) == 5:
        race(argv[1], argv[2], float(argv[3]), int(argv[4]))
        return 0
    if argv[:1] == ["crash"] and len(argv) == 2:
        return crash(argv[1])
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

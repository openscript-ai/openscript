"""The Archil probes, held to what they claim before they are run on Archil.

None of these touch the network. They check that the judge counts winners
correctly, that the workers race the way the judge assumes, that the guest
never prints a secret's value, and that every call probe.py makes on the
archil SDK fits the signatures of the installed version.
"""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from evals.archil import guest, probe


def _row(worker: str, number: int, op: str, result: str, **more: object) -> dict[str, object]:
    return {
        "worker": worker,
        "round": number,
        "op": op,
        "at": 100.0 + number,
        "result": result,
        **more,
    }


def test_a_round_with_one_winner_that_the_disk_confirms_is_clean() -> None:
    rows = [
        _row("w0", 0, "excl", "won"),
        _row("w1", 0, "excl", "lost", exists=True, listed=True),
    ]

    verdict = probe.judge(rows, {"excl-0": "w0"})["excl"]

    assert (verdict["one_winner"], verdict["many_winners"], verdict["disagrees"]) == (1, 0, 0)


def test_two_workers_told_they_won_the_same_name_is_counted() -> None:
    rows = [_row("w0", 0, "link", "won"), _row("w1", 0, "link", "won")]

    assert probe.judge(rows, {"link-0": "w1\n"})["link"]["many_winners"] == 1


def test_a_winner_the_disk_does_not_name_is_a_disagreement() -> None:
    rows = [_row("w0", 0, "excl", "won"), _row("w1", 0, "excl", "lost", exists=True, listed=True)]

    assert probe.judge(rows, {"excl-0": "w1"})["excl"]["disagrees"] == 1


def test_a_loser_answered_from_a_stale_cache_is_counted() -> None:
    rows = [_row("w0", 0, "excl", "won"), _row("w1", 0, "excl", "lost", exists=False, listed=False)]

    verdict = probe.judge(rows, {"excl-0": "w0"})["excl"]

    assert (verdict["loser_did_not_see_file"], verdict["loser_did_not_list_file"]) == (1, 1)


def test_a_renamed_file_that_mixes_two_workers_is_torn() -> None:
    rows = [_row("w0", 0, "rename", "won"), _row("w1", 0, "rename", "won")]

    assert probe.judge(rows, {"rename-0": "w0\nw0\nw1\n"})["rename"]["torn"] == 1
    assert probe.judge(rows, {"rename-0": "w1\nw1\n"})["rename"]["torn"] == 0


def test_an_error_is_neither_a_win_nor_a_loss() -> None:
    rows = [_row("w0", 0, "mkdir", "error EROFS"), _row("w1", 0, "mkdir", "error EROFS")]

    verdict = probe.judge(rows, {})["mkdir"]

    assert verdict["no_winner"] == 1
    assert verdict["errors"] == {"error EROFS": 2}


def test_on_a_local_disk_every_claim_has_one_winner_and_every_rename_is_whole() -> None:
    verdict = probe.race_local(workers=4, rounds=12)["verdict"]

    for op in ("excl", "link", "mkdir"):
        assert verdict[op]["one_winner"] == 12, op
        assert verdict[op]["loser_did_not_see_file"] == 0, op
    assert verdict["excl"]["disagrees"] == verdict["link"]["disagrees"] == 0
    assert verdict["rename"]["torn"] == 0


def test_the_guest_prints_the_name_of_a_secret_and_never_its_value() -> None:
    done = subprocess.run(
        [sys.executable, str(probe.GUEST), "reach"],
        env={**os.environ, "PROBE_API_KEY": "hunter2-not-a-real-key"},
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )

    assert "hunter2-not-a-real-key" not in done.stdout
    seen = json.loads(done.stdout.splitlines()[0])
    assert "PROBE_API_KEY" in seen["env_names"]
    assert any("PROBE_API_KEY" in process["names"] for process in seen["secret_names"])


def test_a_way_out_that_hangs_is_cut_off_and_reported() -> None:
    assert guest._within(0.2, lambda: "connected") == "connected"
    assert guest._within(0.2, lambda: time.sleep(5) or "late") == "no answer in 0.2 s"


def test_every_way_out_is_tried_under_its_own_name() -> None:
    names = [name for name, _ in guest.attempts()]

    assert len(names) == len(set(names)) == 12
    assert "dns sent to 9.9.9.9, which it was not" in names


def test_wins_are_counted_by_worker_so_an_uncontested_race_shows() -> None:
    rows = [
        _row(worker, number, "excl", "won" if worker == "w0" else "lost", exists=True, listed=True)
        for number in range(3)
        for worker in ("w0", "w1")
    ]

    assert probe.judge(rows, {})["excl"]["wins"] == {"w0": 3}


def test_a_sandbox_that_recorded_nothing_still_gets_its_column(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    result = {
        "at": "2026-12-08T23:12:10+00:00",
        "command": "python -m evals.archil.probe reach",
        "no policy asked": {
            "status": "completed",
            "rows": [{"uid": 0}, {"tried": "a", "got": "connected"}],
        },
        "deny-all egress": {"status": "timed_out", "rows": []},
    }
    (tmp_path / "reach.json").write_text(json.dumps(result))
    monkeypatch.setattr(probe, "RESULTS", tmp_path)

    probe.show()

    printed = capsys.readouterr().out
    assert "| Root tried | no policy asked | deny-all egress |" in printed
    assert "| a | connected | not recorded |" in printed
    assert "the guest ended `timed_out`, 0 tries recorded" in printed


def test_crash_refuses_to_run_outside_a_sandbox(tmp_path: Path) -> None:
    done = subprocess.run(
        [sys.executable, str(probe.GUEST), "crash", str(tmp_path)],
        env={key: value for key, value in os.environ.items() if key != "OPENSCRIPT_IN_SANDBOX"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert done.returncode == 2
    assert "refused" in done.stdout
    assert os.listdir(str(tmp_path)) == []


def test_the_durable_body_matches_the_hash_the_host_compares() -> None:
    assert len(guest.DURABLE) == 1024 * 1024
    assert (
        guest.DURABLE_SHA256 == "1a126a277e51e4611b02663043436014aef109f32d36c54c45ac24392fc3439e"
    )


def test_every_archil_call_the_probe_makes_fits_the_installed_sdk() -> None:
    archil = pytest.importorskip("archil")

    def accepts(function: object, *names: str) -> None:
        parameters = inspect.signature(function).parameters  # type: ignore[arg-type]
        missing = [name for name in names if name not in parameters]
        assert not missing, f"{function} has no {missing}"

    accepts(
        archil.Sandboxes.create,
        "name",
        "base_image",
        "max_ttl_seconds",
        "idle_ttl_seconds",
        "on_timeout",
        "network",
        "mounts",
    )
    accepts(archil.Sandbox.exec, "command", "env", "timeout_seconds")
    accepts(archil.Sandbox.run, "command")
    accepts(archil.SandboxFiles.upload_file, "local_path", "remote_path")
    accepts(archil.Disks.create, "name")
    accepts(archil.Disk.get_object, "key")
    for method in ("stop", "delete", "get_network"):
        assert callable(getattr(archil.Sandbox, method))
    assert callable(archil.Sandboxes.get)
    assert callable(archil.Disk.delete)
    archil.SandboxMountSpec(disk="dsk-x", path=probe.MOUNT, conditional=True).to_json()
    assert probe._deny_all().to_json() == {"egress": {"default": "deny"}}

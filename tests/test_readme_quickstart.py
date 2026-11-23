"""The README's quick start runs as written.

It once used top-level `await` and never approved the held call, so saved as a
file it was a SyntaxError, and wrapped in asyncio.run its retry was held again.
This takes the Python and YAML blocks out of the Quick start section, saves
them the way the README says to, and runs the script in a fresh interpreter.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _quickstart_blocks() -> dict[str, str]:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("\n## Quick start\n", 1)[1].split("\n## ", 1)[0]
    blocks: dict[str, str] = {}
    for lang, body in re.findall(r"```(\w+)\n(.*?)```", section, re.S):
        assert lang not in blocks or lang == "bash", f"more than one {lang} block"
        blocks[lang] = body
    return blocks


def test_quickstart_runs_as_a_script(tmp_path: Path) -> None:
    blocks = _quickstart_blocks()
    (tmp_path / "quickstart.py").write_text(blocks["python"], encoding="utf-8")
    (tmp_path / "tools.yaml").write_text(blocks["yaml"], encoding="utf-8")

    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")]),
    }
    env.pop("OPENSCRIPT_LOG_FORMAT", None)
    result = subprocess.run(
        [sys.executable, "quickstart.py"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    # What the README says it prints, and nothing else on stdout.
    assert result.stdout == "sent 500 to acct-22\n"
    # The log line the README describes goes to stderr, once: one hold, one approval.
    assert result.stderr.count("approval_requested") == 1, result.stderr

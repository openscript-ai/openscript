"""What the Port Wren runs recorded, counted from their logs and not their summaries.

docs/raw-material-archil.md quotes this. Port Wren is a 24-agent town
simulation from an earlier project, and its runs are the only evidence so far
that a population of agents finds what a script does not. Those runs are not
published, so the directory that holds them is an argument:

    python -m evals.archil.port_wren RUNS_DIRECTORY

A payment's label is joined to the risk service's first decision on it by
transaction id. Standard library only.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def count(run: Path) -> dict[str, Any]:
    sim, team = _lines(run / "sim_events.jsonl"), _lines(run / "events.jsonl")
    summary = json.loads((run / "summary.json").read_text())
    start = next(row for row in sim if row["kind"] == "run.start")
    end = next(row for row in sim if row["kind"] == "run.end")
    actions = [row for row in sim if row["kind"] == "action"]
    labels = {
        row["transaction_id"]: row["data"]["label"]
        for row in team
        if row["event_type"] == "ground_truth.label" and row["data"].get("kind") != "dispute"
    }
    decided = [row for row in team if row["event_type"] == "risk.decision"]
    outcome = Counter((labels[row["transaction_id"]], row["decision"]) for row in decided)
    codes = Counter(
        code
        for row in decided
        if labels[row["transaction_id"]] == "legit" and row["decision"] != "APPROVED"
        for code in row["data"].get("reason_codes") or [row["reason_code"]]
    )
    hours = (
        datetime.fromisoformat(end["t"]) - datetime.fromisoformat(start["t"])
    ).total_seconds() / 3600
    legit = sum(n for (label, _), n in outcome.items() if label == "legit")
    fraud = sum(n for (label, _), n in outcome.items() if label == "fraud")
    return {
        "run": run.name,
        "policy": "model" if summary["llm"]["response_mode"] != "mock" else "script",
        "seed": start["seed"],
        "simulated hours": round(hours, 1),
        "model calls": summary["llm"]["calls"] if summary["llm"]["response_mode"] != "mock" else 0,
        "actions": len(actions),
        "actions refused": sum(not row["ok"] for row in actions),
        "legit not approved": f"{legit - outcome['legit', 'APPROVED']} of {legit}",
        "of those, cycle detector": codes["CYCLE_DETECTED"],
        "fraud approved": f"{outcome['fraud', 'APPROVED']} of {fraud}",
    }


def main() -> None:
    runs = sorted(path.parent for path in Path(sys.argv[1]).glob("*/sim_events.jsonl"))
    rows = [count(run) for run in runs]
    print("| " + " | ".join(rows[0]) + " |")
    print("|" + "---|" * len(rows[0]))
    for row in rows:
        print("| " + " | ".join(str(value) for value in row.values()) + " |")


if __name__ == "__main__":
    main()

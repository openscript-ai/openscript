"""The light run: the suite with only the package's own dependencies.

`make test-light` sets OPENSCRIPT_TEST_LIGHT=1 and runs in a venv holding the
package and its [test] extra: no FastAPI, database, Redis client or AgentDojo.
The tests that need those are named here and left out of that run, and only of
that run: a full run (`make test`, CI) leaves nothing out, so a missing
dependency there is still an error rather than a skip.
"""

from __future__ import annotations

import os

import pytest

LIGHT = os.environ.get("OPENSCRIPT_TEST_LIGHT") == "1"

# Modules that import FastAPI at the top: without it they cannot be collected at all.
NEEDS_SERVER = [
    "integration/test_server_auth.py",
    "integration/test_server_guard.py",
    "test_approvals.py",
    "test_observability.py",
]

collect_ignore = NEEDS_SERVER if LIGHT else []


def pytest_report_header(config: pytest.Config) -> str | None:
    if not LIGHT:
        return None
    return "light run: left out, as they need FastAPI: " + ", ".join(NEEDS_SERVER)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not LIGHT:
        return
    skip = pytest.mark.skip(
        reason="needs the redis package, which make test-light does not install"
    )
    for item in items:
        if "needs_redis_client" in item.keywords:
            item.add_marker(skip)

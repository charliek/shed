"""The gated suites' module fixtures as plain calls, for the published-rules
cases (`test_published_rules.py`, plan 047 §5.3).

Plan 047 §5.4 rule 1 keeps the bypass suites (`test_network_gated.py`,
`test_network_gated_vz.py`) unedited, so their run, open shed and
tripwires are not refactored for reuse: each helper here runs that suite's
own fixture body (the function under its `@pytest.fixture`), unchanged, with
the module M it belongs to. A fixture body renamed or given other
parameters fails `test_pubrules_units.py`, not a live run.
"""

from __future__ import annotations

import contextlib
import inspect
from typing import Any, Callable, Iterator

# Each fixture the published-rules cases take from a suite, and its
# parameters there: the units hold both suites to these.
FIXTURES = {
    "run": ("target",),
    "open_shed": ("run",),
    "tripwire": ("run",),            # the VZ suite's also takes open_shed
    "tripwires_live": ("run", "tripwire", "open_shed"),
}


def body(fixture: Any) -> Callable:
    """The function a pytest fixture wraps."""
    fn = getattr(fixture, "__wrapped__", None)
    if not callable(fn):
        raise TypeError(f"{fixture!r} is not a pytest fixture")
    return fn


def params(fixture: Any) -> tuple[str, ...]:
    return tuple(inspect.signature(body(fixture)).parameters)


def build_run(M, target, expect):
    """The suite's run against its verified server (the suite's own checks,
    against its own expect), then held to expect (the same server, linked
    to its account service) by the suite's `verified`, before anything is
    created or touched."""
    run = body(M.run)(target)
    run.expect = expect
    M.verified(run)
    return run


@contextlib.contextmanager
def open_shed(M, run) -> Iterator[str]:
    """The suite's open shed (its name), deleted at the end by the suite's
    own fixture body."""
    with contextlib.contextmanager(body(M.open_shed))(run) as name:
        yield name


@contextlib.contextmanager
def tripwire(M, run, open_name: str) -> Iterator[Any]:
    """The suite's tripwires on every host address, stopped at the end."""
    fn = body(M.tripwire)
    given = {"run": run, "open_shed": open_name}
    with contextlib.contextmanager(fn)(*[given[p] for p in params(M.tripwire)]) as tw:
        yield tw


def prove_tripwires(M, run, tw, open_name: str) -> None:
    """The suite's proof that every tripwire answers the open shed."""
    body(M.tripwires_live)(run, tw, open_name)

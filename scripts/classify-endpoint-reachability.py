#!/usr/bin/env python3
"""Classify endpoint reachability from home and an independent foreign probe."""


def classify_reachability(home: bool | None, foreign: bool | None) -> str:
    """Return one of works, not_open_from_home, broken, or no_data."""
    if home is True:
        return "works"
    if home is False and foreign is True:
        return "not_open_from_home"
    if home is False and foreign is False:
        return "broken"
    return "no_data"


def classify_rows(rows: list[dict]) -> list[dict]:
    """Add a pure verdict to rows without mutating the input."""
    return [
        {**row, "verdict": classify_reachability(row.get("home"), row.get("foreign"))}
        for row in rows
    ]


if __name__ == "__main__":
    raise SystemExit("import classify_reachability; no live probes are run here")

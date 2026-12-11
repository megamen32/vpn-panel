"""Replay archived observations against the gateway and desktop ranking engines."""
import json
import math
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_health_core import route_observation_stats


def compare(expected, actual, path):
    if isinstance(expected, dict):
        assert expected.keys() == actual.keys(), path
        for key in expected:
            compare(expected[key], actual[key], path + "." + key)
    elif type(expected) in (float, int):
        assert math.isclose(expected, actual, rel_tol=1e-12, abs_tol=1e-12), (path, expected, actual)
    else:
        assert actual == expected, (path, expected, actual)


def sample(t, latency, speed):
    return [t, latency is not None, latency, t, speed,
            "measured" if speed else "failed", None, 1048576, "rev", True]


def replay(binary, name, rows):
    now = max(row[0] for row in rows)
    data = {"now": now, "rows": [{"group": "g", "endpoint": "a", "observations": rows}]}
    actual = subprocess.check_output([binary, "route-observation-stats"], input=json.dumps(data).encode())
    compare(route_observation_stats({("g", "a"): rows}, now), json.loads(actual), name)


if __name__ == "__main__":
    baseline = [sample(600 + i * 60, 100, 20) for i in range(12)]
    replay(sys.argv[1], "intermittent loss", baseline + [sample(1320, None, None)])
    replay(sys.argv[1], "duplicate archive entries", [sample(600, 40, 4)] * 4 + [sample(610, 100, 10)])
    replay(sys.argv[1], "pending speed improvement", baseline + [sample(1320, 100, 80)])
    replay(sys.argv[1], "pause after confirmed change", baseline +
           [sample(1320 + i * 60, 300, 80) for i in range(5)] + [sample(40000, 300, 80)])
    replay(sys.argv[1], "evolving baseline", [sample(600 + i * 60, 100+i*2, 20+i/4) for i in range(100)])

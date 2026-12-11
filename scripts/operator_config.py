#!/usr/bin/env python3
"""Read operator-only settings from the shared infrastructure JSON.

VPN_PANEL_INFRA_CONFIG selects an explicit owner-only file. Otherwise the
repository's private file wins over its synthetic example. Installed helpers
use the same explicit variable; malformed explicit configuration never falls
back to another file. No credentials or rejected values appear in errors.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
from functools import lru_cache

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config" / "infrastructure.example.json"
PRIVATE = ROOT / "private" / "infrastructure.json"


class OperatorConfigError(ValueError):
    pass


def configuration_path():
    if "VPN_PANEL_INFRA_CONFIG" in os.environ:
        value = os.environ["VPN_PANEL_INFRA_CONFIG"].strip()
        if not value:
            raise OperatorConfigError("VPN_PANEL_INFRA_CONFIG must name a file")
        return Path(value).expanduser().resolve()
    if PRIVATE.exists():
        return PRIVATE
    return EXAMPLE if EXAMPLE.exists() else None


@lru_cache(maxsize=8)
def _load(path):
    if path is None:
        return {}
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise OperatorConfigError("Operator configuration must be a regular file")
        if path.resolve() != EXAMPLE.resolve() and os.name != "nt" and info.st_mode & 0o077:
            raise OperatorConfigError("Operator configuration requires owner-only permissions")
        data = json.loads(path.read_text(encoding="utf-8"))
    except OperatorConfigError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise OperatorConfigError("Cannot read valid operator infrastructure JSON") from None
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise OperatorConfigError("Operator infrastructure version must be 1")
    tools = data.get("operatorTools", {})
    if not isinstance(tools, dict) or any(not isinstance(value, dict) for value in tools.values()):
        raise OperatorConfigError("operatorTools must contain named configuration objects")
    return tools


def value(key, default=None, *, env=None, explicit=False):
    path = configuration_path()
    current = _load(path)  # Validate even when an environment override is present.
    overridden = env is not None and env in os.environ
    if overridden:
        current = os.environ[env]
    else:
        for part in key.split("."):
            if not isinstance(current, dict) or part not in current:
                current = default
                break
            current = current[part]
    if explicit and not overridden and (path is None or path.resolve() == EXAMPLE.resolve()):
        raise OperatorConfigError(key + " requires private configuration or an environment override")
    return current


def text(key, default="", *, env=None, required=False, explicit=False):
    result = value(key, default, env=env, explicit=explicit)
    if not isinstance(result, str) or "\0" in result or (required and not result.strip()):
        raise OperatorConfigError("Invalid or missing operator setting: " + key)
    return result


def section(name):
    result = value(name, {})
    if not isinstance(result, dict):
        raise OperatorConfigError("Invalid operator section: " + name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", help="operatorTools path, for example androidBenchmark.deviceSerial")
    parser.add_argument("--env", help="optional environment variable override")
    parser.add_argument("--required", action="store_true")
    parser.add_argument("--explicit", action="store_true",
                        help="reject example defaults for commands that operate on real devices")
    args = parser.parse_args()
    try:
        print(text(args.key, env=args.env, required=args.required, explicit=args.explicit))
    except OperatorConfigError as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    main()

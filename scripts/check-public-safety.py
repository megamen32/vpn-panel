#!/usr/bin/env python3
"""Refuse a change that would publish an operator's private details.

This repository is public, so everything pushed here stays public. The check
reads only the lines a change adds:

* a private network address (home, office or Tailscale) that the repository does
  not use yet is refused: use an example address instead;
* with --values, any real value from the operator's private file is refused, in
  the added lines and in the commit messages. Run it this way before a push.

    python3 scripts/check-public-safety.py --base origin/main
    python3 scripts/check-public-safety.py --base origin/main --values FILE

Findings name the file and the line. A real value is never printed.
"""
import argparse
import ipaddress
import json
import re
import subprocess
import sys

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
HUNK = re.compile(r"^@@ -\S+ \+(\d+)")
PRIVATE = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")))
# 10.0.0.x is the textbook network, 172.19.0.x the virtual card of the tunnel, the
# same on every computer; the others are this repository's examples.
EXAMPLES = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/24", "10.77.0.0/16", "100.64.77.0/24", "172.19.0.0/29")))


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True,
                          text=True, errors="replace").stdout


def private_addresses(text):
    """Private IPv4 hosts in the text, without the example networks."""
    def parsed(value):
        try:
            return ipaddress.ip_address(value)
        except ValueError:
            return None
    found = {value: parsed(value) for value in IPV4.findall(text)}
    return {value for value, address in found.items()
            if address and any(address in net for net in PRIVATE)
            and not any(address in net for net in EXAMPLES)}


def added_lines(diff):
    """Yield (file, line number, text) for every line that the diff adds."""
    name, number, in_hunk = None, 0, False
    for line in diff.splitlines():
        hunk = HUNK.match(line)
        if line.startswith("diff --git "):
            in_hunk = False
        elif hunk:
            number, in_hunk = int(hunk[1]), True
        elif not in_hunk:
            if line.startswith("+++ "):
                name = line[4:].removeprefix("b/")
        elif line.startswith("+"):
            yield name, number, line[1:]
            number += 1
        elif line.startswith(" "):
            number += 1


def real_value_pattern(document):
    """One pattern for all real values of operator-values.json, longest first."""
    values = sorted({v for v in document["values"].values() if len(v) >= 6},
                    key=len, reverse=True)
    if not values:
        raise ValueError("The values file holds no values")
    return re.compile(r"(?<![\w])(?:" + "|".join(map(re.escape, values)) + r")(?![\w]|\.\d)",
                      re.IGNORECASE)


def findings(lines, known, real):
    for name, number, text in lines:
        if real and real.search(text):
            yield f"{name}:{number}: holds a real value from the private file"
        elif private_addresses(text) - known:
            yield (f"{name}:{number}: new private network address; "
                   "use an example such as 10.77.0.20, or put it into the configuration")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="commit the change starts from")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--values", help="the operator's private operator-values.json")
    args = parser.parse_args()
    base = git("merge-base", args.base, args.head).strip()
    diff = git("diff", "--no-color", "--no-ext-diff", "--no-renames", "-U0", base, args.head)
    # git grep ends with 1 when nothing matches, so read the tree without check.
    tree = subprocess.run(["git", "grep", "-hIE", r"([0-9]{1,3}\.){3}[0-9]{1,3}", base],
                          capture_output=True, text=True, errors="replace").stdout
    real = None
    if args.values:
        with open(args.values, encoding="utf-8") as stream:
            real = real_value_pattern(json.load(stream))
    messages = (("commit message", number, text) for number, text in enumerate(
        git("log", "--format=%B", f"{base}..{args.head}").splitlines(), 1))
    problems = [*findings(added_lines(diff), private_addresses(tree), real),
                *findings(messages, private_addresses(tree), real)]
    print("\n".join(problems) or "No private details in the added lines.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

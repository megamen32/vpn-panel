#!/usr/bin/env python3
"""Manage the ACME challenge record of the panel zone through the local SWeb DNS MCP.

The zone of the panel is delegated to SpaceWeb (ns1.spaceweb.ru and the other
three authorities), so the reg.ru DNS API does not serve it any more: it
answers "Domain not found or not owned by You". The credentials stay with the
owner of the installed MCP. This script only speaks its protocol and holds no
login and no password of the provider.

Usage:
  sweb_api.py add <record-name> <value>
  sweb_api.py del <record-name> <value>
  sweb_api.py list <record-name>

The record name is relative to the zone, for example _acme-challenge.t.gptadmin
for the challenge of t.gptadmin.example.com.
"""
import json
import os
import re
import subprocess
import sys

MCP = "/home/vpnuser/plugins/sweb-dns-mcp/mcp/dns_mcp.py"
# Only an ACME challenge record of the zone may be written through this script.
NAME = re.compile(r"^_acme-challenge\.[a-z0-9][a-z0-9.-]*$")
# The value of an ACME validation is base64url without padding.
VALUE = re.compile(r"^[A-Za-z0-9_-]+$")


def fail(message: str) -> None:
    print("sweb_api: " + message, file=sys.stderr)
    raise SystemExit(1)


def call(tool: str, arguments: dict) -> dict:
    """Call one tool of the SWeb DNS MCP over its stdio transport."""
    messages = [
        dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
            protocolVersion="2024-11-05",
            capabilities={},
            clientInfo=dict(name="vpn-panel-cert", version="1"),
        )),
        dict(jsonrpc="2.0", method="notifications/initialized"),
        dict(jsonrpc="2.0", id=2, method="tools/call", params=dict(
            name=tool, arguments=arguments,
        )),
    ]
    command = ["/usr/bin/python3", MCP]
    if os.geteuid() == 0:
        command = ["/usr/sbin/runuser", "-u", "vpnuser", "--", *command]
    result = subprocess.run(
        command,
        input="\n".join(map(json.dumps, messages)) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    reply = next(
        json.loads(line)
        for line in result.stdout.splitlines()
        if json.loads(line).get("id") == 2
    )
    data = reply.get("result", {})
    if result.returncode or data.get("isError") or "error" in reply:
        raise RuntimeError("the SWeb MCP rejected the request")
    payload = json.loads(data["content"][0]["text"])
    if isinstance(payload, dict) and payload.get("error"):
        raise RuntimeError("SWeb refused the DNS mutation")
    return payload


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("add", "del", "list"):
        fail("usage: sweb_api.py add|del|list <record-name> [value]")
    name = sys.argv[2] if len(sys.argv) > 2 else ""
    if not NAME.match(name):
        fail("the record name must be an ACME challenge name of the zone")
    value = sys.argv[3] if len(sys.argv) > 3 else ""
    if mode != "list" and not VALUE.match(value):
        fail("invalid ACME validation value")
    try:
        if mode == "add":
            call("sweb_dns_add", dict(name=name, type="TXT", value=value))
        elif mode == "del":
            # The value is given, so only this exact challenge is removed and
            # another validation of the same name stays untouched.
            call("sweb_dns_del", dict(name=name, type="TXT", value=value))
        else:
            print(json.dumps(call("sweb_dns_list", dict(name=name)), ensure_ascii=False))
    except Exception as error:
        fail(type(error).__name__ + ": " + str(error)[:200])
    print(json.dumps(dict(ok=True)))


if __name__ == "__main__":
    main()

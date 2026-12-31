#!/usr/bin/env python3
"""Check redacted stock NanoKVM SSH evidence offline, never activate SSH.

The caller supplies an operator observation receipt. Structural consistency
is not independent verification. No HTTP, SSH, passwords, keys or host
addresses are accepted or emitted. The existing stock policy guard supplies
the exit-code observation; actual runtime evidence must be separately taken.
"""
import base64
import json
import re
import sys
import uuid

SCHEMA = "bezvpn.nanokvm.stock_ssh_receipt.v1"
VENDOR = "3b2ba7c0c1214f44da9d328f90bbdd025fac0413"
MAX_RECEIPT_BYTES = 65536


class InvalidReceipt(ValueError):
    pass


def require(condition):
    if not condition:
        raise InvalidReceipt()


def fields(value, expected):
    require(type(value) is dict and set(value) == set(expected.split()))
    return value


def exact_int(value, number):
    return type(value) is int and value == number


def boot_id(value):
    require(type(value) is str)
    parsed = uuid.UUID(value)
    require(str(parsed) == value and parsed.version == 4)
    return value


def fingerprint(value):
    require(type(value) is str and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value) is not None)
    # OpenSSH's SHA256 fingerprint is the canonical unpadded encoding of
    # 32 bytes. Reject other encodings instead of comparing ambiguous text.
    text = value[7:]
    raw = base64.b64decode(text + "=", validate=True)
    require(len(raw) == 32 and base64.b64encode(raw).decode().rstrip("=") == text)
    return value


def stock_success(response):
    fields(response, "http body")
    require(exact_int(response["http"], 200))
    body = fields(response["body"], "code msg data")
    # Vendor ErrRsp uses HTTP 200 too. Only the exact stock success
    # envelope, not HTTP status alone, is usable for an observation.
    require(exact_int(body["code"], 0) and body["msg"] == "success")
    return body["data"]


def stock_flag(response):
    data = fields(stock_success(response), "enabled")
    require(type(data["enabled"]) is bool)
    return data["enabled"]


def enable_ack(response):
    require(stock_success(response) is None)


def denied(proof, expected):
    fields(proof, "host_key result methods partial_success")
    require(fingerprint(proof["host_key"]) == expected)
    # A connection refused, timeout, failed host verification, or generic
    # exit 255 does not establish authentication rejection. Require
    # same-host protocol refusal with the advertised methods precisely
    # publickey and no partial authentication. No real password is needed.
    require(proof["result"] == "authentication_denied"
            and proof["methods"] == ["publickey"]
            and proof["partial_success"] is False)


def phase(value, expected, required_boot):
    fields(value, "boot_id status policy_exit authorized no_key wrong_key")
    observed_boot = boot_id(value["boot_id"])
    if required_boot is not None:
        require(observed_boot == required_boot)
    enabled = stock_flag(value["status"])
    evidence = [value["policy_exit"], value["authorized"], value["no_key"], value["wrong_key"]]
    if all(part is None for part in evidence):
        return observed_boot, enabled, False
    require(all(part is not None for part in evidence) and enabled)
    # Existing read-only firstboot-enroll.sh verify-stock-ssh is a static
    # policy preflight, not a proof of the daemon or a successful login.
    require(exact_int(value["policy_exit"], 0))
    positive = fields(value["authorized"], "host_key auth_method command_boot_id exit")
    require(fingerprint(positive["host_key"]) == expected and positive["auth_method"] == "publickey"
            and boot_id(positive["command_boot_id"]) == observed_boot and exact_int(positive["exit"], 0))
    denied(value["no_key"], expected)
    denied(value["wrong_key"], expected)
    return observed_boot, enabled, True


def result(status, flag, complete=False):
    return {"status": status, "vendor_flag": "unknown" if flag is None else ("enabled" if flag else "disabled"),
            "key_only_evidence": "complete" if complete else "missing",
            "independent_verification": False}


def validate_receipt(value):
    fields(value, "schema vendor_commit evidence_kind expected_host_key before_boot_id before enable after reboot")
    require(value["schema"] == SCHEMA and value["vendor_commit"] == VENDOR)
    require(value["evidence_kind"] in ("operator_observed", "synthetic_fixture"))
    expected_key = fingerprint(value["expected_host_key"])
    first_boot = boot_id(value["before_boot_id"])
    before = stock_flag(value["before"])
    if value["enable"] is not None:
        require(not before)
        enable_ack(value["enable"])
    if value["after"] is None:
        require(value["reboot"] is None)
        if value["enable"] is not None:
            return 2, result("enable_ack_without_readback", None)
        return 2, result("stock_flag_enabled_unverified" if before else "stock_flag_disabled", before)

    _, after_enabled, after_proven = phase(value["after"], expected_key, first_boot)
    if not before and after_enabled:
        require(value["enable"] is not None)
    if not after_proven:
        require(value["reboot"] is None)
        return 2, result("stock_flag_enabled_unverified" if after_enabled else "stock_flag_disabled",
                         after_enabled)
    if value["reboot"] is None:
        return 2, result("post_reboot_proof_missing", after_enabled)
    reboot_boot, reboot_enabled, reboot_proven = phase(value["reboot"], expected_key, None)
    require(reboot_boot != first_boot)
    if not reboot_proven:
        return 2, result("post_reboot_proof_missing", reboot_enabled)
    require(reboot_enabled)
    if value["evidence_kind"] == "synthetic_fixture":
        return 2, result("fixture_only", True, True)
    return 0, result("operator_receipt_consistent", True, True)


def unique_pairs(items):
    output = {}
    for key, value in items:
        require(key not in output)
        output[key] = value
    return output


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_RECEIPT_BYTES + 1)
        require(len(raw) <= MAX_RECEIPT_BYTES)
        receipt = json.loads(raw, object_pairs_hook=unique_pairs)
        code, report = validate_receipt(receipt)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        code, report = 1, {"status": "invalid_receipt", "independent_verification": False}
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

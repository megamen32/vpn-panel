"""Offline black-box receipt contract: no network or device effects."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).with_name("stock_ssh_receipt.py")
COMMIT = "3b2ba7c0c1214f44da9d328f90bbdd025fac0413"
BOOT_A = "11111111-1111-4111-8111-111111111111"
BOOT_B = "22222222-2222-4222-8222-222222222222"
HOST = "SHA256:" + "A" * 43
OTHER = "SHA256:" + "B" * 43


def state(enabled):
    return {"http": 200, "body": {"code": 0, "msg": "success", "data": {"enabled": enabled}}}


def enable():
    return {"http": 200, "body": {"code": 0, "msg": "success", "data": None}}


def phase(boot):
    denied = {"host_key": HOST, "result": "authentication_denied",
              "methods": ["publickey"], "partial_success": False}
    return {"boot_id": boot, "status": state(True), "policy_exit": 0,
            "authorized": {"host_key": HOST, "auth_method": "publickey",
                           "command_boot_id": boot, "exit": 0},
            "no_key": copy.deepcopy(denied), "wrong_key": copy.deepcopy(denied)}


def item(kind="operator_observed"):
    return {"schema": "bezvpn.nanokvm.stock_ssh_receipt.v1",
            "vendor_commit": COMMIT, "evidence_kind": kind,
            "expected_host_key": HOST, "before_boot_id": BOOT_A,
            "before": state(False), "enable": enable(),
            "after": phase(BOOT_A), "reboot": phase(BOOT_B)}


class TestStockSSHReceipt(unittest.TestCase):
    def run_tool(self, value):
        raw = json.dumps(value) if not isinstance(value, str) else value
        result = subprocess.run([sys.executable, "-B", str(TOOL)], input=raw,
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.stderr, "")
        return result.returncode, json.loads(result.stdout)

    def test_operator_receipt_consistency_and_fixture_distinction(self):
        rc, result = self.run_tool(item())
        self.assertEqual(rc, 0)
        self.assertEqual(result, {"status": "operator_receipt_consistent", "vendor_flag": "enabled",
                                  "key_only_evidence": "complete", "independent_verification": False})
        rc, result = self.run_tool(item("synthetic_fixture"))
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "fixture_only")
        self.assertFalse(result["independent_verification"])

    def test_stock_flag_and_enable_ack_not_runtime_readiness(self):
        data = item()
        data["enable"] = data["after"] = data["reboot"] = None
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "stock_flag_disabled")
        self.assertEqual(result["key_only_evidence"], "missing")
        data["enable"] = enable()
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "enable_ack_without_readback")
        self.assertEqual(result["vendor_flag"], "unknown")
        data["after"] = {"boot_id": BOOT_A, "status": state(True), "policy_exit": None,
                         "authorized": None, "no_key": None, "wrong_key": None}
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "stock_flag_enabled_unverified")
        self.assertEqual(result["key_only_evidence"], "missing")
        data["after"] = None
        data["before"] = state(True)
        data["enable"] = None
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "stock_flag_enabled_unverified")

    def test_enabled_flag_or_one_boot_not_final(self):
        data = item()
        data["reboot"] = None
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 2)
        self.assertEqual(result["status"], "post_reboot_proof_missing")
        self.assertEqual(result["key_only_evidence"], "missing")
        data = item()
        data["before"] = state(True)
        data["enable"] = None
        rc, result = self.run_tool(data)
        self.assertEqual(rc, 0)
        self.assertEqual(result["status"], "operator_receipt_consistent")

    def test_refusals_do_not_confuse_transport_error_with_auth_rejection(self):
        for mutate in [
            lambda d: d["after"]["wrong_key"].update(result="connection_refused"),
            lambda d: d["after"]["no_key"].update(methods=["publickey","password"]),
            lambda d: d["reboot"]["no_key"].update(methods=["keyboard-interactive"]),
            lambda d: d["after"]["wrong_key"].update(partial_success=True),
            lambda d: d["after"]["authorized"].update(command_boot_id=BOOT_B),
            lambda d: d["reboot"]["wrong_key"].update(host_key=OTHER),
            lambda d: d["reboot"].update(boot_id=BOOT_A),
            lambda d: d["after"].update(boot_id=BOOT_B),
            lambda d: d["after"].update(policy_exit=False),
            lambda d: d["after"]["status"]["body"]["data"].update(enabled=False),
            lambda d: d["before"]["body"].update(code=-1),
            lambda d: d["before"]["body"]["data"].update(enabled="false"),
            lambda d: d["enable"]["body"].update(code=-1),
            lambda d: d["after"]["authorized"].update(auth_method="password"),
            lambda d: d["reboot"]["authorized"].update(credential="fixture-sensitive"),
            lambda d: d.update(vendor_commit="different"),
        ]:
            with self.subTest(mutate=mutate):
                data = item()
                mutate(data)
                rc, result = self.run_tool(data)
                self.assertEqual(rc, 1)
                self.assertEqual(result, {"status":"invalid_receipt","independent_verification":False})

    def test_strict_json_and_size_refusal(self):
        for raw in ['{"schema":"one","schema":"two"}', "{garbage", "x"*65537]:
            rc, result = self.run_tool(raw)
            self.assertEqual(rc, 1)
            self.assertEqual(result, {"status":"invalid_receipt","independent_verification":False})


if __name__ == "__main__":
    unittest.main()

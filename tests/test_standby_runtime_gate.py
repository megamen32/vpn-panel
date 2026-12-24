#!/usr/bin/env python3
"""Fault injection for the supported standby runtime gate; no Docker or network."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/server-44/smart-edge-standby/check-runtime.py"
IMAGE = "sha256:" + "a" * 64
REVISION = "b" * 64
SOURCE_REVISION = "c" * 40
CONTAINER_ID = "d" * 64


class StandbyRuntimeGate(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("standby_runtime_gate", HELPER)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def fixture(self, directory, failure="", transient=False, live=False):
        base = Path(directory)
        data = base / "data"
        data.mkdir()
        options = {"dns_listen_host": "10.77.0.40", "dns_port": 2053,
                   "edge_listen_host": "10.77.0.40", "edge_port": 2443,
                   "direct_dns_host": "8.8.8.8", "direct_dns_port": 53, "direct_dns_timeout_ms": 2000,
                   "fallback_dns_host": "9.9.9.9", "fallback_dns_port": 853,
                   "fallback_dns_timeout_ms": 3000, "fallback_dns_enabled": True}
        for name in ("config.json", "singbox.json", "proxy-users.json"):
            (data / name).write_text("{}\n")
        (data / "options.json").write_text(json.dumps(options))
        original = (data / "options.json").read_bytes()
        status = {"ok": True, "appliedPolicyRevision": REVISION, "rulesCount": 191,
                  "capabilities": ["policy-revision", "direct-fallback-dot", "dnssec-edns-cache"],
                  "directDns": {"host": "8.8.8.8", "port": 53, "timeoutMs": 2000},
                  "fallbackDns": {"host": "9.9.9.9", "port": 853, "timeoutMs": 3000}, "fallbackEnabled": True}
        if failure == "revision":
            status["appliedPolicyRevision"] = "c" * 64
        if failure == "upstream":
            status["directDns"]["host"] = "10.77.0.10"
        calls = []
        attempts = {}
        policy_checked = False

        def fake_command(argv, timeout=15, stdin=None):
            nonlocal policy_checked
            calls.append(argv)
            output, rc, label = "", 0, ""
            if argv[1] == "run":
                output = CONTAINER_ID + "\n"
                if failure == "create-collision":
                    rc, output = 125, ""
                elif failure == "create-timeout":
                    raise subprocess.TimeoutExpired(argv, timeout)
            elif argv[1] == "inspect":
                if argv[2:]==["--type", "container", CONTAINER_ID] and failure == "lost-remove-reply":
                    return subprocess.CompletedProcess(argv, 1, "[]", "Error response from daemon: No such container: " + CONTAINER_ID + "\n")
                inspected = {"Id": CONTAINER_ID, "Image": IMAGE, "RestartCount": 0,
                             "State": {"Status": "running", "Health": {"Status": "healthy"}}}
                launch = next((call for call in calls if call[1] == "run"), None)
                if launch:
                    labels = dict(launch[index + 1].split("=", 1) for index, item in enumerate(launch) if item == "--label")
                    source = launch[launch.index("-v") + 1].rsplit(":", 1)[0]
                    inspected.update(Name="/" + launch[launch.index("--name") + 1], Config={"Labels": labels},
                                     Mounts=[{"Type": "bind", "Source": source, "Destination": "/data"}])
                    if failure in ("create-collision", "wrong-token"):
                        inspected["Config"]["Labels"]["io.bezrabotnyi.check-token"] = "foreign"
                    if failure == "wrong-mount":
                        inspected["Mounts"][0]["Source"] = "/foreign/data"
                if failure == "initial-restarts":
                    inspected["RestartCount"] = 3
                if policy_checked:
                    if failure == "final-id" and argv[2] != CONTAINER_ID:
                        inspected["Id"] = "e" * 64
                    elif failure == "final-image":
                        inspected["Image"] = "sha256:" + "f" * 64
                    elif failure == "final-exited":
                        inspected["State"]["Status"] = "exited"
                    elif failure == "final-unhealthy":
                        inspected["State"]["Health"]["Status"] = "unhealthy"
                    elif failure == "final-restarted":
                        inspected["RestartCount"] = 1
                output = json.dumps([inspected])
            elif argv[1] == "logs":
                output = "PRIVATE-LOG-SENTINEL\n"
            elif "cat" in argv:
                output = json.dumps(options)
            elif "--status" in argv:
                policy_checked = True
                output = json.dumps(status)
            elif stdin == self.module.PLANNER_PROBE:
                output = json.dumps({"sourceRevision": SOURCE_REVISION})
                if failure == "planner":
                    rc = 1
            elif "-i" in argv:
                label = "dns-" + argv[-1] + "-" + argv[-2]
                output = '{"rcode":0}'
            elif "curl" in argv:
                label = "minimax" if "minimax" in argv[-1] else "gstatic"
                output = "200" if label == "minimax" else "204"
            elif argv[1] == "rm" and failure == "cleanup":
                rc = 1
            elif argv[1] == "rm" and failure == "lost-remove-reply":
                raise subprocess.TimeoutExpired(argv, timeout)
            if label:
                attempts[label] = attempts.get(label, 0) + 1
                if label == failure and (not transient or attempts[label] == 1):
                    rc, output = 7, "000"
            return subprocess.CompletedProcess(argv, rc, output, "injected failure" if rc else "")

        args = ["--image", IMAGE, "--expected-revision", REVISION, "--expected-source-revision", SOURCE_REVISION, "--diagnostics", str(base / "diagnostics")]
        args += ["--container", "existing-standby"] if live else ["--isolated", "--data", str(data)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(self.module, "command", side_effect=fake_command), patch.object(self.module.time, "sleep"), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = self.module.main(args)
        self.assertEqual((data / "options.json").read_bytes(), original)
        self.assertNotIn("PRIVATE-LOG-SENTINEL", stdout.getvalue() + stderr.getvalue())
        evidence = json.loads((base / "diagnostics/runtime-result.json").read_text())
        if failure in ("create-collision", "wrong-token", "wrong-mount"):
            self.assertFalse((base / "diagnostics/container.log").exists(), "unconfirmed containers must not be read as owned")
        else:
            self.assertEqual((base / "diagnostics/container.log").stat().st_mode & 0o777, 0o600)
        return rc, calls, attempts, stdout.getvalue(), stderr.getvalue(), evidence

    def test_isolated_success_has_exact_receipt_and_no_host_exposure(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td)
        self.assertEqual(rc, 0, stderr)
        self.assertIn('"appliedPolicyRevision": "' + REVISION, stdout)
        launch = next(c for c in calls if c[1] == "run")
        self.assertEqual(launch[launch.index("--network") + 1], "bridge")
        self.assertNotIn("--publish", launch)
        self.assertNotIn("-p", launch)
        self.assertEqual(len(attempts), 8)
        self.assertTrue(evidence["ok"])
        self.assertIn('"containerId": "' + CONTAINER_ID, stdout)
        self.assertEqual(next(c for c in calls if c[1] == "rm"), ["docker", "rm", "-f", CONTAINER_ID])
        for call in (c for c in calls if c[1] == "exec"):
            self.assertIn(CONTAINER_ID, call, "canaries must use the pinned container identity")

    def test_create_collision_or_unproven_ownership_never_removes_foreign_container(self):
        for failure in ("create-collision", "wrong-token", "wrong-mount"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertFalse(any(c[1] in ("rm", "stop", "kill") for c in calls))
                self.assertFalse(attempts)
                self.assertIsNone(evidence["containerId"])
                self.assertTrue(Path(evidence["candidateWork"]).is_dir(), "ambiguous candidate data must remain reviewable")
                self.assertEqual(Path(evidence["candidateWork"]).parent, Path(td) / "diagnostics")
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_timed_out_create_is_reconciled_and_only_its_exact_id_is_removed(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "create-timeout")
            self.assertNotEqual(rc, 0)
            self.assertEqual(evidence["containerId"], CONTAINER_ID)
            self.assertEqual([c for c in calls if c[1] == "rm"], [["docker", "rm", "-f", CONTAINER_ID]])
            self.assertFalse(Path(evidence["candidateWork"]).exists())
            self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_final_identity_health_and_restart_changes_cannot_produce_receipt(self):
        for failure in ("final-id", "final-image", "final-exited", "final-unhealthy", "final-restarted"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertEqual(evidence["phase"], "final-identity")
                self.assertEqual(len(attempts), 8, "the failure must occur after all actual canary boundaries")
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)
                self.assertEqual(next(c for c in calls if c[1] == "rm"), ["docker", "rm", "-f", CONTAINER_ID])

    def test_initially_healthy_container_with_too_many_restarts_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "initial-restarts")
        self.assertNotEqual(rc, 0)
        self.assertEqual(evidence["phase"], "health")
        self.assertFalse(attempts)
        self.assertFalse(any(c[1] == "exec" for c in calls))
        self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_each_persistent_required_probe_failure_is_named_and_cleans_up(self):
        for failure in ["dns-udp-1", "dns-udp-28", "dns-udp-65", "dns-tcp-1", "dns-tcp-28", "dns-tcp-65", "minimax", "gstatic"]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)
                self.assertIn("STANDBY_FAILURE phase=runtime:" + evidence["phase"], stderr)
                self.assertFalse(evidence["ok"])
                self.assertEqual(attempts[failure], 3)
                logs = next(i for i, call in enumerate(calls) if call[1] == "logs")
                removal = next(i for i, call in enumerate(calls) if call[1] == "rm")
                self.assertLess(logs, removal)

    def test_transient_warmup_failure_retries_without_skipping_later_canaries(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "minimax", transient=True)
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(attempts["minimax"], 2)
        self.assertEqual(attempts["gstatic"], 1)

    def test_wrong_revision_or_upstream_cannot_produce_a_receipt(self):
        for failure in ("revision", "upstream"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, failure)
                self.assertNotEqual(rc, 0)
                self.assertEqual(evidence["phase"], "policy-status")
                self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_live_gate_never_removes_caller_owned_container_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "minimax", live=True)
        self.assertNotEqual(rc, 0)
        self.assertFalse(any(c[1] in ("run", "rm", "stop", "rename") for c in calls))

    def test_planner_admission_failure_stops_before_network_acceptance(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "planner")
        self.assertNotEqual(rc, 0)
        self.assertEqual(evidence["phase"], "shared-planner")
        self.assertEqual(attempts, {})
        self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)
        self.assertTrue(any(c[1] == "rm" for c in calls))

    def test_actual_planner_admission_rejects_changed_artifacts_source_and_sync(self):
        families = ["regional", "local_repair", "dual_edge", "openai_route", "codex_route", "geo_route"]
        for failure in ("", "binary", "helper", "source", "sync", "missing-family"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                binary = root / "usr/bin/bez-plan"
                helper = root / "usr/lib/bez/plan-adapter.sh"
                receipt = root / "usr/share/vpn-panel/build-receipt.json"
                for path in (binary, helper, receipt):
                    path.parent.mkdir(parents=True, exist_ok=True)
                metadata = {"schema_version": 1, "engine": "bez-autoheal",
                            "source_revision": "d" * 40 if failure == "source" else SOURCE_REVISION,
                            "families": families[:-1] if failure == "missing-family" else families}
                binary.write_text("#!" + sys.executable + "\nprint(" + repr(json.dumps(metadata)) + ")\n")
                binary.chmod(0o700)
                helper.write_text("bez_plan_sync() { return " + ("1" if failure == "sync" else "0") + "; }\n")
                receipt.write_text(json.dumps({"revision": SOURCE_REVISION,
                    "binarySha256": {"bez-plan": hashlib.sha256(binary.read_bytes()).hexdigest()},
                    "plannerHelperSha256": hashlib.sha256(helper.read_bytes()).hexdigest()}))
                if failure in ("binary", "helper"):
                    path = binary if failure == "binary" else helper
                    path.write_text(path.read_text() + "# changed after build\n")
                result = subprocess.run([sys.executable, "-", SOURCE_REVISION, str(root)],
                    input=self.module.PLANNER_PROBE, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode == 0, not failure, result.stderr)

    def test_lost_remove_reply_requires_exact_absence(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, _, stdout, stderr, evidence = self.fixture(td, "lost-remove-reply")
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(calls[-1], ["docker", "inspect", "--type", "container", CONTAINER_ID])
            self.assertFalse(Path(evidence["candidateWork"]).exists())
            self.assertIn("STANDBY_RUNTIME_RECEIPT", stdout)

    def test_cleanup_failure_cannot_turn_into_success(self):
        with tempfile.TemporaryDirectory() as td:
            rc, calls, attempts, stdout, stderr, evidence = self.fixture(td, "cleanup")
        self.assertNotEqual(rc, 0)
        self.assertIn("phase=runtime:cleanup", stderr)
        self.assertNotIn("STANDBY_RUNTIME_RECEIPT", stdout)
        self.assertFalse(evidence["ok"])
        self.assertTrue(evidence["cleanupFailed"])
        self.assertEqual(evidence["phase"], "final-identity")
        self.assertIn("policy-status", evidence["results"], "pre-cleanup diagnostics must remain intact")

    def test_real_udp_direct_control_rejects_empty_synthetic_and_wrong_question(self):
        # Execute the actual wire probe against a UDP fixture, rather than
        # mocking the command exit code or relying on public DNS connectivity.
        for case, qtype, succeeds in (("empty", 1, False), ("synthetic", 1, False), ("cname-only", 1, False),
                                      ("wrong-question", 1, False), ("valid", 1, True),
                                      ("empty-AAAA", 28, True), ("empty-HTTPS", 65, True)):
            with self.subTest(case=case), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
                server.bind(("127.0.0.1", 0))
                server.settimeout(3)
                errors = []

                def answer():
                    try:
                        query, peer = server.recvfrom(4096)
                        question = query[12:]
                        if case == "wrong-question":
                            question = question.replace(b"example", b"invalid", 1)
                        answer_rr = b""
                        if case == "cname-only":
                            target = b"\x05alias\x07example\x03com\x00"
                            answer_rr = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 30, len(target)) + target
                        elif not case.startswith("empty"):
                            address = "203.0.113.1" if case == "synthetic" else "93.184.216.34"
                            answer_rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
                        response = query[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer_rr)), 0, 0) + question + answer_rr
                        server.sendto(response, peer)
                    except Exception as error:
                        errors.append(error)

                thread = threading.Thread(target=answer, daemon=True)
                thread.start()
                result = subprocess.run([sys.executable, "-", "127.0.0.1", str(server.getsockname()[1]), str(qtype), "udp"],
                                        input=self.module.DNS_PROBE, capture_output=True, text=True, timeout=5)
                thread.join(timeout=3)
                self.assertFalse(errors, errors)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)


class StandbyDeploymentTransaction(unittest.TestCase):
    """Run the actual remote Bash transaction against a private Docker model."""

    OLD_ID = "1" * 64
    NEW_ID = "2" * 64
    FOREIGN_ID = "3" * 64
    OLD_IMAGE = "sha256:" + "4" * 64
    NEW_IMAGE = "sha256:" + "5" * 64
    STAMP = "20261213T090000Z-42-9"
    NAME = "vpn-smart-edge-standby"

    DOCKER = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
p=pathlib.Path(os.environ['DOCKER_FIXTURE_STATE']); state=json.loads(p.read_text())
args=sys.argv[1:]; case=state['case']; containers=state['containers']
log=pathlib.Path(os.environ['DOCKER_FIXTURE_LOG'])
with log.open('a') as f:f.write(json.dumps(args)+'\n')
def save():p.write_text(json.dumps(state))
def fail(message):print(message,file=sys.stderr);sys.exit(1)
def lookup(ref):
 for ident,item in containers.items():
  if ref in (ident,item['name']):return ident,item
 fail('no such container')
if args[:2]==['image','inspect']:
 fmt=args[args.index('--format')+1]
 print(state['source'] if 'revision' in fmt else state['tree']);sys.exit(0)
if args[0]=='inspect':
 ident,item=lookup(args[1])
 if '--format' not in args:print(json.dumps([{'Id':ident,'Image':item['image']}]))
 else:
  fmt=args[args.index('--format')+1]
  if fmt=='{{.Id}} {{.Image}}':print(ident+' '+item['image'])
  elif fmt=='{{.State.Running}}':print('true' if item['running'] else 'false')
  elif 'io.bezrabotnyi.release' in fmt:
   print('|'.join([ident,item['image'],'/'+item['name'],item.get('owner',''),item.get('stamp',''),'bind:'+item.get('mount','')]))
  else:fail('unhandled inspect format')
elif args[0]=='run':
 name=args[args.index('--name')+1]
 if case=='create-collision':
  containers[state['foreign']]={'name':name,'image':state['new_image'],'running':True,'owner':'foreign'}
  save();fail('container name collision')
 if any(item['name']==name for item in containers.values()):fail('container name already exists')
 labels=dict(args[i+1].split('=',1) for i,arg in enumerate(args) if arg=='--label')
 containers[state['new']]={'name':name,'image':args[-1],'running':True,
   'owner':labels.get('io.bezrabotnyi.owner',''),'stamp':labels.get('io.bezrabotnyi.release',''),
   'mount':args[args.index('-v')+1].rsplit(':',1)[0]}
 pathlib.Path(args[args.index('--cidfile')+1]).write_text(state['new']+'\n')
 save()
 if case=='create-lost-ack':fail('injected lost create acknowledgement')
 print(state['new'])
elif args[0]=='stop':
 ident,item=lookup(args[-1]);item['running']=False;save()
 if case=='stop-lost-ack':fail('injected lost stop acknowledgement')
elif args[0]=='rename':
 ident,item=lookup(args[1]);new_name=args[2]
 if any(other['name']==new_name for other_id,other in containers.items() if other_id!=ident):fail('rename collision')
 item['name']=new_name;save()
 if case=='rename-lost-ack' and '-backup-' in new_name:fail('injected lost rename acknowledgement')
elif args[0]=='start':
 ident,item=lookup(args[1]);item['running']=True;save()
elif args[0]=='rm':
 ref=args[-1]
 if ref not in containers:fail('removal must use an existing exact ID')
 del containers[ref];save()
elif args[0]=='logs':print('PRIVATE-PRE-ROLLBACK-LOG')
else:fail('unexpected docker command')
'''

    GATE = r'''import json, os, pathlib, sys
p=pathlib.Path(os.environ['DOCKER_FIXTURE_STATE']);state=json.loads(p.read_text())
if '--isolated' in sys.argv and state['case']=='late-same-image-replacement':
 state['containers'][state['old']]['name']='preserved-by-concurrent-owner'
 state['containers'][state['foreign']]={'name':'vpn-smart-edge-standby','image':state['old_image'],'running':True,'owner':'foreign'}
 p.write_text(json.dumps(state))
if '--container' in sys.argv:
 assert sys.argv[sys.argv.index('--container')+1]==state['new'], 'live canary must target candidate ID'
 if state['case']=='owned-rollback':raise SystemExit(1)
'''

    def transaction(self, directory, case):
        root = Path(directory)
        base = root / "target"
        incoming = base / ("incoming-" + self.STAMP)
        incoming.mkdir(parents=True)
        for name in ("config.json", "runtime-config.json"):
            (incoming / name).write_text(json.dumps({"policyRevision": REVISION}))
        (incoming / "options.json").write_text(json.dumps({
            "dns_listen_host": "10.77.0.40", "dns_port": 2053,
            "edge_listen_host": "10.77.0.40", "edge_port": 2443}))
        (incoming / "check-runtime.py").write_text(self.GATE)
        mockbin = root / "bin"
        mockbin.mkdir()
        docker = mockbin / "docker"
        docker.write_text(self.DOCKER)
        docker.chmod(0o700)
        statefile, logfile = root / "docker-state.json", root / "docker-log.jsonl"
        state = {"case": case, "old": self.OLD_ID, "new": self.NEW_ID, "foreign": self.FOREIGN_ID,
                 "old_image": self.OLD_IMAGE, "new_image": self.NEW_IMAGE,
                 "source": SOURCE_REVISION, "tree": "e" * 40,
                 "containers": {self.OLD_ID: {"name": self.NAME, "image": self.OLD_IMAGE, "running": True}}}
        if case == "initial-same-image-replacement":
            state["containers"][self.OLD_ID]["name"] = "preserved-by-concurrent-owner"
            state["containers"][self.FOREIGN_ID] = {"name": self.NAME, "image": self.OLD_IMAGE, "running": True}
        statefile.write_text(json.dumps(state))
        source = (ROOT / "scripts/deploy-server44-smart-edge-standby.sh").read_text()
        self.assertEqual(source.count("<<'REMOTE'"), 1)
        body = source.split("<<'REMOTE'\n", 1)[1].split("\nREMOTE", 1)[0]
        self.assertEqual(body.count("base=/etc/vpn-panel/smart-edge-standby"), 1)
        # Relocate the target root only. The transaction, traps and commands
        # are the actual supported shell implementation, not a port or stub.
        body = body.replace("base=/etc/vpn-panel/smart-edge-standby", 'base="$STANDBY_FIXTURE_BASE"', 1)
        env = dict(os.environ, PATH=str(mockbin) + os.pathsep + os.environ["PATH"],
                   STANDBY_FIXTURE_BASE=str(base), DOCKER_FIXTURE_STATE=str(statefile), DOCKER_FIXTURE_LOG=str(logfile))
        result = subprocess.run(["bash", "-s", "--", self.STAMP, self.NEW_IMAGE, self.OLD_IMAGE,
                                 self.OLD_ID, SOURCE_REVISION, "e" * 40, REVISION, "preserve"],
                                input=body, capture_output=True, text=True, env=env, timeout=10)
        final = json.loads(statefile.read_text())
        calls = [json.loads(line) for line in logfile.read_text().splitlines()]
        self.assertNotIn("PRIVATE-PRE-ROLLBACK-LOG", result.stdout + result.stderr)
        return result, final["containers"], calls, base

    def test_success_preserves_original_id_and_accepts_only_the_owned_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            result, containers, calls, base = self.transaction(td, "success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("container_id=" + self.NEW_ID, result.stdout)
        self.assertEqual(containers[self.NEW_ID]["name"], self.NAME)
        self.assertTrue(containers[self.NEW_ID]["running"])
        self.assertEqual(containers[self.OLD_ID]["name"], self.NAME + "-backup-" + self.STAMP)
        self.assertFalse(containers[self.OLD_ID]["running"])
        self.assertFalse(any(call[0] == "rm" for call in calls))
        self.assertIn(["stop", "--time", "10", self.OLD_ID], calls)

    def test_same_image_new_owner_is_rejected_before_stopping_any_container(self):
        for case in ("initial-same-image-replacement", "late-same-image-replacement"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                result, containers, calls, base = self.transaction(td, case)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in ("stop", "rename", "run", "rm", "start") for call in calls))
                self.assertEqual(containers[self.FOREIGN_ID]["name"], self.NAME)
                self.assertTrue(containers[self.FOREIGN_ID]["running"])
                self.assertNotIn("STANDBY_RECEIPT", result.stdout)

    def test_name_collision_preserves_foreign_container_and_original_backup(self):
        with tempfile.TemporaryDirectory() as td:
            result, containers, calls, base = self.transaction(td, "create-collision")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[0] in ("rm", "start") for call in calls))
        self.assertEqual(containers[self.FOREIGN_ID]["name"], self.NAME)
        self.assertTrue(containers[self.FOREIGN_ID]["running"])
        self.assertFalse(containers[self.OLD_ID]["running"])
        self.assertIn("STANDBY_ROLLBACK_BLOCKED", result.stderr)

    def test_owned_rejection_or_lost_create_ack_removes_only_exact_candidate_and_restores_original(self):
        for case in ("owned-rollback", "create-lost-ack"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                result, containers, calls, base = self.transaction(td, case)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual([call for call in calls if call[0] == "rm"], [["rm", "-f", self.NEW_ID]])
                self.assertNotIn(self.NEW_ID, containers)
                self.assertEqual(containers[self.OLD_ID]["name"], self.NAME)
                self.assertTrue(containers[self.OLD_ID]["running"])
                self.assertIn("restored_id=" + self.OLD_ID, result.stderr)
                self.assertNotIn("STANDBY_RECEIPT", result.stdout)
                self.assertEqual((base / ("diagnostics-" + self.STAMP) / "failed-container.log").read_text(), "PRIVATE-PRE-ROLLBACK-LOG\n")

    def test_lost_stop_or_rename_ack_is_reconciled_without_touching_other_ids(self):
        for case in ("stop-lost-ack", "rename-lost-ack"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                result, containers, calls, base = self.transaction(td, case)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(call[0] in ("run", "rm") for call in calls))
                self.assertEqual(containers[self.OLD_ID]["name"], self.NAME)
                self.assertTrue(containers[self.OLD_ID]["running"])
                self.assertIn(["start", self.OLD_ID], calls)
                self.assertIn("restored_id=" + self.OLD_ID, result.stderr)


if __name__ == "__main__":
    unittest.main()

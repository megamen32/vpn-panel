"""Owned file/ZIP models for channel publication; no native execution or CI claim."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("windows_publication", ROOT / "scripts/publish-windows-native.py")
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
PRIVATE, PUBLIC, BASELINE = "a" * 40, "b" * 40, "c" * 40
PLATFORM, VERSION = "windows-x64", "1.4.1"


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bez-owned-publication-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.channels = self.root / "channels"
        self.channels.mkdir()
        self.archive, self.release_file = self.root / "accepted.zip", self.root / "bez-release.json"
        self.entries = {}
        artifacts = {}
        for component in publication.COMPONENTS:
            value = bytearray(80)
            value[:2], value[60:64], value[64:70] = b"MZ", (64).to_bytes(4, "little"), b"PE\0\0\x64\x86"
            value = bytes(value) + component.encode()  # Header-only owned data, never executed.
            artifacts[component] = {"bytes": len(value), "sha256": publication.proof.sha(value)}
            self.entries[f"runtime/{PLATFORM}/{PUBLIC}/{component}.exe"] = value
        self.manifest = {"schema": "bez.runtime.v1", "sourceCommit": PUBLIC, "version": VERSION, "platform": PLATFORM, "artifacts": artifacts}
        self.manifest_raw = publication.canonical(self.manifest)
        self.entries[f"runtime/{PLATFORM}/{PUBLIC}/runtime-manifest.json"] = self.manifest_raw
        installer = f"Bez-{VERSION}-{PLATFORM}.exe"
        package = b"owned installer fixture; not executable"
        sidecar = publication.canonical({"schema": "bez.desktop.installer.v1", "sourceCommit": PUBLIC, "version": VERSION,
                   "platform": PLATFORM, "file": installer, "size": len(package), "sha256": publication.proof.sha(package), "signing": "unsigned"})
        self.entries[f"installers/{VERSION}/{installer}"] = package
        self.entries[f"installers/{VERSION}/{installer}.json"] = sidecar
        mapping = {"schema": publication.proof.SCHEMA, "canonicalRepository": publication.proof.CANONICAL,
                   "canonicalCommit": PRIVATE, "publicRepository": publication.proof.PUBLIC, "publicCommit": PUBLIC,
                   "publicTree": "d" * 40, **{key: "e" * 64 for key in ("exportTreeSha256", "exportReceiptSha256", "validationReceiptSha256", "publicationReceiptSha256")}}
        inventory = {}
        for platform in ("macos-arm64", "macos-x64", *publication.PLATFORMS):
            name = f"desktop-installers/{VERSION}/Bez-{VERSION}-{platform}." + ("pkg" if platform.startswith("macos") else "exe")
            for suffix in ("", ".json"):
                value = self.entries.get(f"installers/{VERSION}/{installer}" + suffix, b"owned package fixture") if platform == PLATFORM else b"other verified platform fixture"
                inventory[name + suffix] = {"bytes": len(value), "sha256": publication.proof.sha(value)}
        self.release = {"schema": "bez.release.v1", "source": {"repository": publication.proof.CANONICAL, "commit": PRIVATE},
                        "version": VERSION, "desktopInstallerProvenance": mapping, "artifacts": inventory}
        self.smoke = {"schema": "bez.windows.smoke.v1", "sourceCommit": PUBLIC, "platform": PLATFORM, "version": VERSION,
                      **{key: True for key in ("passed", "runtimeVerified", "allFourExecutablesRan", "installerPassed", "trayRegistered", "nativeWebPassed",
                                             "realTransportPassed", "systemProxyPassed", "networkAndStartupUnchanged", "ownedProcessesStopped")}}
        self.nsis = {"schema": "bez.windows.nsis.acceptance.v1", "sourceCommit": PUBLIC, "platform": PLATFORM,
                     "installerSha256": publication.proof.sha(package),
                     **{key: True for key in ("passed", "productionArtifactExecuted", "runtimePayloadUnchanged", "authenticatedHttpsPassed", "installedRuntimePassed",
                                            "installedTrayPassed", "hostsRestored", "proxyRestored", "temporaryTrustRemoved", "ownedProcessesStopped")}}
        self.update = {"schema": "bez.windows.updater.acceptance.v1", "sourceCommit": PUBLIC, "baselineSourceCommit": BASELINE,
                       "platform": PLATFORM, "version": VERSION,
                       **{key: True for key in ("passed", "httpsAuthenticated", "baselineInstalled", "modifiedDownloadRejected", "automaticUpgradePassed", "settingsPreserved",
                                              "currentConsumersVerified", "interruptedJournalRecoveryPassed", "temporaryTrustRemoved", "ownedProcessesStopped")}}
        self.save()

    def save(self):
        self.release_file.write_bytes(publication.canonical(self.release))
        self.entries.update({"smoke/smoke-result.json": publication.canonical(self.smoke),
                             "smoke/nsis/installer-result.json": publication.canonical(self.nsis), "update/update-result.json": publication.canonical(self.update)})
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, value in self.entries.items():
                archive.writestr(name, value)
        self.archive_sha = publication.proof.sha(self.archive.read_bytes())
        self.release_sha = publication.proof.sha(self.release_file.read_bytes())

    def load(self):
        return publication.load_bundle(self.archive, self.archive_sha, self.release_file, self.release_sha, BASELINE, PLATFORM)

    def current(self):
        return self.channels / PLATFORM / "current.json"

    def seed_current(self):
        self.current().parent.mkdir()
        raw = b'{"previous":"owned-channel"}\n'
        self.current().write_bytes(raw)
        self.current().chmod(0o640)
        return raw

    def journal(self):
        return json.loads(next((self.channels / ".native-publications").glob("*.json")).read_text())

    def test_inspect_is_read_only_and_apply_publishes_all_four_exact_public_binaries(self):
        bundle = self.load()
        plan = publication.inspect(self.channels, bundle, 123, 456)
        self.assertEqual(list(self.channels.iterdir()), [])
        result = publication.apply(self.channels, bundle, plan, 123, 456)
        self.assertEqual(result["status"], "published")
        self.assertEqual(self.current().read_bytes(), self.manifest_raw)
        self.assertEqual(json.loads(self.current().read_text())["sourceCommit"], PUBLIC)
        for name, value in bundle["files"].items():
            self.assertEqual((self.channels / PLATFORM / PUBLIC / name).read_bytes(), value)
        self.assertFalse((self.channels / "macos-arm64").exists())
        self.assertEqual(self.journal()["canonicalCommit"], PRIVATE)

    def test_changed_current_digest_is_refused_before_import(self):
        self.seed_current()
        bundle = self.load()
        plan = publication.inspect(self.channels, bundle, 123, 456)
        self.current().write_bytes(b"later owner")
        with self.assertRaisesRegex(ValueError, "changed from the reviewed plan"):
            publication.apply(self.channels, bundle, plan, 123, 456)
        self.assertEqual(self.current().read_bytes(), b"later owner")
        self.assertFalse((self.channels / PLATFORM / PUBLIC).exists())

    def test_after_promotion_error_restores_owned_current_bytes_and_metadata(self):
        old = self.seed_current()
        bundle = self.load()
        plan = publication.inspect(self.channels, bundle, 123, 456)
        original, fired = publication.atomic, False
        def faulty(path, value, **kwargs):
            nonlocal fired
            original(path, value, **kwargs)
            if path == self.current() and not fired:
                fired = True
                raise OSError("after owned rename")
        with patch.object(publication, "atomic", side_effect=faulty), self.assertRaisesRegex(RuntimeError, "rolled_back"):
            publication.apply(self.channels, bundle, plan, 123, 456)
        self.assertEqual(self.current().read_bytes(), old)
        self.assertEqual(stat.S_IMODE(self.current().stat().st_mode), 0o640)
        self.assertEqual(self.journal()["rollback_conflicts"], [])
        prior = self.journal()["previous"]
        self.assertEqual(prior["sha256"], publication.proof.sha(old))
        self.assertEqual((prior["mode"], prior["uid"], prior["gid"]), (0o640, os.geteuid(), os.getegid()))
        self.assertEqual((self.channels / ".native-publications" / prior["backupFile"]).read_bytes(), old)
        self.assertTrue((self.channels / PLATFORM / PUBLIC).is_dir())

    def test_rollback_preserves_a_later_channel_owner(self):
        self.seed_current()
        bundle = self.load()
        plan = publication.inspect(self.channels, bundle, 123, 456)
        original, fired = publication.atomic, False
        def replaced(path, value, **kwargs):
            nonlocal fired
            original(path, value, **kwargs)
            if path == self.current() and not fired:
                fired = True
                path.write_bytes(b"later controller publication")
                raise OSError("acknowledgement lost after another owner")
        with patch.object(publication, "atomic", side_effect=replaced), self.assertRaisesRegex(RuntimeError, "rollback_conflict"):
            publication.apply(self.channels, bundle, plan, 123, 456)
        self.assertEqual(self.current().read_bytes(), b"later controller publication")
        self.assertTrue(self.journal()["rollback_conflicts"])

    def test_channel_race_during_promoting_journal_preserves_later_owner(self):
        self.seed_current()
        bundle = self.load()
        plan = publication.inspect(self.channels, bundle, 123, 456)
        original = publication.atomic
        def replaced(path, value, **kwargs):
            original(path, value, **kwargs)
            if path.suffix == ".json" and path.parent.name == ".native-publications" and json.loads(value).get("status") == "promoting":
                self.current().write_bytes(b"later owner during durable journal")
        with patch.object(publication, "atomic", side_effect=replaced), self.assertRaisesRegex(RuntimeError, "rollback_conflict"):
            publication.apply(self.channels, bundle, plan, 123, 456)
        self.assertEqual(self.current().read_bytes(), b"later owner during durable journal")
        self.assertEqual(self.journal()["status"], "rollback_conflict")

    def test_channel_race_during_pointer_temp_fsync_is_refused(self):
        old = self.seed_current()
        original, fired = publication.os.fsync, False
        def replaced(fd):
            nonlocal fired
            original(fd)
            if not fired and stat.S_ISREG(os.fstat(fd).st_mode):
                fired = True
                self.current().write_bytes(b"later owner during pointer fsync")
        with patch.object(publication.os, "fsync", side_effect=replaced), self.assertRaisesRegex(ValueError, "digest changed"):
            publication.atomic(self.current(), b"attempted update", expected=publication.proof.sha(old))
        self.assertEqual(self.current().read_bytes(), b"later owner during pointer fsync")

    def test_only_exact_legacy_baseline_can_explicitly_skip_interruption(self):
        pinned = "5d353c70a61a2081e93dd500e53ef3140b95138c"
        approved = {"interruptedJournalRecoveryPassed": False,
                    "interruptionCoverage": "unsupported-pinned-legacy"}
        self.assertTrue(publication.accepts_interruption(approved, pinned))
        self.assertFalse(publication.accepts_interruption(approved, BASELINE))
        self.assertFalse(publication.accepts_interruption({"interruptedJournalRecoveryPassed": False}, pinned))
        self.assertFalse(publication.accepts_interruption({"interruptionCoverage": "unsupported-pinned-legacy"}, pinned))
        self.assertTrue(publication.accepts_interruption({"interruptedJournalRecoveryPassed": True}, BASELINE))
        self.update.update(approved, baselineSourceCommit=pinned)
        self.save()
        with patch.dict(globals(), BASELINE=pinned):
            self.assertEqual(self.load()["baseline_commit"], pinned)
            self.update["automaticUpgradePassed"] = False
            self.save()
            with self.assertRaisesRegex(ValueError, "incomplete required gate"):
                self.load()
            self.update.update(automaticUpgradePassed=True, passed=False)
            self.save()
            with self.assertRaisesRegex(ValueError, "genuine upgrade acceptance"):
                self.load()

    def test_updater_platform_and_version_must_match_and_be_present(self):
        for key, wrong in (("platform", "windows-arm64"), ("version", "9.9.9")):
            original = self.update[key]
            for value in (wrong, None):
                with self.subTest(key=key, value=value):
                    if value is None:
                        self.update.pop(key)
                    else:
                        self.update[key] = value
                    self.save()
                    with self.assertRaisesRegex(ValueError, "acceptance identities"):
                        self.load()
                    self.update[key] = original
        self.save()

    def test_failed_or_wrong_source_acceptance_and_tampered_archives_never_plan(self):
        for row, key, value in [(self.smoke, "trayRegistered", False), (self.nsis, "productionArtifactExecuted", False),
                                (self.update, "automaticUpgradePassed", False), (self.update, "baselineSourceCommit", PUBLIC),
                                (self.smoke, "sourceCommit", PRIVATE), (self.nsis, "installerSha256", "0" * 64),
                                (self.release["desktopInstallerProvenance"], "canonicalCommit", "0" * 40)]:
            with self.subTest(key=key):
                original = copy.deepcopy(row[key]);row[key] = value;self.save()
                with self.assertRaises(ValueError):
                    self.load()
                row[key] = original;self.save()
        with self.archive.open("ab") as stream:
            stream.write(b"modified CI download")
        with self.assertRaisesRegex(ValueError, "artifact digest changed"):
            self.load()
        self.assertEqual(list(self.channels.iterdir()), [])

    def test_missing_binary_or_different_immutable_owner_is_rejected(self):
        name = f"runtime/{PLATFORM}/{PUBLIC}/bez-native-dns.exe"
        saved = self.entries.pop(name);self.save()
        with self.assertRaisesRegex(ValueError, "required CI artifact"):
            self.load()
        self.entries[name] = saved;self.save()
        bundle = self.load()
        target = self.channels / PLATFORM / PUBLIC
        target.mkdir(parents=True)
        (target / "foreign").write_bytes(b"another owner")
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            publication.inspect(self.channels, bundle, 123, 456)
        self.assertEqual((target / "foreign").read_bytes(), b"another owner")

    def test_current_symlink_and_fifo_are_refused_without_following_or_waiting(self):
        self.current().parent.mkdir()
        outside = self.root / "outside";outside.write_bytes(b"preserved")
        self.current().symlink_to(outside)
        bundle = self.load()
        with self.assertRaises(OSError):
            publication.inspect(self.channels, bundle, 123, 456)
        self.current().unlink();os.mkfifo(self.current())
        started = time.monotonic()
        with self.assertRaises(ValueError):
            publication.inspect(self.channels, bundle, 123, 456)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(outside.read_bytes(), b"preserved")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Inspect, then digest-CAS publish one accepted Windows native channel.

Consumes a hash-pinned CI ZIP and a hash-pinned, verified panel release manifest.
It imports only the four immutable runtime binaries and their original manifest.
It never starts a process, changes a service, or promotes a Mac channel.
"""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile

spec = importlib.util.spec_from_file_location("desktop_source_proof", Path(__file__).with_name("verify-desktop-source-provenance.py"))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
SCHEMA = "bez.windows.channel.publication.v1"
COMPONENTS = ("bez", "bez-tray", "bez-native-xray", "bez-native-dns")
PLATFORMS = ("windows-x64", "windows-arm64")
UNCHECKED = object()


def fail(message):
    raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def optional(path):
    try:
        value = proof.regular(path, 16384)
        if value[1].st_uid != os.geteuid() or value[1].st_nlink != 1:
            fail("publication state must be owned and single-link")
        return value
    except FileNotFoundError:
        return None


def file_hash(path):
    item = optional(path)
    return proof.sha(item[0]) if item else None


def owned_directory(path, *, create=False, mode=0o755):
    if create:
        try:
            path.mkdir(mode=mode)
        except FileExistsError:
            pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        fail("publication directory must be ordinary and owned by the operator")
    if mode == 0o700 and stat.S_IMODE(info.st_mode) & 0o077:
        fail("publication receipts directory must be private to the operator")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, value, *, mode=0o600, owner=None, expected=UNCHECKED):
    optional(path)
    fd, temporary = tempfile.mkstemp(prefix=".native-channel-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            if owner:
                os.fchown(stream.fileno(), *owner)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        if expected is UNCHECKED:
            optional(path)
        elif file_hash(path) != expected:
            fail("current channel digest changed at the replacement boundary")
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def remove_current(path, expected):
    if file_hash(path) != expected:
        fail("current channel digest changed at the removal boundary")
    path.unlink()
    sync_dir(path.parent)


def rename_new(source, target):
    # Linux server publication must never replace a concurrent immutable owner,
    # including an empty directory. There is deliberately no overwrite fallback.
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        fail("atomic no-replace directory publication is unavailable")
    if libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def pe_matches(value, platform):
    if len(value) < 70 or value[:2] != b"MZ":
        return False
    offset = int.from_bytes(value[60:64], "little")
    return (offset >= 64 and offset + 6 <= len(value) and value[offset:offset + 4] == b"PE\0\0"
            and int.from_bytes(value[offset + 4:offset + 6], "little") == {"windows-x64": 0x8664, "windows-arm64": 0xAA64}[platform])


def load_bundle(archive, archive_sha, release_file, release_sha, baseline, platform):
    if platform not in PLATFORMS or not all(proof.exact_hash(v, 64) for v in (archive_sha, release_sha)) or not proof.exact_hash(baseline, 40):
        fail("exact archive, release and baseline identities are required")
    raw_release = proof.regular(release_file)[0]
    if proof.sha(raw_release) != release_sha:
        fail("reviewed panel release manifest changed")
    release = json.loads(raw_release)
    mapping = release.get("desktopInstallerProvenance", {})
    commit, version = mapping.get("publicCommit"), release.get("version")
    if (release.get("schema") != "bez.release.v1" or release.get("source", {}).get("repository") != proof.CANONICAL
            or mapping.get("schema") != proof.SCHEMA or mapping.get("canonicalRepository") != proof.CANONICAL
            or mapping.get("canonicalCommit") != release.get("source", {}).get("commit")
            or mapping.get("publicRepository") != proof.PUBLIC or not proof.exact_hash(commit, 40)
            or not proof.exact_hash(mapping.get("canonicalCommit"), 40) or not proof.exact_hash(mapping.get("publicTree"), 40)
            or not all(proof.exact_hash(mapping.get(k), 64) for k in ("exportTreeSha256", "exportReceiptSha256", "validationReceiptSha256", "publicationReceiptSha256"))
            or not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version) or baseline == commit):
        fail("Windows publication requires admitted canonical/public release provenance")
    inventory = release.get("artifacts", {})
    for kind in ("macos-arm64", "macos-x64", *PLATFORMS):
        name = f"desktop-installers/{version}/Bez-{version}-{kind}." + ("pkg" if kind.startswith("macos") else "exe")
        for key in (name, name + ".json"):
            row = inventory.get(key, {})
            if not proof.exact_hash(row.get("sha256"), 64) or type(row.get("bytes")) is not int or row["bytes"] <= 0:
                fail("verified release must inventory all four installer pairs")
    raw_archive = proof.regular(archive, 256 * 1024 * 1024)[0]
    if proof.sha(raw_archive) != archive_sha:
        fail("reviewed CI artifact digest changed")
    with zipfile.ZipFile(io.BytesIO(raw_archive)) as bundle:
        entries = {}
        total = 0
        for entry in bundle.infolist():
            name = entry.filename.rstrip("/")
            proof.safe_name(name)
            total += entry.file_size
            if name in entries or total > 512 * 1024 * 1024 or len(entries) >= 10000:
                fail("CI archive inventory exceeds its bound or repeats a path")
            entries[name] = entry
        def read(name, limit):
            entry = entries.get(name)
            if (entry is None or entry.is_dir() or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                    or not 0 <= entry.file_size <= limit):
                fail("required CI artifact is missing or not a bounded regular file")
            with bundle.open(entry) as stream:
                value = stream.read(limit + 1)
            if len(value) != entry.file_size or len(value) > limit:
                fail("CI artifact expanded beyond its bound")
            return value
        prefix = f"runtime/{platform}/{commit}/"
        manifest_raw = read(prefix + "runtime-manifest.json", 16384)
        manifest = json.loads(manifest_raw)
        if (set(manifest) != {"schema", "sourceCommit", "version", "platform", "artifacts"}
                or manifest.get("schema") != "bez.runtime.v1" or manifest.get("sourceCommit") != commit
                or manifest.get("version") != version or manifest.get("platform") != platform
                or set(manifest.get("artifacts", {})) != set(COMPONENTS)):
            fail("CI runtime identity differs from the admitted public release")
        files = {"runtime-manifest.json": manifest_raw}
        for name in COMPONENTS:
            value = read(prefix + name + ".exe", 128 * 1024 * 1024)
            expected = manifest["artifacts"][name]
            if (set(expected) != {"bytes", "sha256"} or type(expected["bytes"]) is not int
                    or len(value) != expected["bytes"] or proof.sha(value) != expected["sha256"] or not pe_matches(value, platform)):
                fail("CI runtime binary identity, architecture or digest differs")
            files[name + ".exe"] = value
        installer = f"Bez-{version}-{platform}.exe"
        installer_bytes = read(f"installers/{version}/" + installer, 256 * 1024 * 1024)
        sidecar_raw = read(f"installers/{version}/" + installer + ".json", 8192)
        sidecar = json.loads(sidecar_raw)
        if (sidecar.get("schema") != "bez.desktop.installer.v1" or sidecar.get("sourceCommit") != commit
                or sidecar.get("version") != version or sidecar.get("platform") != platform or sidecar.get("file") != installer
                or sidecar.get("sha256") != proof.sha(installer_bytes) or sidecar.get("size") != len(installer_bytes)):
            fail("CI installer sidecar differs from actual executed package")
        for suffix, value in [("", installer_bytes), (".json", sidecar_raw)]:
            expected = inventory[f"desktop-installers/{version}/{installer}" + suffix]
            if proof.sha(value) != expected["sha256"] or len(value) != expected["bytes"]:
                fail("accepted Windows package differs from the staged panel release")
        reports = {key: json.loads(read(name, 1024 * 1024)) for key, name in
                   [("smoke", "smoke/smoke-result.json"), ("nsis", "smoke/nsis/installer-result.json"), ("update", "update/update-result.json")]}
        smoke, nsis, update = reports["smoke"], reports["nsis"], reports["update"]
        identities = [(smoke, "bez.windows.smoke.v1"), (nsis, "bez.windows.nsis.acceptance.v1"), (update, "bez.windows.updater.acceptance.v1")]
        if any(row.get("schema") != schema or row.get("sourceCommit") != commit or row.get("passed") is not True for row, schema in identities):
            fail("actual Windows install and genuine upgrade acceptance are required")
        if (smoke.get("platform") != platform or smoke.get("version") != version or nsis.get("platform") != platform
                or update.get("platform") != platform or update.get("version") != version
                or nsis.get("installerSha256") != proof.sha(installer_bytes) or update.get("baselineSourceCommit") != baseline):
            fail("Windows acceptance identities differ from the selected build or baseline")
        required = [(smoke, ("runtimeVerified", "allFourExecutablesRan", "installerPassed", "trayRegistered", "nativeWebPassed",
                             "realTransportPassed", "systemProxyPassed", "networkAndStartupUnchanged", "ownedProcessesStopped")),
                    (nsis, ("productionArtifactExecuted", "runtimePayloadUnchanged", "authenticatedHttpsPassed", "installedRuntimePassed",
                            "installedTrayPassed", "hostsRestored", "proxyRestored", "temporaryTrustRemoved", "ownedProcessesStopped")),
                    (update, ("httpsAuthenticated", "baselineInstalled", "modifiedDownloadRejected", "automaticUpgradePassed", "settingsPreserved",
                              "currentConsumersVerified", "temporaryTrustRemoved", "ownedProcessesStopped"))]
        if (any(row.get(key) is not True for row, keys in required for key in keys)
                or not accepts_interruption(update, baseline)):
            fail("Windows acceptance has an incomplete required gate")
    return {"files": files, "manifest": manifest, "canonical_commit": mapping["canonicalCommit"],
            "archive_sha256": archive_sha, "release_sha256": release_sha, "baseline_commit": baseline}


def accepts_interruption(update, baseline):
    return (update.get("interruptedJournalRecoveryPassed") is True
            or (baseline == "5d353c70a61a2081e93dd500e53ef3140b95138c"
                and update.get("interruptionCoverage") == "unsupported-pinned-legacy"
                and update.get("interruptedJournalRecoveryPassed") is False))


def verify_installed(target, bundle):
    owned_directory(target)
    if set(p.name for p in target.iterdir()) != set(bundle["files"]):
        fail("immutable runtime directory inventory differs")
    if any(proof.regular(target / name, 128 * 1024 * 1024)[0] != value for name, value in bundle["files"].items()):
        fail("immutable runtime directory already contains different bytes")


def inspect(root, bundle, run_id, artifact_id):
    root = Path(root)
    owned_directory(root)
    root = root.resolve()
    manifest = bundle["manifest"]
    platform = root / manifest["platform"]
    if platform.exists() or platform.is_symlink():
        owned_directory(platform)
    target = platform / manifest["sourceCommit"]
    present = target.exists() or target.is_symlink()
    if present:
        verify_installed(target, bundle)
    if type(run_id) is not int or type(artifact_id) is not int or run_id <= 0 or artifact_id <= 0:
        fail("the reviewed public CI run and artifact IDs are required")
    return {"schema": SCHEMA, "root": str(root), "platform": manifest["platform"], "sourceCommit": manifest["sourceCommit"],
            "canonicalCommit": bundle["canonical_commit"], "version": manifest["version"], "baselineCommit": bundle["baseline_commit"],
            "ciRunId": run_id, "ciArtifactId": artifact_id, "artifactSha256": bundle["archive_sha256"],
            "releaseManifestSha256": bundle["release_sha256"], "runtimeManifestSha256": proof.sha(bundle["files"]["runtime-manifest.json"]),
            "files": {name: proof.sha(value) for name, value in bundle["files"].items()}, "immutablePresent": present,
            "currentSha256": file_hash(platform / "current.json")}


def apply(root, bundle, expected, run_id, artifact_id):
    root = Path(root).resolve()
    if inspect(root, bundle, run_id, artifact_id) != expected:
        fail("publication inputs or current channel changed from the reviewed plan")
    lock = os.open(root / ".native-channel.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            fail("publication lock ownership differs")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if inspect(root, bundle, run_id, artifact_id) != expected:
            fail("publication changed while acquiring the owned lock")
        platform = root / expected["platform"]
        owned_directory(platform, create=True)
        target, current = platform / expected["sourceCommit"], platform / "current.json"
        previous = optional(current)
        receipts = root / ".native-publications"
        owned_directory(receipts, create=True, mode=0o700)
        sync_dir(root)
        token = proof.sha(canonical(expected))[:32]
        receipt = receipts / (token + ".json")
        if receipt.exists() or receipt.is_symlink():
            fail("this publication already has a receipt; reconcile it before replay")
        prior_metadata = {"sha256": proof.sha(previous[0]), "mode": stat.S_IMODE(previous[1].st_mode),
                          "uid": previous[1].st_uid, "gid": previous[1].st_gid, "backupFile": token + ".previous"} if previous else None
        journal = {**expected, "status": "preparing", "previous": prior_metadata, "rollback_conflicts": []}
        atomic(receipt, canonical(journal))
        if previous:
            atomic(receipts / (token + ".previous"), previous[0])
        staging = None
        try:
            if not expected["immutablePresent"]:
                staging = Path(tempfile.mkdtemp(prefix=".native-import-", dir=platform))
                for name, value in bundle["files"].items():
                    with (staging / name).open("xb") as stream:
                        os.fchmod(stream.fileno(), 0o644 if name.endswith(".json") else 0o755)
                        stream.write(value)
                        stream.flush()
                        os.fsync(stream.fileno())
                sync_dir(staging)
                rename_new(staging, target)
                staging = None
                sync_dir(platform)
            verify_installed(target, bundle)
            if file_hash(current) != expected["currentSha256"]:
                fail("current channel changed before promotion")
            journal["status"] = "promoting"
            atomic(receipt, canonical(journal))
            atomic(current, bundle["files"]["runtime-manifest.json"],
                   mode=stat.S_IMODE(previous[1].st_mode) if previous else 0o600,
                   owner=(previous[1].st_uid, previous[1].st_gid) if previous else None,
                   expected=expected["currentSha256"])
            if file_hash(current) != expected["runtimeManifestSha256"]:
                fail("current channel readback differs after promotion")
            verify_installed(target, bundle)
            journal["status"] = "published"
            atomic(receipt, canonical(journal))
            return journal
        except Exception as error:
            journal["failure"] = type(error).__name__ + ": " + str(error)
            try:
                actual = file_hash(current)
                if actual == expected["runtimeManifestSha256"]:
                    if previous:
                        atomic(current, previous[0], mode=stat.S_IMODE(previous[1].st_mode), owner=(previous[1].st_uid, previous[1].st_gid),
                               expected=expected["runtimeManifestSha256"])
                    else:
                        remove_current(current, expected["runtimeManifestSha256"])
                elif actual != expected["currentSha256"]:
                    fail("later current-channel owner prevents rollback")
            except Exception as rollback:
                journal["rollback_conflicts"].append(type(rollback).__name__ + ": " + str(rollback))
            journal["status"] = "rollback_conflict" if journal["rollback_conflicts"] else "rolled_back"
            atomic(receipt, canonical(journal))
            raise RuntimeError("native publication failed; " + journal["status"] + "; receipt=" + str(receipt)) from error
        finally:
            if staging is not None:
                for item in staging.iterdir():
                    item.unlink()
                staging.rmdir()
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--release-sha256", required=True)
    parser.add_argument("--baseline-commit", required=True)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--ci-run-id", type=int, required=True)
    parser.add_argument("--ci-artifact-id", type=int, required=True)
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()
    bundle = load_bundle(args.artifact, args.artifact_sha256, args.release_manifest, args.release_sha256, args.baseline_commit, args.platform)
    if args.apply:
        if not args.expected:
            parser.error("--apply requires the reviewed --expected plan")
        result = apply(args.root, bundle, json.loads(proof.regular(args.expected)[0]), args.ci_run_id, args.ci_artifact_id)
    else:
        result = inspect(args.root, bundle, args.ci_run_id, args.ci_artifact_id)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Native publication refused: " + str(error))

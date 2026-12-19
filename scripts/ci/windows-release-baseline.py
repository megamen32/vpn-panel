"""Attested release baseline transport; never execute archive-supplied code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import tempfile
import zipfile

REPO = "megamen32/vpn-panel"
SIGNER = REPO + "/.github/workflows/acceptance-windows-release-baseline.yml"
SOURCE_REF = "refs/heads/acceptance/windows-release-baseline"
EXECUTABLES = ("bez.exe", "bez-tray.exe", "bez-native-xray.exe", "bez-native-dns.exe")
MANIFEST = "runtime-manifest.json"
RECEIPT = "ci-release-profile.json"
TARGETS = {"windows-x64": ("x86_64-pc-windows-msvc", "X64"), "windows-arm64": ("aarch64-pc-windows-msvc", "ARM64")}
MAX_BINARY = 128 << 20
MAX_JSON = 16 << 10


def exact_sha(value):
    if not re.fullmatch(r"[a-f0-9]{40}", value or ""):
        raise ValueError("an independently pinned exact Git commit is required")
    return value


def attestation_args(archive, publisher):
    pin = exact_sha(publisher)
    return ["attestation", "verify", str(archive.resolve()), "--hostname", "github.com",
            "--repo", REPO, "--signer-repo", REPO, "--signer-workflow", SIGNER,
            "--signer-digest", pin, "--source-digest", pin, "--source-ref", SOURCE_REF,
            "--predicate-type", "https://slsa.dev/provenance/v1", "--deny-self-hosted-runners"]


def verification_failure_reason(stderr):
    text = stderr.casefold()
    checks = (
        ("unsupported_cli", ("unknown flag", "unknown command")),
        ("github_access", ("http 401", "http 403", "not accessible by integration")),
        ("no_attestation", ("no attestations", "no matching attestations")),
        ("verification_rejected", ("does not match", "failed verification",
                                   "no valid attestations", "verification failed")),
    )
    return next((reason for reason, markers in checks if any(m in text for m in markers)),
                "verifier_error")


def verify_archive(archive, publisher):
    # Resolve a trusted runner tool, not executable names from the archive/worktree.
    located = shutil.which("gh")
    if located is None or not Path(located).is_absolute():
        raise ValueError("trusted runner gh CLI unavailable")
    gh = Path(located).resolve(strict=True)
    for name in ("RUNNER_TEMP", "GITHUB_WORKSPACE"):
        if os.environ.get(name) and gh.is_relative_to(Path(os.environ[name]).resolve()):
            raise ValueError("gh CLI cannot come from checkout or artifact storage")
    try:
        result = sp.run([gh, *attestation_args(archive, publisher)], check=False, timeout=30,
                        stdout=sp.DEVNULL, stderr=sp.PIPE, cwd=archive.parent)
    except sp.TimeoutExpired:
        raise ValueError("attestation verification timed out") from None
    if result.returncode:
        # Never print verifier output, response data or local runner paths.
        reason = verification_failure_reason(result.stderr[:8192].decode("utf-8", "replace"))
        raise ValueError(f"attestation verification declined ({reason}, exit {result.returncode})")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_JSON:
        raise ValueError("baseline JSON exceeds bound or is not regular")
    return json.loads(path.read_bytes())


def inspect_runtime(root, expected):
    manifest = read_json(root / MANIFEST)
    if set(manifest) != {"sourceCommit", "platform", "version", "artifacts", "schema"} or         manifest["schema"] != "bez.runtime.v1" or any(
            manifest[field] != expected[field] for field in ("sourceCommit", "platform", "version")
        ) or set(manifest["artifacts"]) != {name[:-4] for name in EXECUTABLES}:
        raise ValueError("runtime manifest identity mismatch")
    for filename in EXECUTABLES:
        path = root / filename
        if not path.is_file() or path.is_symlink():
            raise ValueError("runtime artifact must be a regular file")
        size = path.stat().st_size
        if not 0 < size <= MAX_BINARY or manifest["artifacts"][filename[:-4]] != {
            "bytes": size, "sha256": sha(path)
        }:
            raise ValueError("runtime artifact verification failed")


def package(runtime, archive, receipt):
    inspect_runtime(runtime, receipt)
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_STORED) as out:
        for name in (*EXECUTABLES, MANIFEST):
            out.write(runtime / name, name)
        out.writestr(RECEIPT, json.dumps(receipt, sort_keys=True))


def restore(archive, dest, publisher, expected):
    if dest.exists() or dest.is_symlink():
        raise ValueError("baseline destination already exists")
    if not archive.is_file() or archive.is_symlink() or archive.stat().st_size > 4 * MAX_BINARY + 3 * MAX_JSON:
        raise ValueError("baseline archive exceeds bound or is not regular")
    with tempfile.TemporaryDirectory(prefix="baseline-verified-", dir=dest.parent) as tmp:
        stage = Path(tmp)
        local = stage / "attested.zip"
        shutil.copyfile(archive, local)
        verify_archive(local, publisher)
        runtime = stage / "runtime"
        runtime.mkdir()
        with zipfile.ZipFile(local) as source:
            names = source.namelist()
            allowed = {*EXECUTABLES, MANIFEST, RECEIPT}
            if len(names) != len(allowed) or set(names) != allowed:
                raise ValueError("unexpected or duplicate baseline archive member")
            for info in source.infolist():
                limit = MAX_BINARY if info.filename in EXECUTABLES else MAX_JSON
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode) or not 0 < info.file_size <= limit or info.compress_type != zipfile.ZIP_STORED:
                    raise ValueError("invalid bounded baseline member")
            # Verify metadata independently of the manifest before extracting binaries.
            if json.loads(source.read(RECEIPT)) != expected:
                raise ValueError("signed build receipt mismatch")
            for name in (*EXECUTABLES, MANIFEST):
                with source.open(name) as incoming, (runtime / name).open("xb") as out:
                    shutil.copyfileobj(incoming, out)
        inspect_runtime(runtime, expected)
        runtime.rename(dest)


def output(args, cwd):
    return sp.check_output(args, cwd=cwd, text=True, timeout=15).strip()


def build_receipt(root, builder, commit, platform):
    target, arch = TARGETS[platform]
    if os.environ.get("RUNNER_OS") != "Windows" or os.environ.get("RUNNER_ARCH") != arch:
        raise ValueError("expected native Windows runner architecture")
    if output(["git", "rev-parse", "HEAD"], root) != exact_sha(commit) or             output(["git", "status", "--porcelain"], root):
        raise ValueError("baseline source not the exact clean checked-out public commit")
    workspace = root / "rust/bez-autoheal"
    version = re.search(r'BEZ_CLIENT_VERSION\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+)["\']',
                        (root / "src/bez-version.ts").read_text()).group(1)
    build_env = {name: value for name, value in os.environ.items()
                 if name in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CFLAGS", "CXXFLAGS", "CL",
                             "_CL_", "LINK", "RUSTUP_TOOLCHAIN", "VCToolsVersion", "WindowsSDKVersion"}
                 or name.startswith(("CARGO_PROFILE_RELEASE_", "CARGO_TARGET_", "RUSTC_"))
                 and name != "CARGO_TARGET_DIR"}
    return {
        "schema": "bez.ci.baseline.release.v1", "sourceCommit": commit, "version": version,
        "platform": platform, "target": target, "profile": "release", "arch": arch,
        "imageOS": os.environ["ImageOS"], "imageVersion": os.environ["ImageVersion"],
        "cargo": output(["cargo", "--version"], workspace), "rustc": output(["rustc", "-vV"], workspace),
        "node": output(["node", "--version"], workspace),
        "cargoFlags": ["--offline", "--locked", "--release", "--target", target, "-p", "bez-agent"],
        "builderSHA256": sha(builder),
        "environmentSHA256": hashlib.sha256(json.dumps(build_env, sort_keys=True).encode()).hexdigest(),
        "inputs": {name: sha(workspace / name) for name in ("Cargo.lock", "Cargo.toml", "rust-toolchain.toml")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["pack", "restore"])
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--builder", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--platform", choices=TARGETS, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--publisher")
    args = parser.parse_args()
    facts = build_receipt(args.root, args.builder, args.commit, args.platform)
    if args.action == "pack":
        package(args.runtime, args.archive, facts)
    else:
        restore(args.archive, args.runtime, args.publisher, facts)


if __name__ == "__main__":
    main()

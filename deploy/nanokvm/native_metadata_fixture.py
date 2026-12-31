"""Tiny host-only Rust fixture build, no whole-project cargo or network."""
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
MODULE = HERE.parents[1] / "rust/bez-gateway/src/protected_metadata.rs"


def compile_metadata_fixture(directory):
    main = Path(directory) / "main.rs"
    main.write_text(
        '#[path = ' + repr(str(MODULE)).replace("'", '"') + ']\n'
        'mod protected_metadata;\n'
        'fn main() { let mut a=std::env::args_os().skip(1); '
        'if a.next().as_deref()!=Some(std::ffi::OsStr::new("verify-protected-metadata")) '
        '{std::process::exit(1)} '
        'std::process::exit(if protected_metadata::verify_cli(a.collect()) {0} else {1}); }\n'
    )
    binary = Path(directory) / "bez-gateway"
    build = subprocess.run(["rustc", "--edition=2021", "-C", "opt-level=0",
                            str(main), "-o", str(binary)],
                           capture_output=True, text=True, timeout=20)
    if build.returncode:
        raise RuntimeError("native module did not compile: " + build.stderr)
    return binary

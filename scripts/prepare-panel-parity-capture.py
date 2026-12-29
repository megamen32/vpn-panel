#!/usr/bin/env python3
"""Prepare a capture-only harness from the immutable already-public TS test.

No subprocess server, package installation, fixture decompression or network call
is performed by this helper. Run the generated test only in a disposable,
network-isolated reference checkout with Node dependencies and PostgreSQL.
The generated JSON is a *review candidate*, never automatic release approval.
"""
import argparse
import hashlib
import pathlib
import subprocess

PUBLIC_BASELINE = "da18006207065ae154a26cef993ba8ee720e2dc3"
SOURCE_BLOB = "76515650dd8afe9ac85b2a77f3c546036627be59"
SOURCE_PATH = "tests/panel-parity.test.ts"
GENERATED_PATH = "tests/.panel-parity-capture.generated.test.ts"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("capture transform does not match exact reference source")
    return text.replace(before, after, 1)


def prepare(source: bytes) -> str:
    # Git's blob hash authenticates the whole reference test, not selected lines.
    actual = hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest()
    if actual != SOURCE_BLOB:
        raise ValueError("reference test source blob does not match the public baseline")
    text = source.decode("utf-8")
    text = replace_once(text, 'const binary = process.env.BEZ_PANEL_BINARY;',
        'const output = process.env.BEZ_PARITY_CAPTURE_OUTPUT;\n'
        'assert.ok(output && path.isAbsolute(output), "capture requires an absolute output path");\n'
        'assert.ok(path.relative(process.cwd(), output!).startsWith(".." + path.sep), "capture output must be outside reference checkout");\n'
        'assert.ok(postgresAvailable, "capture requires isolated PostgreSQL fixtures");')
    text = replace_once(text,
        'test("the Rust server answers like the older one", { skip: !binary || !postgresAvailable, timeout: 90000 }, async () => {',
        'test("capture all normalized legacy HTTP responses", { timeout: 90000 }, async () => {')
    text = replace_once(text, 'const [oldPort, newPort] = [await freePort(), await freePort()];',
        'const oldPort = await freePort();')
    text = replace_once(text,
        'DATABASE_URL: url, PORT: String(oldPort), VPN_PANEL_PUBLIC_BASE_URL: base,',
        'DATABASE_URL: url, HOST: "127.0.0.1", PORT: String(oldPort), VPN_PANEL_PUBLIC_BASE_URL: base,')
    begin = text.index('      const newer = start(path.resolve(binary!)')
    end = text.index('\n', text.index('      await until(answers(newPort), newer.child, newer.log);', begin))
    text = text[:begin] + text[end:]
    begin = text.index('      const different: string[] = [];')
    end = text.index('\n    } finally {', begin)
    block = '''      const captured: unknown[] = [];
      assert.equal(questions.length, 57);
      for (const [question, token] of questions) {
        const headers = { "user-agent": "Happ/3.0", "x-hwid": "device-one", ...token && { authorization: `Bearer ${token}` } };
        const before = await ask(oldPort, question, headers);
        if (`${question}${token}`.includes("token-first")) assert.equal(before.status, question.endsWith("xray-config") ? 400 : 200, question);
        captured.push(before);
      }
      assert.equal(captured.length, 57);
      await writeFile(output!, JSON.stringify(captured) + "\\n", { mode: 0o600, flag: "wx" });'''
    text = text[:begin] + block + text[end:]
    if "BEZ_PANEL_BINARY" in text and 'process.env.BEZ_PANEL_BINARY' in text:
        raise ValueError("capture unexpectedly depends on current Rust server")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=pathlib.Path, required=True,
                        help="existing disposable public checkout at exact reviewed commit")
    args = parser.parse_args()
    repo = args.baseline.resolve(strict=True)
    if git(repo, "rev-parse", "HEAD").decode().strip() != PUBLIC_BASELINE:
        raise SystemExit("checkout does not match the exact public reference commit")
    if git(repo, "status", "--porcelain", "--untracked-files=no").strip():
        raise SystemExit("reference checkout has tracked changes")
    result = prepare(git(repo, "show", f"{PUBLIC_BASELINE}:{SOURCE_PATH}"))
    destination = repo / GENERATED_PATH
    # The original test remains byte-identical, and output cannot overwrite files.
    with destination.open("x", encoding="utf-8") as f:
        f.write(result)
    print("Capture harness prepared from exact public reference; run only in an isolated disposable environment.")


if __name__ == "__main__":
    main()

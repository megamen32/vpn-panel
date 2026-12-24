import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, copyFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const runner = new URL("../scripts/test2git-vpn-panel.sh", import.meta.url);
const removeAfter = new URL("../scripts/check_remove_after.py", import.meta.url);
const hook = new URL("../scripts/hooks/test2git-pre-push.sh", import.meta.url);

test("strict pre-push gate tests outgoing immutable revision and refuses failures", {
  skip: process.platform !== "linux",
  timeout: 30000,
}, () => {
  const temp = mkdtempSync(join(tmpdir(), "vpn-panel-gate-fixture-"));
  try {
    const repo = join(temp, "repo"), bin = join(temp, "bin");
    mkdirSync(repo); mkdirSync(bin);
    const git = (...args: string[]) => {
      const result = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      return result.stdout.trim();
    };
    git("init", "-b", "main");
    git("config", "user.name", "Gate fixture");
    git("config", "user.email", "gate@example.invalid");
    mkdirSync(join(repo,"scripts","hooks"), { recursive: true });
    copyFileSync(runner, join(repo,"scripts","test2git-vpn-panel.sh"));
    copyFileSync(hook, join(repo,"scripts","hooks","test2git-pre-push.sh"));
    copyFileSync(removeAfter, join(repo,"scripts","check_remove_after.py"));
    chmodSync(join(repo,"scripts","test2git-vpn-panel.sh"),0o755);
    chmodSync(join(repo,"scripts","hooks","test2git-pre-push.sh"),0o755);
    writeFileSync(join(repo,"marker.txt"),"good\n");
    git("add", ".");
    git("commit","-m","good candidate");
    const good = git("rev-parse","HEAD");
    writeFileSync(join(repo,"marker.txt"),"bad\n");
    git("add","marker.txt"); git("commit","-m","bad candidate");
    const bad=git("rev-parse","HEAD");
    writeFileSync(join(repo,"marker.txt"),"dirty\n");
    const fakeNpm=join(bin,"npm");
    writeFileSync(fakeNpm, [
      "#!/usr/bin/env bash",
      "set -eu",
      'case "$1" in',
      '  ci)',
      '    probe="$PWD/.tmp/git-context-probe"',
      '    mkdir -p "$probe"',
      '    git -C "$probe" init -q',
      '    test "$(git -C "$probe" rev-parse --show-toplevel)" = "$probe"',
      '    exit 0 ;;',
      '  test) if grep -qx good marker.txt; then printf "# pass 1\\n# fail 0\\n# skipped 0\\n"; else printf "# pass 0\\n# fail 1\\n# skipped 0\\n"; exit 1; fi ;;',
      '  run) test "$2" = build ;;',
      '  *) exit 2 ;;',
      "esac",
      "",
    ].join("\n"));
    chmodSync(fakeNpm,0o755);
    const invoke = (sha:string, branch="main", env={}, also="") => spawnSync("bash", [join(repo,"scripts","hooks","test2git-pre-push.sh")], {
      cwd:repo, encoding:"utf8", timeout:15000,
      input:"refs/heads/main "+sha+" refs/heads/"+branch+" "+"0".repeat(40)+"\n"+(also ? "refs/heads/x "+sha+" refs/heads/"+also+" "+"0".repeat(40)+"\n" : ""),
      env:{...process.env,PATH:bin+":"+process.env.PATH,TEST2GIT_BLOCK:"0",REMOVE_AFTER_OK:"0",...env,
        GIT_DIR:join(repo,".git"),GIT_WORK_TREE:repo,GIT_INDEX_FILE:join(repo,".git","index")},
    });
    let r=invoke(good);
    assert.equal(r.status,0,r.stdout+r.stderr);
    let summary=JSON.parse(readFileSync(join(repo,".test2git","vpn-panel.json"),"utf8"));
    assert.equal(summary.source_commit,good);
    assert.equal(summary.source_mode,"git-archive");
    assert.equal(summary.passed,1);
    r=invoke(bad);
    assert.notEqual(r.status,0,r.stdout+r.stderr);
    summary=JSON.parse(readFileSync(join(repo,".test2git","vpn-panel.json"),"utf8"));
    assert.equal(summary.source_commit,bad);
    assert.equal(summary.failed,1);
    assert.equal(summary.npm_build_exit_code,0);
    assert.equal(readFileSync(join(repo,"marker.txt"),"utf8"),"dirty\n");
    assert.equal(git("rev-parse","HEAD"),bad);
    // An expired mark blocks a working branch, but never main or an urgent fix.
    writeFileSync(join(repo,"marker.txt"),"good\n");
    writeFileSync(join(repo,"old.ts"),"// REMOVE_AFTER"+"(2020-01-01): use the new call\n");
    git("add","marker.txt","old.ts"); git("commit","-m","expired mark");
    const expired=git("rev-parse","HEAD");
    r=invoke(expired,"feat/x");
    assert.notEqual(r.status,0,r.stdout+r.stderr);
    assert.match(r.stdout+r.stderr,/expired: .*old\.ts/);
    assert.equal(invoke(expired).status,0);
    assert.notEqual(invoke(expired,"main",{},"feat/x").status,0);
    assert.equal(invoke(expired,"feat/x",{REMOVE_AFTER_OK:"1"}).status,0);
    assert.equal(git("config","--get","core.bare"),"false");
    assert.equal(git("config","--get","user.name"),"Gate fixture");
    assert.equal(git("config","--get","user.email"),"gate@example.invalid");
  } finally { rmSync(temp,{recursive:true,force:true}); }
});

#!/usr/bin/env bash
# Strict test2git gate: test the exact outgoing Git object, never the dirty checkout.
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
OUTPUT_DIR="$REPO_ROOT/.test2git"
RAW_OUTPUT="$OUTPUT_DIR/vpn-panel.txt"
SUMMARY="$OUTPUT_DIR/vpn-panel.json"
HISTORY="$OUTPUT_DIR/history.jsonl"
mkdir -p "$OUTPUT_DIR"
exec 9>"$OUTPUT_DIR/gate.lock"
flock -w 1800 9 || { echo '[test2git] another gate holds the receipt lock' >&2; exit 1; }

gate() (
  set -euo pipefail
  local revision="$1" branch="$2" commit stage started_at started_epoch run_exit
  local ci_exit test_exit build_exit duration passed failed skipped
  commit="$(git -C "$REPO_ROOT" rev-parse --verify "$revision^{commit}")"
  stage="$(mktemp -d "${TMPDIR:-/tmp}/vpn-panel-test2git.XXXXXXXX")"
  trap 'rm -rf -- "$stage"' EXIT
  started_at="$(date --iso-8601=seconds)"
  started_epoch="$(date +%s)"
  printf '[test2git] strict gate: %s (%s), immutable archive + npm ci/test/build\n' "$commit" "$branch" >&2
  if (
    set -e
    git -C "$REPO_ROOT" archive --format=tar "$commit" | tar -xf - -C "$stage" || exit 1
    # Fixture repositories must not inherit the linked worktree's hook environment.
    unset $(git rev-parse --local-env-vars)
    cd "$stage" || exit 1
    # Hook context belongs to the source repository, not the archived tests or
    # temporary repositories they create. Clear Git's own repository variables.
    git_repository_vars="$(git -C "$REPO_ROOT" rev-parse --local-env-vars)" || exit 1
    while IFS= read -r git_repository_var; do
      unset "$git_repository_var"
    done <<< "$git_repository_vars"
    # Git archives do not preserve 0600; restore private configuration permissions.
    if [[ -d private ]]; then
      find private -type f -exec chmod 600 {} +
    fi
    mkdir -p .tmp || exit 1
    # Bind compiled fixture artifacts to the outgoing immutable Git object.
    # Never borrow an installed engine from the caller's environment.
    unset BEZ_PLAN_TEST_BIN BEZ_PLAN_BIN
    export BEZ_SOURCE_COMMIT="$commit"
    set +e
    printf '%s\n' '[test2git] npm ci'
    npm ci --ignore-scripts --no-audit --no-fund
    ci_exit=$?
    printf '%s\n' "[test2git] npm ci exit=$ci_exit"
    if [[ "$ci_exit" -ne 0 ]]; then exit 1; fi
    printf '%s\n' '[test2git] npm test'
    npm test
    test_exit=$?
    printf '%s\n' "[test2git] npm test exit=$test_exit"
    printf '%s\n' '[test2git] npm run build'
    npm run build -- --outDir "$stage/.tmp/build"
    build_exit=$?
    printf '%s\n' "[test2git] npm run build exit=$build_exit"
    exit $((test_exit || build_exit))
  ) >"$RAW_OUTPUT" 2>&1; then run_exit=0; else run_exit=$?; fi

  ci_exit="$(sed -n 's/^\[test2git\] npm ci exit=//p' "$RAW_OUTPUT" | tail -1)"
  test_exit="$(sed -n 's/^\[test2git\] npm test exit=//p' "$RAW_OUTPUT" | tail -1)"
  build_exit="$(sed -n 's/^\[test2git\] npm run build exit=//p' "$RAW_OUTPUT" | tail -1)"
  ci_exit="${ci_exit:-1}"; test_exit="${test_exit:-1}"; build_exit="${build_exit:-1}"
  duration="$(($(date +%s) - started_epoch))"
  passed="$(awk '($1 == "#" || $1 == "ℹ") && $2 == "pass" && $3 ~ /^[0-9]+$/ {value=$3} END {print value+0}' "$RAW_OUTPUT")"
  failed="$(awk '($1 == "#" || $1 == "ℹ") && $2 == "fail" && $3 ~ /^[0-9]+$/ {value=$3} END {print value+0}' "$RAW_OUTPUT")"
  skipped="$(awk '($1 == "#" || $1 == "ℹ") && $2 == "skipped" && $3 ~ /^[0-9]+$/ {value=$3} END {print value+0}' "$RAW_OUTPUT")"

  python3 - "$SUMMARY" "$HISTORY" "$started_at" "$commit" "$branch" "$duration" "$ci_exit" "$test_exit" "$build_exit" "$run_exit" "$passed" "$failed" "$skipped" <<'PY'
import json
import sys
from pathlib import Path
summary, history, ts, commit, branch, duration, ci, test, build, result, passed, failed, skipped = sys.argv[1:]
record = {
    "ts": ts, "commit": commit[:7], "source_commit": commit,
    "branch": branch, "project": "vpn-panel", "source_mode": "git-archive",
    "passed": int(passed), "failed": int(failed), "skipped": int(skipped),
    "duration_s": int(duration), "npm_ci_exit_code": int(ci),
    "npm_test_exit_code": int(test), "npm_build_exit_code": int(build),
    "exit_code": int(result), "raw_output_file": "vpn-panel.txt",
}
Path(summary).write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
with Path(history).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(record, ensure_ascii=False) + "\n")
PY
  printf '[test2git] %s: %s passed, %s failed, %s skipped; ci=%s test=%s build=%s -> %s\n' \
    "$([ "$run_exit" -eq 0 ] && printf GREEN || printf RED)" "$passed" "$failed" "$skipped" "$ci_exit" "$test_exit" "$build_exit" "$SUMMARY"
  exit "$run_exit"
)

case "${1:-}" in
  --pre-push)
    # Git supplies each outgoing local object and destination ref on stdin.
    # Deletions publish no source; all other pushed commits must pass.
    declare -A checked=()
    while read -r local_ref local_oid remote_ref remote_oid; do
      [[ -n "$local_oid" && -n "$remote_ref" ]] || continue
      [[ ! "$local_oid" =~ ^0+$ ]] || continue
      commit="$(git -C "$REPO_ROOT" rev-parse --verify "$local_oid^{commit}")"
      # Working branches only: an expired mark must not stop main or a release tag.
      if [[ "$remote_ref" == refs/heads/* && "$remote_ref" != refs/heads/main ]]; then
        python3 "$REPO_ROOT/scripts/check_remove_after.py" "$commit" </dev/null || {
          echo '[test2git] expired REMOVE_AFTER marks are listed above (REMOVE_AFTER_OK=1 only for an urgent fix)' >&2; exit 1; }
      fi
      [[ -z "${checked[$commit]:-}" ]] || continue
      gate "$commit" "${remote_ref#refs/heads/}" </dev/null
      checked[$commit]=1
    done
    ;;
  --commit)
    [[ $# -eq 2 && "$2" =~ ^[0-9a-f]{40}$ ]] || { echo 'Usage: test2git-vpn-panel.sh --commit FULL_SHA' >&2; exit 2; }
    gate "$2" "$(git -C "$REPO_ROOT" branch --show-current)"
    ;;
  "")
    gate HEAD "$(git -C "$REPO_ROOT" branch --show-current)"
    ;;
  *) echo 'Usage: test2git-vpn-panel.sh [--commit FULL_SHA | --pre-push]' >&2; exit 2 ;;
esac

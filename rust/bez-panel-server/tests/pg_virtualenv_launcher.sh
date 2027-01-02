#!/usr/bin/env bash
# Resolve before env -i: a per-user guard is not visible in the scrubbed PATH.
# Local runs require the installed guard (or an explicit guarded launcher).
# Only the disposable GitHub-hosted runner may use its system pg_virtualenv.
resolve_pg_virtualenv_launcher() {
    local launcher
    if [[ -v BEZ_PG_VIRTUALENV_LAUNCHER ]]; then
        launcher="$BEZ_PG_VIRTUALENV_LAUNCHER"
    elif [[ -n "${HOME:-}" && -f "$HOME/.local/bin/pg_virtualenv" && -x "$HOME/.local/bin/pg_virtualenv" ]]; then
        launcher="$HOME/.local/bin/pg_virtualenv"
    elif [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]; then
        launcher="$(command -v pg_virtualenv)" || launcher=""
    else
        echo 'pg_virtualenv launcher: install the bounded per-user guard or set BEZ_PG_VIRTUALENV_LAUNCHER to its absolute path' >&2
        return 1
    fi
    if [[ "$launcher" != /* || ! -f "$launcher" || ! -x "$launcher" ]]; then
        echo 'pg_virtualenv launcher: expected an absolute executable file' >&2
        return 1
    fi
    printf '%s\n' "$launcher"
}

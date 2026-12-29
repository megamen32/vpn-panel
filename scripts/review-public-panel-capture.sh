#!/usr/bin/env bash
# Disposable public-only review runner. No live services and no output artifact.
set -euo pipefail
set +x
umask 077
baseline="$(realpath "${1:?exact public baseline checkout required}")"
review="$(mktemp -d "${RUNNER_TEMP:?disposable runner temp required}/panel-capture-review.XXXXXXXX")"
trap 'rm -rf "$review"' EXIT
# Immutable linux/amd64 manifests from the official Node and Gitleaks
# Docker Hub repositories; no private build context or registry credential.
NODE_IMAGE=node:22-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6
GITLEAKS_IMAGE=zricethezav/gitleaks:v8.24.3@sha256:5d0147dc25c78f8cc2b9861ff8f5c9b4a41419ed60a9ce2217de5a215270b42b
image="bez-public-parity-review:${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
uid="$(id -u)"; gid="$(id -g)"
test "$uid" != 0
for tool in docker python3 timeout; do command -v "$tool" >/dev/null || { echo "Capture prerequisites unavailable"; exit 1; }; done
python3 "$(dirname "$0")/prepare-panel-parity-capture.py" --baseline "$baseline"
# Build only from an inline Dockerfile, never from a repository or HOME context.
# Package installation is isolated in this throwaway image; no host sysctl,
# privileged container, Docker socket, host service or private mount.
if ! timeout 300s docker build --platform linux/amd64 --tag "$image" \
    --build-arg CAPTURE_UID="$uid" --build-arg CAPTURE_GID="$gid" - > "$review/image-build.log" 2>&1 <<'DOCKER'
FROM node:22-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6
ARG CAPTURE_UID
ARG CAPTURE_GID
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
 && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get update \
 && apt-get install -y --no-install-recommends postgresql-15 python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && (getent group "$CAPTURE_GID" >/dev/null || groupadd -g "$CAPTURE_GID" capture-group) \
 && (getent passwd "$CAPTURE_UID" >/dev/null || useradd -M -u "$CAPTURE_UID" -g "$CAPTURE_GID" capture)
DOCKER
then echo "Disposable public capture image build failed; no output released."; exit 1; fi
if ! timeout 120s docker pull "$GITLEAKS_IMAGE" > "$review/scanner-pull.log" 2>&1; then
  echo "Pinned scanner unavailable; no output released."; exit 1
fi
# Public repository bytes only, no .git, credentials or private source. Use
# separate clean archive for runtime; npm lifecycle writes cannot change it.
mkdir -p "$review/deps" "$review/reference" "$review/scan"
git -C "$baseline" archive da18006207065ae154a26cef993ba8ee720e2dc3 | tar -xf - -C "$review/deps"
git -C "$baseline" archive da18006207065ae154a26cef993ba8ee720e2dc3 | tar -xf - -C "$review/reference"
cp "$baseline/tests/.panel-parity-capture.generated.test.ts" "$review/reference/tests/"
mkdir -p "$review/reference/.tmp" "$review/reference/node_modules"
# Dependency acquisition is the only container with an ordinary network;
# it receives only the exact public lockfile/source and a throwaway HOME.
if ! timeout 240s docker run --rm --init --user "$uid:$gid" --cap-drop ALL \
    --security-opt no-new-privileges=true --pids-limit 256 --memory 1g --cpus 2 \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m \
    --mount "type=bind,source=$review/deps,target=/deps" --workdir /deps \
    "$image" env -i HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin CI=true npm ci \
    > "$review/npm.log" 2>&1; then
  echo "Locked public dependencies unavailable; no output released."; exit 1
fi
test -d "$review/deps/node_modules/tsx" && test -d "$review/deps/node_modules/pg"
for name in a b; do
  mkdir -p "$review/$name/db" "$review/$name/output"
  if ! timeout 110s docker run --rm --init --network none --user "$uid:$gid" \
    --cap-drop ALL --security-opt no-new-privileges=true --pids-limit 256 --memory 1g --cpus 2 \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m \
    --mount "type=bind,source=$review/reference,target=/reference,readonly" \
    --mount "type=bind,source=$review/deps/node_modules,target=/reference/node_modules,readonly" \
    --mount "type=bind,source=$review/$name/db,target=/reference/.tmp" \
    --mount "type=bind,source=$review/$name/output,target=/review" --workdir /reference \
    "$image" env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp TMPDIR=/tmp LANG=C.UTF-8 CI=true \
    BEZ_TEST_POSTGRES_BIN=/usr/lib/postgresql/15/bin BEZ_PARITY_CAPTURE_OUTPUT=/review/reference.json \
    /bin/bash -eu -c '
      python3 -c "import socket; assert {name for _,name in socket.if_nameindex()} == {\"lo\"}"
      exec node --import tsx --test tests/.panel-parity-capture.generated.test.ts
    ' > "$review/capture-$name.log" 2>&1; then
      echo "Isolated capture failed; raw logs are deliberately not published."
      exit 1
  fi
done
cmp -s "$review/a/output/reference.json" "$review/b/output/reference.json" || { echo "Two reference captures differed"; exit 1; }
printf '[extend]\nuseDefault = true\n' > "$review/scan/gitleaks-default.toml"
: > "$review/scan/empty-gitleaksignore"
# The pinned v8.24.3 scanner has no internal timeout flag. Bound the
# entire Docker invocation instead; never interpret failure as a clean scan.
scan_status=0
timeout 30s docker run --rm --network none --user "$uid:$gid" --cap-drop ALL \
    --security-opt no-new-privileges=true --pids-limit 32 --memory 256m --cpus 1 \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m \
    --mount "type=bind,source=$review/a/output,target=/scan,readonly" \
    --mount "type=bind,source=$review/scan,target=/report" \
    "$GITLEAKS_IMAGE" dir /scan/reference.json --no-banner --no-color --redact \
    --ignore-gitleaks-allow --config /report/gitleaks-default.toml \
    --gitleaks-ignore-path /report/empty-gitleaksignore --report-format json \
    --report-path /report/gitleaks.json --exit-code 3 > "$review/gitleaks.log" 2>&1 || scan_status=$?
case "$scan_status" in
  0) ;;
  3) echo "Reference scanner reported findings; no output released."; exit 1 ;;
  124|137) echo "Reference scanner timed out or was killed; no output released."; exit 1 ;;
  125|126|127) echo "Reference scanner could not start; no output released."; exit 1 ;;
  *) echo "Reference scanner failed (exit $scan_status); no output released."; exit 1 ;;
esac
python3 - "$review" <<'PY'
import collections,hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); f=root/'a/output/reference.json'
if f.stat().st_size > 2*1024*1024: raise SystemExit('Reference capture exceeded review bound')
raw=f.read_bytes(); rows=json.loads(raw); findings=json.loads((root/'scan/gitleaks.json').read_text())
if not isinstance(findings,list) or findings: raise SystemExit('Unverified scan')
if not isinstance(rows,list) or len(rows)!=57: raise SystemExit('Reference count mismatch')
if not all(isinstance(r,dict) and set(r)=={'status','type','headers','body'} and isinstance(r['status'],int) and 100<=r['status']<=599 and isinstance(r['headers'],dict) for r in rows): raise SystemExit('Reference shape mismatch')
print(json.dumps({'review_only':True,'source_revision':'da18006207065ae154a26cef993ba8ee720e2dc3',
    'responses':len(rows),'status_counts':dict(collections.Counter(r['status'] for r in rows)),
    'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'repeat_equal':True,'gitleaks_findings':0,
    'raw_artifact_published':False,'provenance_review_required':True},sort_keys=True))
PY

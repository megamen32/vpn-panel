# Optional Windows release baseline (isolated CI prototype)

The normal Windows job still builds the exact earlier public ancestor from
source. No debug/candidate cache or fallback lookup key is used. Do not enrol
this prototype before a hosted run verifies genuine OIDC evidence on both
architectures. The ordinary full native assertions are not conditional on
baseline transport.

The isolated public `acceptance/windows-release-baseline` ref can build the
fixed older source on both GitHub-hosted Windows architectures. The same
pinned package step emits the stock release binaries, stock manifest, and a
build identity record inside a bounded archive. GitHub attests that archive.
It is an Actions artifact only, not a release or install request.

Before an owner-dispatched benchmark, independently review the exact producer
workflow commit and verify its run on the intended public repository/ref.
Only then the owner supplies the exact numeric run ID and producer SHA as
the optional `release_baseline_run` and `release_baseline_publisher` inputs
on a dispatch of **Bez native Windows** against that same public acceptance
ref (also supply the exact older `baseline_commit`). No persistent repo
variables are needed. Both the original and rerun actors must be the owner.
An empty input uses the cold path. Do not copy the candidate head or derive
the trusted pins from the downloaded archive or an automatically selected run.

Verification pins signer workflow/repository/digest, source ref/digest and
GitHub-hosted runner. The source certificate identifies the **producer**
checkout; the older source digest lives inside the signed archive and is
independently checked against the exact older candidate ancestor. The signed
record also must match locally derived release profile, architecture/target,
toolchain, image identity, build script and input hashes. Only then extract
the allowlisted runtime and validate its exact manifest and member hashes.

A missing pin, unavailable or invalid attestation, mismatching runner image,
schema or any content mismatch falls back to the existing isolated source
build. The reuse inputs expire with the dispatch. Compare same
candidate, baseline SHA and image on each architecture: cold baseline stage
and full workflow wall time, vs transfer + verification + native tests using
attested baseline. Inspect one cold run and one rejected-proof run as
controls. No claim of speedup or publishability before this evidence.

See [GitHub artifact attestation prerequisites](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
and [GitHub CLI verification constraints](https://cli.github.com/manual/gh_attestation_verify).

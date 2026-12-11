# Local line projection contract

This contract is the input for the next bounded downstream task. The local
Rust line state is authoritative for the selected line, its endpoint set,
strategy, health, generation and revision. HAOS and server-44 consume a
projection of that state.

The projection contains one primary line with `id`, `domains`, ordered
`candidateEndpoints`, `strategy`, `fallbackEndpoint`, `enabled`,
`selectedEndpoint`, `healthStatus`, `generation`, `revision`, and the last
confirmed local receipt. The projection is rejected when the selected endpoint
is absent from the candidate set, the generation goes backwards, or the
receipt does not confirm the same revision.

The projection has no `bez-ai-us`, `openai-us-route`, or `ai-route` entry. AI
domains are resolved through the primary line and its selected endpoint. The
downstream consumers may add transport-specific fields, but they must preserve
the primary line identity and generation in their readback.

Each apply carries the local receipt id and rollback snapshot. A downstream
consumer may stage a newer generation, but it becomes active only after its
selector readback confirms the requested endpoint. A failed apply restores the
previous receipt and reports the rollback readback independently.

HAOS and server-44 are projection targets only. This document does not change
their generators, services, DNS, AIVPN or live configuration.

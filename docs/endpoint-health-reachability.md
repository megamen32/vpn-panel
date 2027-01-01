# Endpoint reachability: home versus independent foreign probe

This is a read-only classification contract. It does not run a probe, change
DNS, change a router, or publish a client profile.

## Pure decision

"classify_reachability(home, foreign)" accepts true, false, or null for each
side:

- "works": the home client path carried traffic;
- "not_open_from_home": home failed, but the independent foreign probe worked;
- "broken": both probes ran and failed;
- "no_data": one or both probes did not produce a usable result.

The nine combinations are covered by tests/test_endpoint_health_classification.py.

## Current evidence

The coordinator's 31 December note names seven failed entries, not nine:

| Entry | Home probe | Foreign probe | Result |
|---|---:|---:|---|
| Germany direct | failed | works on another VPS | not open from home |
| Germany WS | failed | works on another VPS | not open from home |
| Germany XHTTP | failed | works on another VPS | not open from home |
| Germany gRPC | failed | works on another VPS | not open from home |
| Germany Hysteria2 | failed | works on another VPS | not open from home |
| Finland Hysteria2 | failed | works on another VPS | not open from home |
| US XHTTP H2 | home path exists, but route fails | not supplied | no data pending foreign probe |

Two additional entries needed to make the stated nine are not named in the
source note, so this report does not invent them.

## US XHTTP H2 configuration finding

The public configuration contains a concrete mismatch for the "us-xhttp-h2-443"
variant:

- the client generator uses port 443 and path /xhttp-h2-443;
- the VUSA Xray config has the direct "us-xhttp-h2" inbound on port 28443
  and path /xhttp-h2;
- no matching public inbound for port 443 plus /xhttp-h2-443 is present in
  the inspected configuration.

That is a ready repair direction for that variant: make the client and server
use the same proven listener/path, or remove the diagnostic variant. It was not
applied to live systems. If the reported row is the separate "us-xhttp-h2"
(28443) variant, this mismatch does not prove its failure; its independent
foreign probe and server logs are still required.

## Outside this contract

This does not prove TLS/Reality credentials, a real server-to-server route,
HAOS behavior, packet interception, or a production rollout. No address,
secret, live DNS, router, client, or branch was changed by this check.

# Transparent HTTP authorization connection repair

`repair-http-auth.py` owns a narrow migration of the existing VPS HTTP `:80`
authorization location. It does not deploy the TLS edge, nginx main configuration,
VPN transports, CPU limits, ACLs or credentials. The existing Smart Edge deploy
preserves this vhost. Run the migration only on the reviewed VUSA configuration;
an unexpected location, a concurrent write or a replay is refused.

The October15 US measurement found the home authorization backend itself fast
(1–3ms), but fresh remote TLS connections cost935–3177ms. Successful requests over
one reused connection cost184–281ms. The incident's1s connect deadline could reject
a legitimate cold client before authentication completed. An idle connection pool
and4s cold connection allowance reduce that penalty. Positive authorizations keep
the existing1day cache; denials and upstream errors keep2s. Access remains denied
when neither authorization path works.

Nginx1.18 resolves an upstream group's hostname at reload. The migration therefore
retains the original runtime-resolved DNS request as a fallback after pooled
502/504, including explicit fail-closed handling if that fallback also fails.
No DNS pin or new DNS updater is introduced. A future nginx reload refreshes the
pool's address; between reloads the fallback can serve a changed DNS destination.
A failure can incur two bounded4s connection attempts. Cache TTLs and the original
1s read/send deadlines remain unchanged.

The pool is limited to2idle sockets per existing worker,100requests/socket,
30s idle timeout. No new service, timer or recovery loop is installed.

## Review and apply

Publish the owned source first. Send the script to the target over SSH stdin:

```sh
ssh vusa python3 - < infra/smart-edge/repair-http-auth.py
ssh vusa python3 - --apply --expected-sha256 REVIEWED_INPUT_SHA < infra/smart-edge/repair-http-auth.py
```

The first command prints a redacted diff and input SHA. The second backs up the
full private vhost with mode0600, rechecks that SHA, validates nginx and performs
only an nginx reload. Validation/reload failure restores the old file if no other
operator has changed the candidate. No token is read from command arguments or
printed. Do not copy the private vhost into Git.

Rollback: restore the exact `.bak.keepalive.TIMESTAMP` file printed by the apply,
run `nginx -t`, then `nginx -s reload`. First verify there were no later foreign
edits; preserve those rather than overwriting them.

## Acceptance

An isolated loopback nginx must verify a positive authorization, an unauthorized
IP rejection, successful runtime-DNS fallback with its pooled socket unavailable,
and rejection when both paths are unavailable. It must remove its own process and
files. Use fresh cache keys for pooled timing rather than misreporting cache hits
as reused-connection measurements. Then check the real public consumer separately.

The finite canary budget on VUSA is one worker/64connections,192MiB address-space
ceiling per process,15s CPU soft/20s hard,150s wall,4MiB cache/16MiB temporary
allowance, one small origin process/thread and12serial requests. Fresh host memory
available549MiB, live nginx46.5MiB; no production budget change. Source validation:
fast syntax and focused nginx integration, expected60s/max600s including SSH setup.

Primary directive references: [nginx upstream keepalive](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive)
and [proxy connection settings](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version).


15October18:15UTC focused integration accepted: old1s gate falsely denied the
valid control2/3 times; new pool3/3 HTTP200,3896→667→192ms with unique cache
keys. Forced pooled-address failure: DNS fallback2/2 HTTP200. Both paths down:
2/2 HTTP403; unauthorized address:2/2 HTTP403. Owned nginx stopped and its files
removed. Earlier rejected canaries exposed and corrected cached-error key
collision and nginx recursive error handling before any production apply.
These receipts establish configuration behavior; a separate public consumer
check remains required after source publication and apply. US cold connection
outliers and path latency remain external limitations, not a claimed full cure.

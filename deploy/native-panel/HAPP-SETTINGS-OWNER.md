# Native local Happ settings (explicit scoped owner)

The optional native POST /api/admin/users/:id/happ/settings implements only the
local settings merge. It never calls the Happ provider and does not own status,
limit, HWID, push, create-install or external synchronization routes.

Startup requires the existing admin reader and an explicitly configured
--admin-happ-settings-pg-env NAME. The named database configuration must
refer to the same canonical Unix PostgreSQL database/socket as the admin
reader, with a different existing qualified role. No grants are created.
The startup guard is fail-closed: ordinary non-superuser/non-bypass role,
no role memberships or non-system schema creation, only accounts(id,role)
and happ_installs(account_id,happ_settings,updated_at) SELECT, only
happ_installs(happ_settings,updated_at) UPDATE, no other non-system relation
read/write/insert/delete/truncate/trigger privileges. This deliberately does
not admit the broader account writer, provider credentials, install code,
subscription token or password hash read. If a deployment lacks such an
approved role, leave the route unmounted; a synthetic test role is not a
production grant.

Admin session and same configured origin admission precede target SQL and
body processing. JSON and form inputs preserve legacy happ_* merge rules,
including only string true/false conversion and repeated-form arrays.
Unprefixed fields are ignored. Invalid bodies/prototype keys and non-user
targets are rejected. The scoped transaction reads the bound target's old
settings/revision and CAS-updates only those columns, preserving all other
install metadata. Stale observation is HTTP409 (refresh before retry);
uncertain COMMIT is HTTP503 (do not blindly replay). Exact successful legacy
redirect is HTTP302 /admin/users/:id.

Acceptance uses only disposable Unix PostgreSQL, synthetic accounts, and a
Node oracle extracted from the actual existing handler with fake local
repository boundaries. The installed route verifies denied-before-write,
overbroad role rejection, merge/redirect, other accounts and install metadata
unchanged, and a real blocked UPDATE stale CAS after an independent synthetic
transaction updates the row. No real account data, provider call or grant.
Production panel/Node ownership remains unchanged until coordinated cutover.

# Contributing to VPN Panel

Use Node.js 22+ and the locked dependencies. Run `npm ci`, `npm test`, and `npm run build` before submitting changes. Linux fixture tests require PowerShell (`BEZ_PWSH` can select its path).

The Rust workspace is in `rust/bez-autoheal`; run its formatting, clippy, and test checks using the pinned CI toolchain.

All checked-in configuration is illustrative. Keep real credentials, endpoint inventories, private keys, and operator topology outside this repository. `VPN_PANEL_INFRA_CONFIG` selects infrastructure configuration; `VPN_PANEL_SECURE_CONFIG` selects credentials. Changes must preserve configuration validation and work without either a private repository or access to an operator network.

Use a feature branch and a pull request. CI uses standard GitHub-hosted runners and has no production credentials. Infrastructure changes belong to the operator's deployment process.

## Old code has a date

Code that something newer replaces gets a mark in a comment beside it, 90 days ahead unless people still need it longer:

```
REMOVE_AFTER(YYYY-MM-DD): what to delete and what replaces it
```

From the day after, the check "No code past its date" is red on every pull request and in a weekly run on main. Delete the code, or move the date and say why in the pull request. The check does not block an urgent fix from being merged. `python3 scripts/check_remove_after.py` runs it locally. A mark is a plan, not a permission: before deleting, check that nobody uses the code any more.

## What must not be published

Real addresses, server names, router layout, open ports, the list of servers, account names, keys and passwords belong to the operator's private configuration. In `deploy/`, `infra/`, `scripts/` and `src/` write an example value instead: `example.com` stands for the owner's domain, `10.77.0.x` for the home network, `192.0.2.x` for servers. Use `example.org` where the real example site is meant. `scripts/render-operator.py` turns the example values into real ones for a deployment. The map of the public entry (`deploy/public-ingress/`, the three HAProxy files) is a small example here. The real map and files that serve one installation only live in that operator's private folder, which `--overlay` lays over the tree.

Before every push run the check. With the operator's private file it also finds real values that CI cannot know:

```sh
python3 scripts/check-public-safety.py --base origin/main --values /path/to/operator-values.json
```

A pushed branch is public even without a pull request, and removing a commit later does not take it back.

# Contributing to VPN Panel

Use Node.js 22+ and the locked dependencies. Run `npm ci`, `npm test`, and `npm run build` before submitting changes. Linux fixture tests require PowerShell (`BEZ_PWSH` can select its path).

The Rust workspace is in `rust/bez-autoheal`; run its formatting, clippy, and test checks using the pinned CI toolchain.

All checked-in configuration is illustrative. Keep real credentials, endpoint inventories, private keys, and operator topology outside this repository. `VPN_PANEL_INFRA_CONFIG` selects infrastructure configuration; `VPN_PANEL_SECURE_CONFIG` selects credentials. Changes must preserve configuration validation and work without either a private repository or access to an operator network.

Use a feature branch and a pull request. CI uses standard GitHub-hosted runners and has no production credentials. Infrastructure changes belong to the operator's deployment process.

## Требования владельца — в WISHES.md

Услышал требование владельца об этом проекте — в том же ходу допиши его в [WISHES.md](WISHES.md) и доведи коммит до основной ветки. Свои предложения пиши туда же, в отдельный раздел с именем автора. Репозиторий публичный: без секретов, адресов и личного. Roadmap строится из этого файла.

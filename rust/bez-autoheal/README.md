# bez-agent: единое Rust-ядро autoheal

Bootstrap workspace для объединения разрозненных реализаций autoheal:

- HAOS Smart Edge и route-health.sh;
- Go codex-route-health;
- Ubuntu auto-heal;
- Bez CLI;
- отдельный контур Черноголовки.

Workspace содержит рабочее Rust-ядро и адаптеры для поэтапной замены владельцев autoheal. Observe-only остаётся безопасным режимом для replay и shadow, а server-100 Xray selector уже подключается через его RoutingService API.

## Главный инвариант

Проверка кандидата не имеет права сама по себе менять активный маршрут. Рабочее подключение привязано к candidate + generation. Переключение разрешается только при подтверждённой деградации активного пути, после нескольких разнесённых успешных проверок нового кандидата, с cooldown, hysteresis, подтверждением selector-а и rollback.

## Состав

crates/bez-domain      чистая модель, reducer и политика, без I/O
crates/bez-probes      контракт проб и bounded планировщик проверок
crates/bez-runtime     Tokio-исполнитель эффектов и адаптеры
crates/bez-telemetry   bounded ring, batch и ограниченный spool
crates/bez-dispatch    one-shot JSON dispatcher для существующего scheduler-а
crates/bez-agent       демон и тонкий CLI-запуск
docs/                  архитектура, миграция и эксплуатационные правила

## Быстрый старт

При наличии Rust toolchain:

cargo test --workspace
cargo run -p bez-agent -- doctor
cargo run -p bez-agent -- status
cargo run -p bez-agent -- run --observe-only

Остановить демон можно Ctrl-C. `bez run --observe-only` выполняет реальные
bounded TCP/TLS/HTTP probes через локальные Xray SOCKS-входы. Карта входов
передаётся через `BEZ_SOCKS_ENDPOINTS`, а очищенная сеть через
`BEZ_NETWORK_FINGERPRINT`, `BEZ_NETWORK_INTERFACE` и `BEZ_NETWORK_KIND`.
Для active mode дополнительно задаются `BEZ_XRAY_BALANCER`, при необходимости
`BEZ_XRAY_BIN` и `BEZ_XRAY_API`. Rust вызывает `xray api bo`, затем читает
`xray api bi` и подтверждает фактически выбранный outbound. Reconnect повторяет
тот же подтверждённый commit. Перезапуск процесса остаётся за systemd и не
выполняется скрыто из autoheal.

Для canonical `vpn-panel` непрерывный `Runtime::run` подключается только
после выбора одного owner-а для конкретного маршрута. One-shot dispatcher
остаётся границей для существующего scheduler-а. На переходном этапе macOS
Bez Python сохраняет свой route owner, а server-100 Xray route может работать
через Rust adapter с двухфазным commit и rollback.

### Smart DNS listener policy boundary

`bez_core::policy::smart_dns::ListenerPolicy` is the shared admission and
matching boundary for future listener adapters, not a DNS resolver or a rollout.
An adapter assigns listener ownership separately from the rule scope. Omitted
scope defaults to `local`; only a client-owned standalone listener bound to
`127.0.0.1` or `::1` may opt in to `desktop`. Desktop matches the supervisor's
reviewed `externalDns` rows and sends unmatched names direct. It does not get
public edge behavior or credentials. The caller still owns policy approval,
exclusive listener binding, and answer/transport handling.

Desktop takes its policy only at startup: it cannot enable gateway sync,
consume live or restored gateway sync snapshots, or participate in policy-only
reloads (including desktop-to-desktop). Restart to use a new reviewed snapshot.
Existing listener wiring and deployments are unchanged.

# Интеграция с canonical vpn-panel-private

Этот Rust workspace не должен становиться вторым владельцем одного и того же
маршрута. В canonical репозитории уже есть рабочие контуры, которые нужно
сохранить на первом переходе:

| Зона | Текущий владелец | Роль Rust слоя |
|---|---|---|
| macOS Bez route switching, generation, cooldown, rollback | `src/macos-auto.ts` и сгенерированный Python runtime | observe-only decision diff, затем тонкий selector adapter |
| server-100 Xray service и renderer | `deploy/server-100/systemd/xray-autoheal-transports.service`, `scripts/render-autoheal-runtime.py` | health observation и receipts; selector adapter вызывает `xray api bo` и подтверждает `xray api bi` |
| периодический scheduler | `scripts/run-target-probe-scheduler.py` и systemd timer | one-shot dispatcher, без собственного cadence |
| реальные тесты | `vpn-testing/unified_runner.py`, `scripts/run-network-test.sh` | переиспользовать runner и его state/locks |
| telemetry API | `/api/telemetry/vpn-tests/events` | `TelemetrySink`, тот же schema и idempotency |
| fleet/catalog | `src/vps-registry.ts`, `deploy/vpn-fleet.json` | read-only candidate adapter |

## Первая точка подключения

На первом production этапе вызывается не `bez-runtime::run`, а короткий
dispatcher на один scheduler tick. Он получает уже выбранный target и network
context, формирует bounded probe plan и передаёт каждый запуск в существующий
`unified_runner.py`. JSON state и file lock остаются прежними. После завершения
dispatcher отправляет нормализованные результаты в существующий endpoint.

Это сохраняет текущие интервалы: LAN проверки около 60 минут, внешний Mac около
15 минут, Android 4G около 24 часов. Постоянный Rust loop с тиком в несколько
секунд на сервере создал бы второй cadence и лишний расход памяти.

## Безопасная граница действий

Rust reducer сначала работает в observe-only. Он не пишет Xray config, не
перезапускает systemd unit и не переключает macOS route. В telemetry попадает
decision diff с candidate, generation, network fingerprint и причиной.

После replay и shadow подключается `SelectorAdapter`, который вызывает уже
существующий Xray RoutingService API. Смена считается успешной только после
подтверждения `bi` и application-level probe. Ошибка prepare/commit ведёт к
rollback, а ошибка reconnect/restart остаётся событием telemetry и не убивает
event loop.

## Сети и память

NetworkIdentityAdapter передаёт только заранее очищенный fingerprint. Для
сравнения wired и 4G dimensions должны оставаться раздельными:

- `wire-external` или `wired` для проводного внешнего пути;
- `external-mobile` или `cellular4g` для 4G;
- отдельные labels для Wi-Fi, host и client.

В Rust слое ограничены semaphore probe fan-out, ring telemetry и disk spool.
Открытые body probe не буферизуются целиком. Для первого sidecar target следует
держать RSS budget порядка 32-64 MiB и проверять его на реальном LaunchAgent или
systemd unit, а не только на локальном replay.

## Rollout

1. Replay старых state и журналов, включая TLS reset, upload reset и stale generation.
2. Observe-only рядом с текущим scheduler и decision diff.
3. Один target на server-100 через существующий runner.
4. Один selector adapter на тестовом маршруте.
5. Только после стабильного telemetry и rollback отключать старый dispatcher.

Пока эти шаги не пройдены, ветка не добавляет systemd unit и не меняет
существующий route owner.

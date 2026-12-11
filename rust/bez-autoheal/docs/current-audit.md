# Аудит текущих кусков

Основание: приложенный транскрипт, публичное зеркало vpn-panel-public и результаты отдельного live-аудита доступного checkout. Исходники перечисленных реализаций не копируются в этот workspace автоматически.

## Что сейчас сильнее всего

По доступному описанию и аудиту macOS Bez autoheal содержит наиболее полезный для миграции safety-паттерн:

- проверка активного маршрута;
- cooldown;
- параллельная проверка ограниченного числа резервов;
- порог улучшения latency;
- транзакционное применение endpoint;
- post-apply проверка;
- rollback;
- bounded log.

Документация и текущий embedded implementation расходятся по интервалу и cooldown. Поэтому значения 20 секунд, три ошибки и две минуты нельзя зашивать в Rust без сравнения с живой версией.

Это хороший шаблон handover, но не общее ядро. В Auto/leastPing режимах выбор может уже принадлежать Xray, а manual endpoint и Codex/HAOS используют другие контуры.

## Что нужно убрать из разрозненных реализаций

Канонические точки, которые должны стать владельцами адаптеров:

- macOS embedded watchdog: src/macos-installer.ts и docs/17-macos-bez.md;
- server-44 restart-only: deploy/server-44/codex-proxy-autoheal/;
- HAOS selector: deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/route-health.sh;
- application probe: smartedge/cmd/route-probe/main.go;
- внешние measurements: scripts/auto-endpoint-check.sh и scripts/run-target-probe-scheduler.py.

### HAOS

Сохранить:

- параллельные lane probes;
- EWMA;
- отдельные application-level проверки;
- selector API как адаптер.

Убрать:

- самостоятельную recovery policy в shell;
- проверки, которые меняют parent selector;
- смешивание probe failure с реальным disconnect;
- переключение без active generation и receipt.

### Go codex-route-health

Сохранить:

- upload probe;
- ожидаемый unauthenticated ответ;
- отдельные labels active и canary.

Перенести:

- в ProbeExecutor;
- с потоковым телом 16 KiB;
- без отдельного долгоживущего процесса;
- с тем же TelemetryEvent, что TCP/TLS/HTTP/MTProto.

### Ubuntu auto-heal

Сохранить:

- простой restart как последнюю ступень.

Ограничить:

- restart не должен быть первым recovery;
- PID не является доказательством восстановления;
- после restart обязателен application-level probe;
- restart budget и cooldown должны быть общими.

### Без CLI

Сохранить:

- cooldown, rollback и ограниченное число временных проверок;
- наблюдаемость active path.

Переделать:

- вынести decision policy в bez-domain;
- не запускать второй heal loop;
- thin CLI должен говорить с одним bez-agent через Unix socket.

### Сетка внешних измерений

Сохранить:

- независимые cadence для target-ов;
- durable spool по run UUID;
- network/client/engine dimensions;
- null для отсутствующего score.

Вписать в общий telemetry sink, но не давать внешнему бенчмарку права переключать live route.

## Вердикт по «лучший autoheal»

Нельзя выбирать реализацию по названию. Для пользовательского активного соединения macOS Bez сейчас даёт наиболее зрелый safety-паттерн. Для application-level проверки Codex сильнее HAOS/Go. Для restart-only Ubuntu проще, но слабее. Ни один кусок не является общим autoheal для всех сетей.

Новый Rust core должен объединить:

1. safety handover и rollback из Bez;
2. Codex upload и protocol probes из HAOS/Go;
3. bounded restart ladder из Ubuntu;
4. network/client telemetry и durable spool из общего VPN testing контура.

## Критические различия сетей

Wired и 4G нельзя сравнивать одним score. В индекс должны входить network fingerprint, interface class, MTU, IPv4/IPv6 и egress/gateway hash. Daily mobile measurement остаётся независимым наблюдением и не становится routing authority автоматически.


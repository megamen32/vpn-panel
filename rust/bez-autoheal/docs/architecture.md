# Архитектура bez-agent

## 1. Что объединяем

Сейчас autoheal распилен по нескольким контурам:

| Контур | Сильная сторона | Что нельзя переносить как есть |
|---|---|---|
| HAOS Smart Edge | параллельные LAN-проверки, EWMA, selector | проверка дочерних кандидатов может шуметь рядом с активным потоком; родительский selector нельзя менять probe-ами |
| Go codex-route-health | application-level upload probe | отдельный процесс и отдельный формат состояния |
| Ubuntu auto-heal | простой restart-only recovery | restart не выбирает кандидата и может прервать пользовательский поток |
| Bez CLI | безопасный ручной/autoheal-паттерн с cooldown и rollback | логика встроена в клиент и не является общим ядром |
| Черноголовка | собственный сетевой контур | результаты нельзя смешивать с другими сетями |

Единицей унификации должен быть не «лучший скрипт», а контракт:

candidate -> probe -> verdict -> lease -> selector handover -> receipt -> telemetry.

## 2. Control plane и data plane

    +----------------------------+
    | active-path supervisor     |
    | EOF/reset/TLS correlation  |
    +-------------+--------------+
                  |
                  v
    +-----------+-----------+       +----------------+
    | pure domain reducer   | ----> | effect runner  |
    | State + Command       |       | selector/retry |
    | -> State + Effects    |       +----------------+
    +-----------+-----------+
                ^
                |
    +-----------+-------------+
    | background scout        |
    | bounded parallel probes |
    +-------------------------+

### Data plane

Data plane держит активный маршрут и знает, какие открытые потоки принадлежат какой паре candidate + generation. Он должен реагировать быстро и иметь приоритет над фоновыми проверками.

Переезд открытого TCP/HTTP-потока на другой outbound невозможен. Поэтому selector capability описывается явно:

- NewConnectionsOnly: изменение влияет только на новые соединения;
- ConnectionPinning: уже открытые соединения не меняют владельца;
- AtomicAck: selector подтверждает применённое состояние.

Если адаптер не поддерживает pinning, при наличии активных потоков глобальный switch блокируется. Альтернативой являются отдельные inbounds/route leases, где новые потоки получают новый кандидат, а старые продолжают жить на старом lease.

### Control plane

Control plane запускает периодические проверки кандидатов через один Tokio runtime и bounded semaphore. На каждого кандидата нет постоянного процесса и нет бесконечной очереди.

Проверка active path выделена в отдельный быстрый слот. Фоновый scout не может занять этот слот: active probes имеют собственный in-flight guard и идут по текущему generation. Кандидаты проверяются отдельным coalesced раундом, максимум один раунд одновременно.

Проверки не меняют parent selector. Результат probe является только входом reducer-а. Один сбой синтетической проверки не равен разрыву пользовательского потока.

## 3. Чистая модель

В bez-domain нет сети, файлов и Tokio:

    reduce(State, Command, Policy) -> Transition {
        state: State,
        effects: Vec<Effect>
    }

Команды:

- ObserveNetwork;
- ProbeResult;
- Stream;
- Tick;
- SelectorAck;
- ManualSwitch.

Эффекты:

- ScheduleProbeRound;
- PrepareSelector;
- CommitSelector;
- RollbackSelector;
- ReconnectActive;
- RestartAdapter;
- Telemetry.

Эта граница позволяет детерминированно воспроизводить инциденты из event log и проверять инварианты без VPN.

## 4. Политика выбора

Кандидат становится eligible только после:

1. двух успешных разнесённых раундов;
2. прохождения требуемого набора probe kinds;
3. проверки в текущем network fingerprint.

Одна успешная проверка не должна выталкивать стабильный активный маршрут. Switch требует:

- фактической деградации active path либо истечения lease;
- hysteresis по score;
- minimum dwell;
- cooldown;
- budget на число switch-ей в окне;
- отсутствия неподдерживаемых активных streams;
- нового generation;
- prepare/ack и rollback.

Старые результаты от generation, которая уже устарела, не могут применить решение к новому lease.

## 5. Сети

Score и eligibility не глобальные. Они индексируются минимум по:

- network_kind: wired, wifi, cellular4g, cellular5g, unknown;
- интерфейсу;
- fingerprint egress/gateway;
- MTU и IPv4/IPv6.

Смена fingerprint сбрасывает confidence, но не удаляет каталог кандидатов. Это позволяет отдельно увидеть, что wired стабилен, а 4G даёт TLS reset, MTU-проблемы или повышенный loss.

Сырые SSID, IP и carrier identifiers в телеметрию не отправляются. NetworkIdentityAdapter обязан передавать уже sanitised fingerprint: стабильный hash с ограниченной cardinality.

## 6. Codex upload probe

Это application-level probe, а не обычный GET:

- тело отправляется потоково чанками по 16 KiB;
- общий размер ограничен;
- credentials, cookies и пользовательские данные не используются;
- транспортный upload должен завершиться;
- ожидаемый unauthenticated статус, например 401, считается успехом;
- таймаут, reset и TLS handshake failure получают отдельный ErrorClass.

Это позволяет отличить «GET проходит» от зависания именно upload-потока. Probe не считается пользовательским disconnect.

## 7. Телеметрия

События пишутся в bounded ring, затем отправляются пакетами:

- кольцо в RAM: 2 000 событий;
- batch: до 100 событий или периодический flush;
- capped JSONL spool при недоступном сервере;
- idempotency key: agent_id + sequence;
- payload без body probe и секретов.

Минимальный набор измерений:

- latency, jitter, timeout и loss;
- TCP/TLS/HTTP/upload result;
- active stream disconnect;
- selector switch, downtime и reason;
- candidate score и eligibility;
- network fingerprint и интерфейс.

Это даст сравнение wired против 4G на одном сервере, а не усреднённую «доступность VPN».

## 8. Recovery ladder

Recovery должен идти от дешёвого к дорогому:

1. повторить операцию в том же lease;
2. переоткрыть только активное соединение;
3. применить уже подтверждённый резервный candidate;
4. обновить локальный selector;
5. перезапустить adapter;
6. перезапустить сервис только если budget разрешает и нет безопасного active stream.

Каждая ступень выдаёт receipt. Нельзя считать systemd restart успешным только потому, что процесс имеет PID: после действия нужен тот же application-level probe.

## 9. Переход без риска

1. observe-only: новый core параллельно получает те же события и пишет decision diff, но не меняет маршрут;
2. одинаковый replay/chaos набор для HAOS, Ubuntu, Bez CLI и core;
3. включить только Codex upload probe;
4. подключить selector adapter для одного стенда;
5. включить active-path supervisor;
6. перенести Ubuntu и Черноголовку;
7. удалить старые циклы после периода стабильности.

Критерии перехода:

- no false switch на одном probe failure;
- stale generation не меняет активный lease;
- selector ack failure всегда приводит к rollback;
- downtime active stream не хуже текущего;
- RSS и telemetry queue остаются в заданных пределах;
- wired и 4G не смешиваются в score.


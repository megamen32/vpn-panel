# План миграции

## Этап 0: зафиксировать контракты

Перед подключением live adapters нужно получить из реальных репозиториев:

- текущие state-файлы и их владельцев;
- selector API HAOS/Clash/sing-box;
- systemd/container units;
- точные network identity источники;
- URL и формат telemetry endpoint.

Никакой код не должен угадывать канонический репозиторий.

## Этап 1: replay

Собрать golden fixtures из старых журналов:

- успешный wired round;
- 4G с повышенной задержкой;
- TLS handshake failure;
- Codex upload reset;
- Connection refused;
- активный поток умер во время смены selector-а;
- selector ack failure;
- stale probe result после нового generation.

Сравнивать не только выбранный candidate, но и:

- время обнаружения;
- время восстановления;
- downtime;
- количество ненужных switch-ей;
- RSS;
- полноту телеметрии.

## Этап 2: adapters

Каждый адаптер реализует один контракт:

    SelectorAdapter: prepare / commit / rollback
    ProbeExecutor: execute(ProbeRequest)
    SupervisorAdapter: reconnect / restart
    NetworkIdentity: current_context
    TelemetrySink: send(batch)

Адаптеры не имеют своей recovery policy и не запускают собственный бесконечный heal loop.

## Этап 3: shadow

На HAOS запустить один bez-agent рядом со старым кодом. Старый selector остаётся authority. Новый agent:

- читает тот же active path;
- запускает probes с отдельными inbound-ами;
- пишет decision diff;
- не переключает parent selector.

Особое внимание: probes должны быть отделены от пользовательского route и иметь собственные labels.

## Этап 4: promotion

После подтверждения replay и live shadow:

1. разрешить только PrepareSelector и ждать ack;
2. включить commit для одного маршрута;
3. включить active stream correlation;
4. затем перевести остальные узлы;
5. остановить старые heal loops.

Каждый шаг должен иметь rollback через прежний адаптер.

## Неизменяемые инварианты

- probe failure не является stream disconnect;
- новый candidate не меняет active path без decision reducer-а;
- открытый stream имеет candidate и generation;
- устаревший generation не может применить ack;
- active path имеет приоритет над background scout;
- restart не считается heal без post-restart application probe;
- telemetry не может заблокировать healing loop.

## Что уже есть в bootstrap, а что остаётся adapter work

Уже реализовано в каркасе: чистый reducer, round/generation guard, active probe slot, coalesced background round, двухфазный selector ack/commit/rollback, bounded telemetry и requeue при ошибке sink.

Остаётся подключить Unix socket для тонкого CLI, Clash/sing-box/HAOS selector
adapters, ephemeral probe lanes, receipts для reconnect/restart и recovery
ladder. Network identity и bounded TCP/TLS/HTTP probes уже работают через
явные environment inputs. До подключения selector adapter команда остаётся
observe-only и не меняет живой маршрут.


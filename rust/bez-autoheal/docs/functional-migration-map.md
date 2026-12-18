# Карта функциональной миграции Bez CLI на Rust

Статус карты — рабочий план миграции. Она описывает оставшиеся участки старого TypeScript/Python-контура и уникальные Rust-файлы, в которые можно писать параллельно.

Сейчас это карта работ, а не утверждение, что миграция завершена. Первые Rust-модули для hosts и Smart DNS уже существуют. Старые владельцы поведения нельзя удалять до подключения соответствующего Rust-модуля к рабочему entrypoint.

## Цель

Перенести бизнес-логику Bez CLI в Rust в функциональном стиле.

- Чистые функции получают типизированное состояние и возвращают новое состояние, решения или план эффектов.
- Побочные эффекты выполняются только в явно выделенных адаптерах.
- Планирование, reducer-ы, policy и view model не вызывают shell, сеть, файловую систему или системные API.
- Системные адаптеры возвращают типизированный результат. Они не принимают бизнес-решения.
- Интеграция модулей, изменение `Cargo.toml`, `Cargo.lock`, entrypoint-ов, CI и deployment выполняются отдельным последовательным интегратором.

## Правила параллельной работы

Каждый исполнитель получает одну строку карты и работает только в назначенном Rust-файле.

1. Старые TypeScript и Python источники читаются read-only. Несколько исполнителей могут читать один источник.
2. Каждый исполнитель пишет только в один назначенный Rust-файл из таблицы.
3. Исполнитель не меняет чужие Rust-файлы, `mod.rs`, `main.rs`, `Cargo.toml`, `Cargo.lock`, CI, deployment и старые source-файлы.
4. Если для типа не хватает общей структуры, исполнитель описывает требование в результате работы. Он не добавляет тип в чужой файл.
5. В Rust-файле не должно быть скрытого запуска процессов, изменения маршрутов, записи конфигурации или сетевых запросов, если это не файл адаптера.
6. Имена и границы модулей фиксируются этой картой. Пересечение назначения считается конфликтом и разбирается интегратором.
7. До отдельной команды на интеграцию не запускать проверки, установки и миграцию live-владельцев.

## Пакеты миграции

Пакеты P02 и P03 уже имеют частичную Rust-реализацию в назначенных файлах. Эти два файла нельзя отдавать новому исполнителю на механическую перезапись. Их можно назначить отдельному владельцу для read-only сверки старого поведения и последующего дополнения через интегратора.

| ID | Читать read-only | Единственный Rust-файл назначения | Содержимое результата |
|---|---|---|---|
| P01 | `src/routing-rules.ts`, `src/client-routing-policy.ts`, `src/openai-lan-policy.ts` | `rust/bez-autoheal/crates/bez-platform/src/policy/routing.rs` | Чистые правила выбора маршрута, приоритеты, исключения и область действия policy |
| P02 | `src/smart-dns-policy.ts`, `src/smart-dns-modes.ts` | `rust/bez-autoheal/crates/bez-platform/src/policy/smart_dns.rs` | Режимы Smart DNS, exact/suffix semantics и план DNS-маршрута |
| P03 | hosts-блоки из `src/macos-installer.ts` | `rust/bez-autoheal/crates/bez-platform/src/policy/hosts.rs` | Канонический список доменов и чистый hosts-план |
| P04 | `src/vps-registry.ts`, `src/active-tunnels.ts` | `rust/bez-autoheal/crates/bez-platform/src/model/endpoints.rs` | Типизированные endpoint-ы, роли relay/exit, доступность и метаданные |
| P05 | `src/secure-config.ts`, `src/macos-token.ts`, `src/client-token.ts` | `rust/bez-autoheal/crates/bez-platform/src/model/config.rs` | Безопасная модель конфигурации, ссылки на секреты и валидация токенов |
| P06 | `src/macos-route-history.ts`, `src/macos-network-services.ts` | `rust/bez-autoheal/crates/bez-platform/src/model/network.rs` | Снимок сетевого состояния, сервисы, интерфейсы и route facts |
| P07 | `src/macos-route-history.ts`, `src/macos-history-ui.ts` | `rust/bez-autoheal/crates/bez-platform/src/model/history.rs` | Записи переходов, поколения, причины и результат восстановления |
| P08 | `src/macos-connection-diagnostics.ts` | `rust/bez-autoheal/crates/bez-platform/src/diagnostics/connection.rs` | Чистый diagnostic report и классификация ошибок соединения |
| P09 | `src/macos-auto.ts`, существующий `bez-probes` | `rust/bez-autoheal/crates/bez-probes/src/macos_plan.rs` | Ограниченный детерминированный план probe-ов без выполнения сети |
| P10 | Методы `round`, `confirm_route`, `restore_promotion`, `recover_failed_routes` из `src/macos-auto.ts` | `rust/bez-autoheal/crates/bez-domain/src/macos_reducer.rs` | Reducer переходов autoheal, stale generation, cooldown, rollback и reconnect intent |
| P11 | `src/macos-auto.ts`, `src/macos-native-xray.ts`, `src/xray-configs.ts` | `rust/bez-autoheal/crates/bez-runtime/src/macos_selector.rs` | Чистый план выбора Xray outbound и двухфазные prepare/commit действия |
| P12 | `src/macos-native-xray.ts` | `rust/bez-autoheal/crates/bez-platform/src/adapters/macos_xray.rs` | Адаптер Xray API, применяющий заранее подготовленный план |
| P13 | `src/macos-network-services.ts` | `rust/bez-autoheal/crates/bez-platform/src/adapters/macos_network.rs` | Адаптер чтения и применения macOS network services |
| P14 | `src/macos-smart-dns.ts` | `rust/bez-autoheal/crates/bez-platform/src/adapters/macos_smart_dns.rs` | Адаптер применения Smart DNS и durable restore |
| P15 | `src/macos-privileges.ts`, `src/macos-install-grant.ts` | `rust/bez-autoheal/crates/bez-platform/src/adapters/macos_privileges.rs` | Проверка и установка системных привилегий с идемпотентным результатом |
| P16 | `src/macos-exit-country.ts`, `src/bez-recommended-policy.ts` | `rust/bez-autoheal/crates/bez-platform/src/policy/exit_country.rs` | Политика exit country и безопасный выбор разрешённых exits |
| P17 | `src/macos-site-rules.ts` | `rust/bez-autoheal/crates/bez-platform/src/policy/site_rules.rs` | Правила сайтов, доменные области и назначение режима |
| P18 | `src/active-tunnels.ts`, `src/network-map.ts` | `rust/bez-autoheal/crates/bez-platform/src/model/tunnels.rs` | Модель активных туннелей, relay path и фактического подключения |
| P19 | `src/macos-api.ts`, связанные handlers в `src/server.ts` | `rust/bez-autoheal/crates/bez-platform/src/protocol/api.rs` | Типизированные команды, ответы, ошибки и wire protocol |
| P20 | UI view model из `src/macos-installer.ts`, `src/macos-groups-ui.ts`, `src/macos-history-ui.ts`, `src/macos-site-rules.ts` | `rust/bez-autoheal/crates/bez-platform/src/ui/dashboard.rs` | Данные экранов, графиков, диаграмм и статусов без HTML/server I/O |
| P21 | Embedded `macosBezWebUiPython` в `src/macos-installer.ts` | `rust/bez-autoheal/crates/bez-agent/src/web.rs` | Rust web surface, маршрутизация запросов и рендеринг через Rust view model |
| P22 | CLI dispatch в `src/macos-installer.ts` | `rust/bez-autoheal/crates/bez-agent/src/commands.rs` | Разбор команд, преобразование в typed command и форматирование результата |
| P23 | Tray/menu model в `src/macos-installer.ts` и установленные Swift tray sources | `rust/bez-autoheal/crates/bez-platform/src/ui/tray.rs` | Ясный статус подключения, скорость, активный path, режимы VPN/Smart DNS и действия меню |
| P24 | Persistence/update receipts из `src/macos-installer.ts`, `src/macos-route-history.ts`, `src/macos-smart-dns.ts` | `rust/bez-autoheal/crates/bez-platform/src/persistence.rs` | Форматы состояния, journal, receipts, atomic update и восстановление после сбоя |
| P25 | `src/windows-installer.ts` | `rust/bez-autoheal/crates/bez-platform/src/adapters/windows.rs` | Windows-specific adapter boundary с теми же typed plans и результатами |

## Что должен вернуть каждый исполнитель

Для назначенного Rust-файла исполнитель передаёт интегратору:

- список прочитанных функций и их фактическое поведение;
- Rust-типы и чистые функции, которые составляют новый модуль;
- таблицу старых входов и новых typed inputs;
- список требуемых соседних типов без правки чужих файлов;
- список сохранённых контрактов и намеренных изменений;
- перечень старых owners, которые можно удалить после подключения модуля.

Секреты, реальные токены, пароли и содержимое credential-файлов в результат не включаются.

## Последовательная интеграция

После завершения всех независимых пакетов один интегратор выполняет подключение по порядку.

1. Добавляет `mod.rs`, re-export-ы и общие типы.
2. Обновляет workspace dependencies и lockfile.
3. Подключает `commands.rs` к `bez-agent`.
4. Подключает Rust web surface и dashboard view model.
5. Подключает domain reducer, probe plan и runtime adapters.
6. Переводит hosts и Smart DNS на Rust entrypoint.
7. Переводит tray, diagnostics, route history и persistence.
8. Переводит Xray, network service и privilege adapters.
9. Удаляет старого TypeScript/Python owner по одному entrypoint за раз, после подтверждения эквивалентного Rust-пути.
10. Только после этого запускает адресные проверки, штатный CI, установку и реальный пользовательский canary.

До этого момента существующий TypeScript/Python-контур считается действующим владельцем незавершённых функций. Его удаление раньше подключения Rust создаст потерю поведения.

## Проекция состояния панели

Rust HTTP-контур использует `bez_platform::ui::desktop_status::legacy_status_view`
для `GET /api/status` и status-поля ответов старого UI. Снимок, настройки
и факт наличия системного прокси передаются явно. Подписи групп, измерения и
выбранные маршруты вычисляются без доступа к диску, системным командам или сети.
Публичный JSON-контракт сохранён; выбранный профиль не выдаётся за проверенный
активный маршрут. Статус VPN и история по-прежнему собираются внешним адаптером.

Это общий Rust-модуль для следующих адаптеров, а не миграция центральной панели:
сервис Fastify (`src/server.ts`) пока не переключён на Rust. Подключать общую
проекцию на сервере следует после появления эквивалентного входного снимка
и отдельной проверки серверного HTTP-контракта.

### Статус автоматических маршрутов

`bez_platform::ui::geo_auto_status` принимает существующий JSON-контракт
контроллера и явное время наблюдения. Модуль проверяет форму и полноту групп,
не передаёт внутренние идентификаторы кандидатов, различает неизвестную
свежесть и устаревшие данные и возвращает порядок строк для показа. Этот
порядок не назначает маршрут: фактический выбор приходит от контроллера.
Фикстура `tests/fixtures/geo-auto-parity.json` прогоняется в Rust и TypeScript.
Fastify по-прежнему использует текущий TypeScript-адаптер; сетевое получение,
сообщения об ошибках и форматирование дат перенесены не были.

## Интегрированный CLI и tray

P22 и P23 подключены к установленному entrypoint. Пакетный `bez` сначала
разбирает команду Rust-ом, сохраняет Rust-owned local state для прямого запуска
и передаёт системный эффект в явный native adapter только через
`BEZ_RUST_ADAPTER=1`. Пакетный `bez-tray` собирается из
`crates/bez-agent/src/bin/bez-tray.rs` и запускает только typed Rust CLI
команды. Swift tray source больше не является владельцем меню.

## Границы функционального стиля

В policy, model, reducer, protocol и UI view model запрещены прямые вызовы `std::process::Command`, файловой системы, сети, системного DNS и macOS API. Эти операции принадлежат только adapter-модулям. Adapter получает готовый план и возвращает результат применения. Решение о том, что именно применять, принимается чистым кодом до вызова adapter.

В Rust-модулях не должно быть глобального изменяемого состояния. Состояние передаётся явно, а новый snapshot возвращается из функции. Ошибки являются типами результата. Время, случайность и чтение окружения передаются через входные значения или узкие runtime boundaries.

## Active shared autoheal policy owners

See [shared-autoheal-owners.md](shared-autoheal-owners.md) for active decision/effect boundaries, retained inactive recovery assets, and exact-source deployment admission.

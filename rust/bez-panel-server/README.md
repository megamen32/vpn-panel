# Серверная панель BezVPN на Rust

Сборка для службы: `cargo build --locked --release --features subscription-pg-sqlx`.
На сервере собирать не нужно: проверенная программа лежит в публичном репозитории,
задание `panel` прогона `rust-autoheal`, архив `bez-panel-server-linux-x64`
(хранится 14 дней, SHA-256 архива называет GitHub).
Задайте `BEZ_PANEL_DATABASE_URL` в закрытом `/etc/vpn-panel/panel-db.env`.
Используйте основную базу панели и обновляйте файл при смене подключения.
Вход и выход используют существующие таблицы accounts и sessions.
Проверка на отдельной БД: `pg_virtualenv python3 tests/session_http.py target/release/bez-panel-server`.

Для обновлений задайте `BEZ_NATIVE_RUNTIMES_DIR` и действующий `MACOS_CONFIG_TOKEN`
в закрытом `/etc/vpn-panel/runtime.env`. При ротации обновляйте окружение службы.
Проверка: `pg_virtualenv python3 tests/runtime_http.py target/release/bez-panel-server`.

Для записи результатов проверок через `/api/admin/endpoint-health` синхронизируйте
`VPN_PANEL_HEALTH_API_KEY` в закрытом `/etc/vpn-panel/health.env` с отправителем.
Чтение доступно только администратору. Запись пакета выполняется в одной транзакции.

`VPN_PANEL_FULL_ACCESS_LOGINS` перечисляет через запятую учётные записи, которым
доступны все серверы. Их подпиской пользуются проверки по расписанию, проверка с Mac
берёт первую. Значение нужно и службе панели, и `.env` для скриптов. Без него
ручная раздача рабочих серверов не делает исключений, а проверки не запускаются.

`VPN_PANEL_DEFAULT_AUTHOR` задаёт ID человека, на чьи правила сайтов подписаны все,
кто сам ни на кого не подписался и не отписывался. Собственные правила каждого
главнее, отписаться можно в клиенте. Без значения никто ни на кого не подписан.

Smart DNS: для отдельного LAN-адреса перенесите `VPN_PANEL_INTERNAL_SYNC_HOST`
и `VPN_PANEL_INTERNAL_SYNC_PORT` в `/etc/vpn-panel/dns-sync.env`.
На этом адресе доступна только `/api/internal/smart-dns/clients`, требуется ключ
проверок. Локальный шлюз использует порт 30139. С `?author=ID` общие правила
дополняются правилами человека, который ими делится: дома его выбор главнее.

Сервер со своим Smart DNS берёт правила этого человека командой от root:
`bez-panel-server follow-author ID` показывает, какие имена пойдут другим путём,
с `--apply` включает, `follow-author off --apply` возвращает общие правила.
В `/opt/smart-dns/config.json` меняются `sync.url` и сами правила, без
перезапуска. Если Smart DNS не подтвердил новые правила за 20 секунд, возвращаются
прежний адрес и правила, которые действовали. Выкладка Smart DNS выбор сохраняет.
Правила действуют для программ, которые спрашивают этот Smart DNS. Контейнеры,
которые спрашивают роутер, получают правила роутера.

Управление пользователями проверяется с синтетическими данными на схеме
панели: `pg_virtualenv python3 tests/accounts_http.py target/release/bez-panel-server`.
Запускайте сценарии `pg_virtualenv` последовательно: параллельные кластеры
могут выбрать один и тот же свободный порт.

Для истории замеров задайте `BEZ_TEST_RESULTS_ROOT` в `/etc/vpn-panel/health.env`:
абсолютный каталог, содержащий `bench-results` и `vpn-testing/results`.
Доступ к файлам имеет только администратор. Для загрузки событий используйте
`/api/telemetry/vpn-tests/events` с ключом проверок или ключом macOS.

Публичные пакеты: `GET/HEAD /install/bez-package/:platform`. Для включения
задайте вместе `BEZ_DESKTOP_INSTALLERS_DIR` и `BEZ_CLIENT_VERSION` в
`/etc/vpn-panel/desktop-downloads.env` для `deploy/bez-panel-server.service`.
Публикуйте версии в отдельных неизменяемых каталогах. При смене версии
проверьте четыре файла и их квитанции до перезапуска службы. Путь к файлу
выбирается по списку платформ. Перед выдачей проверяются размер и SHA-256.
Персональные установщики и активация обслуживаются отдельно.

Ссылки для подключения (`/join/:code`, `/api/user/invite/:account`) появляются
в кабинете с `BEZ_CLIENT_VERSION` 1.5.0. Таблицу `bez_invites` создаёт `src/startup.sql`.
Ссылка может нести настройки: режим, страну выхода и ID автора правил для сайтов.
Они лежат в `bez_invites.settings`, в самой ссылке их нет, а страница ссылки
называет их до установки. Что из них берёт компьютер, решает общий для панели и
всех клиентов `policy/ready_settings.rs`: режим и страна достаются только новому
компьютеру, чужая подписка не вытесняет прежнюю.
«Войти через сайт» в клиенте открывает `/connect`: человек входит на сайте, и
страница отдаёт клиенту на том же компьютере такую же ссылку. В nginx адрес
`/connect` ведёт сюда же, вместе с `/join/`.

Это отдельный процесс, не десктопный `bez serve`. По умолчанию ничего не
запускается. Для проверки передайте каталог тестовых ресурсов, порт и внешний
базовый URL как аргументы запуска; процесс слушает только IPv4 loopback (порт 0
выбирает свободный порт).

Порядок серверов, группы сайтов и приветствия служба собирает из
`VPN_PANEL_INFRA_CONFIG`, `config/client-groups.json` и `config/greetings.json`.

## Native contract checks

From this crate, run `cargo test --locked --features subscription-pg-sqlx --tests`
and `bash tests/runtime_matrix.sh`. Use the SQLx feature for the server binary.
The matrix runs each Python HTTP suite in a fresh PostgreSQL 18 cluster, then
runs the router HTTP test with fake SSH. It needs Bash, Python 3, curl, PostgreSQL
18 server and client tools, `pg_config` for 18, and Debian's `pg_virtualenv`.
Keep the repository configuration and test assets available. No Node installation,
server source from the retired backend, live credentials or shared database is required.

`tests/routes.txt` records the 144 public method/path pairs. The private listener
must reject unrelated routes and require a bearer key for SmartDNS sync.
`tests/http_fixture.py` loads native startup and endpoint audit SQL; accounts
and deployment also load `src/telemetry_migration.sql`. Session tests cover
invalid credentials, cookie attributes and logout. Account tests verify writes,
revocation and subscription formats. See [the matrix](tests/runtime_matrix.md).

Synthetic expectations are independent of the server under test. `page-contract.json`
records SHA-256 of the landing, login and installation HTML at c58db685, including
escaped errors and configured URL variants. Account and subscription JSON fixtures
cover rendered content and ordered effects. Review changed responses before updating
these fixtures. The separate LAN dry-run uses `jq` and `lan44-contract.json`.

## Admin deployment root

At production cutover, set the following environment variable for
`bez-panel-server.service`, whose working directory is `/`.

```ini
VPN_PANEL_DEPLOY_ROOT=/home/vpnuser/apps/vpn-panel
```

The value must be an absolute path. The server rejects relative or empty
values at startup. Local runs can omit the variable to use the server's
working directory.

`POST /api/admin/deploy/:target` runs `scripts/deploy-all.sh` with Bash
from this root. `GET /api/admin/deploy/status` reads
`logs/deploy/deploy.log` under the same root. The script still requires
npm and tsx for configuration generation, including dry runs.

Run `pg_virtualenv python3 tests/admin_deploy_http.py target/debug/bez-panel-server`
with a debug build using `subscription-pg-sqlx` to exercise both endpoints
against a disposable database and a fake script.

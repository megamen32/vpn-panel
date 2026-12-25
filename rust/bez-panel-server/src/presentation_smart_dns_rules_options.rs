const MATCH_OPTIONS: [(&str, &str); 3] =
    [("exact", "Точное"), ("suffix", "Суффикс"), ("set", "Набор")];
const ROUTE_OPTIONS: [(&str, &str); 5] = [
    ("direct", "Прямой"),
    ("vpn2", "VPN 2"),
    ("vusa", "VUSA"),
    ("vpn2,vusa", "VPN 2 → VUSA"),
    ("vusa,vpn2", "VUSA → VPN 2"),
];
const CONDITION_OPTIONS: [(&str, &str, &str); 3] = [
    ("internalDns", "Из локальной сети", "запрос пришёл из локальной сети — снять значит «здесь правило не действует»"),
    ("externalDns", "Из внешней сети", "запрос пришёл извне, через публичный Smart DNS — снять значит «здесь правило не действует»"),
    ("vpn", "При включённом VPN", "у клиента включён профиль VPN — снять значит «здесь правило не действует»"),
];

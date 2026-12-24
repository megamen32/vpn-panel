/** Consent-scoped product support. Only typed Bez actions, no shell input. */
export const BEZ_SUPPORT = {
  "check": {label:"Проверить маршруты", macos:{action:"check"}, windows:{action:"check"}},
  "repair": {label:"Сделать хорошо", macos:{action:"quick-setup"}, windows:{action:"quick-setup"}},
  "update": {label:"Обновить конфигурацию", macos:{action:"update"}, windows:{action:"update"}},
  "connection-http": {label:"Global HTTP", macos:{action:"connection",value:"global",transport:"http"}, windows:{action:"connection",value:"global"}},
  "connection-socks": {label:"Global SOCKS", macos:{action:"connection",value:"global",transport:"socks"}, windows:null},
  "connection-smart-dns": {label:"Smart DNS", macos:{action:"connection",value:"smart-dns"}, windows:null},
  "connection-vpn": {label:"VPN", macos:{action:"connection",value:"vpn"}, windows:null},
  "profile-smart": {label:"Профиль Smart", macos:{action:"profile",value:"smart"}, windows:{action:"profile",value:"smart"}},
  "profile-full": {label:"Профиль Full", macos:{action:"profile",value:"full"}, windows:{action:"profile",value:"full"}},
  "auto-speed": {label:"Auto Speed", macos:{action:"endpoint-auto-speed"}, windows:null},
  "auto-ping": {label:"Auto Ping", macos:{action:"endpoint-auto-ping"}, windows:null},
  "auto-balanced": {label:"Авто", macos:{action:"endpoint-auto-balanced"}, windows:null}
} as const;
export type BezSupportAction=keyof typeof BEZ_SUPPORT;
export type BezSupportPlatform="macos"|"windows";
export const BEZ_SUPPORT_ACTION_IDS=Object.keys(BEZ_SUPPORT) as [BezSupportAction,...BezSupportAction[]];
export function supportActionsFor(platform:BezSupportPlatform): BezSupportAction[] {
  return BEZ_SUPPORT_ACTION_IDS.filter(action=>BEZ_SUPPORT[action][platform]!==null);
}

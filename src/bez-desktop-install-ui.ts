import { readFileSync } from "node:fs";
import { escapeHtml } from "./html.js";
import { desktopPlatforms, desktopInstallerAvailable } from "./bez-desktop-installers.js";
import { INVITE_DAYS, readsInvites } from "./bez-invites.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { bezInstallerCommand } from "./macos-installer.js";
import { bezWindowsInstallerCommand } from "./windows-installer.js";
import { issueMacosInstallGrant, issueWindowsInstallGrant } from "./macos-install-grant.js";
/** One file for both servers, it lies with the newer one. */
const asset = (name: string) => readFileSync(new URL("../rust/bez-panel-server/src/presentation_assets/" + name, import.meta.url), "utf8").trimEnd();
const invite = asset("account-invite.html");
/** One link for any device: it finds the system itself and needs no password. */
export function inviteSection(account: string, admin = false): string {
  const words = admin
    ? { TITLE: "Invitation link", ABOUT: `Connects one device without a login and password. Valid for ${INVITE_DAYS} days.`, MAKE: "Create a link", FAILED: "The link was not created", COPY: "Copy" }
    : { TITLE: "Ссылка для подключения", ABOUT: `Подключает одно устройство без логина и пароля. Действует ${INVITE_DAYS} дня.`, MAKE: "Создать ссылку", FAILED: "Ссылка не создалась", COPY: "Копировать" };
  return Object.entries({ ...words, ACCOUNT: escapeHtml(account), SETTINGS: asset(admin ? "invite-settings-admin.html" : "invite-settings.html") }).reduce((html, [mark, value]) => html.replace(`__${mark}__`, () => value), invite);
}
export function desktopInstallSection(input:{baseUrl:string;accountId:string;token:string;admin?:boolean}):string {
  const account = input.admin ? input.accountId : "self";
  const invites = readsInvites(BEZ_CLIENT_VERSION);
  const text = input.admin ? {
    title: "Install BezVPN",
    introduction: invites ? "Standard installer: sign in with a login and password on the page of BezVPN. Personal installer: signs in by itself, one device within three days. Do not share it or change its name." : "Standard installer: sign in with your login and password. Personal archive: activation without entering a code, valid for 72 hours. Do not share it with others.",
    unavailable: "installer is not published yet",
    download: "Download",
    personal: "Personal installer",
    command: "Installation command",
    copy: "Copy",
    otherPlatforms: "Android and iOS: use the subscription and connection links below. Linux: "+(invites?"BezVPN is installed with the invitation link above.":"BezVPN comes with version 1.5.0; until then use the configurations in the subscriptions section."),
  } : {
    title: "Установка BezVPN",
    introduction: invites ? "Обычный установщик: вход по логину и паролю на странице BezVPN. Персональный: сам входит в вашу подписку, одно устройство за три дня. Не пересылайте его и не меняйте имя файла." : "Обычный установщик: вход по логину и паролю. Персональный архив: активация без ввода кода, действителен 72 часа. Не пересылайте посторонним.",
    unavailable: "установщик ещё не опубликован",
    download: "Скачать",
    personal: "Персональная сборка",
    command: "Команда установки",
    copy: "Копировать",
    otherPlatforms: "Android и iOS: используйте ссылки подписки и подключения ниже. Linux: "+(invites?"BezVPN ставится по ссылке для подключения выше.":"BezVPN появится в версии 1.5.0, до неё подойдут конфигурации из раздела подписок."),
  };
  const rows = [
    {title:"macOS",platforms:desktopPlatforms.filter(p=>p.startsWith("macos")),command:bezInstallerCommand(input.baseUrl,issueMacosInstallGrant(input.accountId,input.token))},
    {title:"Windows",platforms:desktopPlatforms.filter(p=>p.startsWith("windows")),command:bezWindowsInstallerCommand(input.baseUrl,issueWindowsInstallGrant(input.accountId,input.token))}
  ];
  return '<div class="card"><div class="card-header"><h3>'+text.title+'</h3></div>'+(invites?inviteSection(account,input.admin):"")+'<p>'+text.introduction+'</p>'+rows.map(row=>
    '<div class="link-item"><strong>'+row.title+'</strong>'+row.platforms.map(p=>{
      const label=p.endsWith("arm64")?(row.title==="macOS"?"Apple Silicon":"ARM64"):(row.title==="macOS"?"Intel":"x64");
      if(!desktopInstallerAvailable(p))return '<p>'+label+': '+text.unavailable+'</p>';
      return '<div class="link-item-actions"><a class="btn btn-primary btn-sm" href="/install/bez-package/'+p+'">'+text.download+' '+label+'</a>'+(invites
        ?'<button class="btn btn-secondary btn-sm" type="button" data-invite="/api/user/invite/'+escapeHtml(account)+'" data-platform="'+p+'" onclick="personalFile(this)">'+text.personal+' '+label+'</button>'
        :'<form method="post" action="/api/user/bez-installer/'+p+'/'+escapeHtml(account)+'" style="display:inline"><button class="btn btn-secondary btn-sm" type="submit">'+text.personal+' '+label+'</button></form>')+'</div>';
    }).join("")+(invites?"":
    '<details><summary>'+text.command+'</summary><code style="display:block;overflow-wrap:anywhere">'+escapeHtml(row.command)+'</code><button class="btn btn-secondary btn-sm" data-copy="'+escapeHtml(row.command)+'" onclick="copyText(this.dataset.copy)">'+text.copy+'</button></details>')+'</div>'
  ).join("")+'<p>'+text.otherPlatforms+'</p></div>';
}

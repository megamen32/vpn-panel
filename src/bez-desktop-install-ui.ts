import { escapeHtml } from "./html.js";
import { desktopPlatforms, desktopInstallerAvailable } from "./bez-desktop-installers.js";
import { bezInstallerCommand } from "./macos-installer.js";
import { bezWindowsInstallerCommand } from "./windows-installer.js";
import { issueMacosInstallGrant, issueWindowsInstallGrant } from "./macos-install-grant.js";
export function desktopInstallSection(input:{baseUrl:string;accountId:string;token:string;admin?:boolean}):string {
  const account = input.admin ? input.accountId : "self";
  const text = input.admin ? {
    title: "Install Bez",
    introduction: "Standard installer: sign in with your login and password. Personal archive: activation without entering a code, valid for 72 hours. Do not share it with others.",
    unavailable: "installer is not published yet",
    download: "Download",
    personal: "Personal installer",
    command: "Installation command",
    copy: "Copy",
    otherPlatforms: "Android and iOS: use the subscription and connection links below. Linux: a standalone Bez installer is not available yet; compatible configurations are available in the subscriptions section.",
  } : {
    title: "Установка Bez",
    introduction: "Обычный установщик: вход по логину и паролю. Персональный архив: активация без ввода кода, действителен 72 часа. Не пересылайте посторонним.",
    unavailable: "установщик ещё не опубликован",
    download: "Скачать",
    personal: "Персональная сборка",
    command: "Команда установки",
    copy: "Копировать",
    otherPlatforms: "Android и iOS: используйте ссылки подписки и подключения ниже. Linux: отдельный установщик Bez пока не выпущен; доступны совместимые конфигурации в разделе подписок.",
  };
  const rows = [
    {title:"macOS",platforms:desktopPlatforms.filter(p=>p.startsWith("macos")),command:bezInstallerCommand(input.baseUrl,issueMacosInstallGrant(input.accountId,input.token))},
    {title:"Windows",platforms:desktopPlatforms.filter(p=>p.startsWith("windows")),command:bezWindowsInstallerCommand(input.baseUrl,issueWindowsInstallGrant(input.accountId,input.token))}
  ];
  return '<div class="card"><div class="card-header"><h3>'+text.title+'</h3></div><p>'+text.introduction+'</p>'+rows.map(row=>
    '<div class="link-item"><strong>'+row.title+'</strong>'+row.platforms.map(p=>{
      const label=p.endsWith("arm64")?(row.title==="macOS"?"Apple Silicon":"ARM64"):(row.title==="macOS"?"Intel":"x64");
      if(!desktopInstallerAvailable(p))return '<p>'+label+': '+text.unavailable+'</p>';
      return '<div class="link-item-actions"><a class="btn btn-primary btn-sm" href="/install/bez-package/'+p+'">'+text.download+' '+label+'</a><form method="post" action="/api/user/bez-installer/'+p+'/'+escapeHtml(account)+'" style="display:inline"><button class="btn btn-secondary btn-sm" type="submit">'+text.personal+' '+label+'</button></form></div>';
    }).join("")+
    '<details><summary>'+text.command+'</summary><code style="display:block;overflow-wrap:anywhere">'+escapeHtml(row.command)+'</code><button class="btn btn-secondary btn-sm" data-copy="'+escapeHtml(row.command)+'" onclick="copyText(this.dataset.copy)">'+text.copy+'</button></details></div>'
  ).join("")+'<p>'+text.otherPlatforms+'</p></div>';
}

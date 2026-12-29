import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,mkdir,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {desktopInstallerFilename,desktopInstallerAvailable} from "../src/bez-desktop-installers.js";
import {BEZ_CLIENT_VERSION} from "../src/bez-version.js";
test("installer cards keep admin English and account Russian before and after publication",async()=>{
 const {desktopInstallSection}=await import("../src/bez-desktop-install-ui.js");
 const dir=await mkdtemp(path.join(tmpdir(),"bez-installer-locale-")),previous=process.env.BEZ_DESKTOP_INSTALLERS_DIR;
 process.env.BEZ_DESKTOP_INSTALLERS_DIR=dir;
 const input={baseUrl:"https://vpn.example",accountId:"1",token:"fixture-token"};
 try{
  for(const published of [false,true]){
   if(published){
    await mkdir(path.join(dir,BEZ_CLIENT_VERSION));
    const file=desktopInstallerFilename("windows-x64"),bytes=Buffer.from("locale-fixture");
    await writeFile(path.join(dir,BEZ_CLIENT_VERSION,file),bytes);
    await writeFile(path.join(dir,BEZ_CLIENT_VERSION,file+".json"),JSON.stringify({schema:"bez.desktop.installer.v1",sourceCommit:"a".repeat(40),version:BEZ_CLIENT_VERSION,platform:"windows-x64",file,size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex")}));
   }
   const admin=desktopInstallSection({...input,admin:true}),account=desktopInstallSection(input);
   assert.doesNotMatch(admin,/[а-яА-ЯёЁ]/);
   assert.match(admin,/<h3>Install BezVPN<\/h3>/);
   assert.match(admin,/>Create a link<\/button>/);
   assert.doesNotMatch(admin,/<summary>Installation command<\/summary>/);
   assert.match(account,/<h3>Установка BezVPN<\/h3>/);
   assert.match(account,/>Создать ссылку<\/button>/);
   assert.doesNotMatch(account,/<summary>Команда установки<\/summary>/);
   if(published){
    assert.match(admin,/>Download x64<\/a>/);
    assert.match(admin,/>Personal installer x64<\/button>/);
    assert.ok(admin.includes('data-invite="/api/user/invite/1" data-platform="windows-x64"'));
    assert.match(account,/>Скачать x64<\/a>/);
    assert.match(account,/>Персональная сборка x64<\/button>/);
    assert.ok(account.includes('data-invite="/api/user/invite/self" data-platform="windows-x64"'));
   }else{
    assert.match(admin,/x64: installer is not published yet/);
    assert.match(account,/x64: установщик ещё не опубликован/);
   }
  }
 }finally{
  await rm(dir,{recursive:true,force:true});
  if(previous===undefined)delete process.env.BEZ_DESKTOP_INSTALLERS_DIR;else process.env.BEZ_DESKTOP_INSTALLERS_DIR=previous;
 }
});

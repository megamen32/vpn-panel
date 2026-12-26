import test from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import {mkdtemp,mkdir,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {createHash} from "node:crypto";
import {registerDesktopInstallerRoutes,desktopInstallerFilename,desktopInstallerAvailable} from "../src/bez-desktop-installers.js";
import {BEZ_CLIENT_VERSION} from "../src/bez-version.js";
test("desktop activation stays under existing ingress and generic packages contain no account credential",async()=>{
 const app=Fastify(),dir=await mkdtemp(path.join(tmpdir(),"bez-installer-api-")),previous=process.env.BEZ_DESKTOP_INSTALLERS_DIR;
 process.env.BEZ_DESKTOP_INSTALLERS_DIR=dir;
 let queries=0;
 const pool={query:async()=>{queries++;return {rows:[]}}} as any;
 registerDesktopInstallerRoutes(app,{baseUrl:"https://vpn.example",pool});
 try{
  const invalid=await app.inject({method:"POST",url:"/install/bez-activate",payload:{login:""}});assert.equal(invalid.statusCode,400);
  const missing=await app.inject({method:"GET",url:"/install/bez-package/windows-x64"});assert.equal(missing.statusCode,404);
  const foreign=await app.inject({method:"POST",url:"/api/user/bez-installer/windows-x64/self",headers:{origin:"https://foreign.invalid"}});
  assert.equal(foreign.statusCode,403);assert.equal(queries,0);
  await mkdir(path.join(dir,BEZ_CLIENT_VERSION));
  const file=desktopInstallerFilename("windows-x64"),bytes=Buffer.from("generic-fixture-without-credentials");
  await writeFile(path.join(dir,BEZ_CLIENT_VERSION,file),bytes);
  assert.equal(desktopInstallerAvailable("windows-x64"),false);
  await writeFile(path.join(dir,BEZ_CLIENT_VERSION,file+".json"),JSON.stringify({schema:"bez.desktop.installer.v1",sourceCommit:"a".repeat(40),version:BEZ_CLIENT_VERSION,platform:"windows-x64",file,size:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex")}));
  assert.equal(desktopInstallerAvailable("windows-x64"),true);
  const ok=await app.inject({method:"GET",url:"/install/bez-package/windows-x64"});
  assert.equal(ok.statusCode,200);assert.equal(ok.body,bytes.toString());assert.match(ok.headers["cache-control"],/no-store/);
  await writeFile(path.join(dir,BEZ_CLIENT_VERSION,file),Buffer.from("changed-fixture-without-credentials"));
  assert.equal(desktopInstallerAvailable("windows-x64"),false);
 }finally{
  await app.close();await rm(dir,{recursive:true,force:true});
  if(previous===undefined)delete process.env.BEZ_DESKTOP_INSTALLERS_DIR;else process.env.BEZ_DESKTOP_INSTALLERS_DIR=previous;
 }
});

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

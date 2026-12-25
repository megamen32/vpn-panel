import ts from 'typescript';import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';import assert from 'node:assert/strict';
const paths=['src/server.ts','src/macos-api.ts','src/windows-api.ts','src/bez-desktop-installers.ts','src/bez-support.ts','src/internal-sync.ts'];
const methods=new Set(['get','post','patch','put','delete','head','options','route','all']);
const sourceDigests:Record<string,string>={};
const routes:Array<{listener:string,method:string,path:string,source:string,directAdmin:boolean}>=[];
function visit(root:ts.Node,fn:(n:ts.Node)=>void){fn(root);ts.forEachChild(root,n=>visit(n,fn))}
for(const source of paths){
 const bytes=readFileSync(source);sourceDigests[source]=createHash('sha256').update(bytes).digest('hex');
 const sf=ts.createSourceFile(source,bytes.toString('utf8'),ts.ScriptTarget.Latest,true);
 let syncPath:string|undefined;
 if(source==='src/internal-sync.ts'){
  visit(sf,n=>{if(ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text==='INTERNAL_SYNC_PATH'&&n.initializer&&ts.isStringLiteral(n.initializer))syncPath=n.initializer.text});
  assert.equal(syncPath,'/api/internal/smart-dns/clients');
 }
 visit(sf,n=>{
  if(!ts.isCallExpression(n)||!ts.isPropertyAccessExpression(n.expression)||n.expression.expression.getText(sf)!=='app'||!methods.has(n.expression.name.text))return;
  const method=n.expression.name.text.toUpperCase();const arg=n.arguments[0];assert.ok(arg,source);
  let path:string;
  if(ts.isStringLiteral(arg)||ts.isNoSubstitutionTemplateLiteral(arg))path=arg.text;
  else if(source==='src/internal-sync.ts'&&ts.isIdentifier(arg)&&arg.text==='syncPath'&&syncPath)path=syncPath;
  else throw Error('Unresolved route registration '+source+': '+n.getText(sf).slice(0,100));
  assert.ok(path.startsWith('/')&&method!=='ROUTE'&&method!=='ALL',source);
  const listener=source==='src/internal-sync.ts'?'internal-lan':'public';
  routes.push({listener,method,path,source,directAdmin:source==='src/server.ts'&&(path.startsWith('/admin')||path.startsWith('/api/admin'))});
 });
}
const server=ts.createSourceFile(paths[0],readFileSync(paths[0],'utf8'),ts.ScriptTarget.Latest,true);
const imports=new Set<string>();const registrations=new Set<string>();visit(server,n=>{if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&/^register.*Route[s]?$/.test(n.expression.text))registrations.add(n.expression.text);if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='createInternalSyncApp'){assert.ok(ts.isObjectLiteralExpression(n.arguments[0]));assert.ok(!n.arguments[0].properties.some(p=>ts.isSpreadAssignment(p)||p.name?.getText(server)==='path'));}if(ts.isImportDeclaration(n)&&ts.isStringLiteral(n.moduleSpecifier))imports.add(n.moduleSpecifier.text)});
assert.deepEqual([...registrations].sort(),['registerBezSupportRoutes','registerDesktopInstallerRoutes','registerMacosRoutes','registerPublicInstallRoute','registerPublicLandingRoute','registerWindowsRoutes']);
for(const source of paths.slice(1))assert.ok(imports.has('./'+source.slice(4,-3)+'.js'),source);
const key=(r:typeof routes[number])=>r.listener+' '+r.method+' '+r.path;
assert.equal(new Set(routes.map(key)).size,routes.length);
routes.sort((a,b)=>key(a)<key(b)?-1:key(a)>key(b)?1:0);
console.log(JSON.stringify({schemaVersion:1,explicitGetIncludesHead:true,sourceDigests,routes}));

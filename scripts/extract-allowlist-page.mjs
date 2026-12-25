import ts from 'typescript';import {readFileSync,writeFileSync} from 'node:fs';import assert from 'node:assert/strict';
const sf=ts.createSourceFile('allow.ts',readFileSync('src/smart-dns-allowlist.ts','utf8'),ts.ScriptTarget.Latest,true);
function all(root,p){const out=[];function go(n){if(p(n))out.push(n);ts.forEachChild(n,go)}go(root);return out}
function one(root,p){const a=all(root,p);assert.equal(a.length,1);return a[0]}
const f=one(sf,n=>ts.isFunctionDeclaration(n)&&n.name?.text==='allowlistPage');
function v(root,name){return one(root,n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text===name).initializer}
function br(n){assert.ok(ts.isConditionalExpression(n));return[n.whenTrue,n.whenFalse]}
function span(n,i){assert.ok(ts.isTemplateExpression(n));return n.templateSpans[i].expression}
const assets={},contract={};function a(name,n,count){if(ts.isTemplateExpression(n)){assert.equal(n.templateSpans.length,count,name);contract[name]=n.templateSpans.map(s=>s.expression.getText(sf));assets[name]=n.head.text+n.templateSpans.map((s,i)=>'@@'+i+'@@'+s.literal.text).join('')}else{assert.equal(count,0,name);assert.ok(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n),name);assets[name]=n.text}}
const page=one(f,n=>ts.isCallExpression(n)&&n.expression.getText(sf)==='renderPage');a('page',page.arguments[1],10);
const[ok,statusRest]=br(v(f,'statusTag'));const[err]=br(statusRest);a('status-ok',ok,1);a('status-error',err,1);
const[noIp,ipRest]=br(v(f,'detectedBlock'));const[publicIp,nonPublic]=br(ipRest);a('detect-none',noIp,0);a('detect-public',publicIp,6);a('detect-nonpublic',nonPublic,3);
const[note]=br(v(f,'detectedNote'));a('detect-note',note,1);const[noRows,rows]=br(v(f,'rows'));a('rows-empty',noRows,0);
const row=one(rows,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<tr')).expression;a('row',row,9);
const assigns=name=>all(rows,n=>ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken&&n.left.getText(sf)===name).map(n=>n.right);
const types=assigns('typeCell');assert.equal(types.length,2);a('type-permanent',types[0],1);const[manual,auto]=br(types[1]);a('type-manual',manual,0);a('type-auto',auto,0);
const due=assigns('dueCell');assert.equal(due.length,6);for(const [i,name,c] of [[0,'due-no-limit',0],[1,'due-window-passed',2],[2,'due-near-window',2],[3,'due-window',3],[4,'due-expired',1],[5,'due-ttl',2]])a(name,due[i],c);
const[seen,never]=br(v(rows,'seenCell'));a('seen',seen,2);a('never',never,0);
const src=v(rows,'sourceCell');a('source',src,2);const[srcNote]=br(span(src,1));a('source-note',srcNote,1);
const opt=one(v(f,'sourceSelect'),n=>ts.isTemplateExpression(n)&&n.head.text.startsWith('<option value="'));a('option',opt,2);
for(const [name,value] of Object.entries(assets)) writeFileSync('rust/bez-panel-server/src/presentation_assets/allowlist-'+name+'.html',value.replace(/[ \t]+$/gm,'$&@@WS@@'));
writeFileSync('rust/bez-panel-server/tests/fixtures/allowlist-template-contract.json',JSON.stringify(contract,null,2)+'\n');
console.log('allowlist assets',Object.keys(assets).length)

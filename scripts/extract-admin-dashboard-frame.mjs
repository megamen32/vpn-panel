import ts from 'typescript';import {readFileSync,writeFileSync} from 'node:fs';import assert from 'node:assert/strict';
const sf=ts.createSourceFile('pages.ts',readFileSync('src/pages.ts','utf8'),ts.ScriptTarget.Latest,true);
function all(root,pred){let out=[];function go(n){if(pred(n))out.push(n);ts.forEachChild(n,go)}go(root);return out}
function one(root,pred){const q=all(root,pred);assert.equal(q.length,1);return q[0]}
function fn(name){return one(sf,n=>ts.isFunctionDeclaration(n)&&n.name?.text===name)}
function v(root,name){return one(root,n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text===name).initializer}
function span(node,i){assert.ok(ts.isTemplateExpression(node));return node.templateSpans[i].expression}
function branches(node){assert.ok(ts.isConditionalExpression(node));return [node.whenTrue,node.whenFalse]}
const assets={};const contract={};function a(name,node,count){if(ts.isTemplateExpression(node)){assert.equal(node.templateSpans.length,count,name);contract[name]=node.templateSpans.map(s=>s.expression.getText(sf));assets[name]=node.head.text+node.templateSpans.map((s,i)=>'@@'+i+'@@'+s.literal.text).join('')}else{assert.equal(count,0,name);assert.ok(ts.isStringLiteral(node)||ts.isNoSubstitutionTemplateLiteral(node),name);assets[name]=node.text}}
const dashboard=fn('adminPage');const layout=one(dashboard,n=>ts.isCallExpression(n)&&n.expression.getText(sf)==='adminLayout');assert.equal(layout.arguments[0].text,'/admin');assert.equal(layout.arguments[2].text,'admin-dashboard');const frame=layout.arguments[1];a('frame',frame,31);
a('devices',branches(span(frame,16))[0],3);a('desync-checked',branches(span(frame,20))[0],1);a('geo-empty',span(frame,25).right,1);a('users-empty',span(frame,29).right,0);
const geo=v(dashboard,'geoAutoCards');a('geo-group',one(geo,n=>ts.isTemplateExpression(n)&&n.head.text.startsWith('<article class="stat-card" data-geo-group=')),7);
const users=v(dashboard,'usersHtml');const row=one(users,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<div class="user-row">')).expression;a('user-row',row,13);
const dns=v(users,'dnsStateTag');a('dns-tag',dns,3);a('dns-title',branches(span(dns,1))[0],1);a('status-line',v(users,'statusLine'),3);
const endpointTags=v(users,'endpointTags');a('user-endpoint-tag',one(endpointTags,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)).expression,5);
const device=v(users,'deviceTag');const [hasDevice]=branches(device);const inner=ts.isParenthesizedExpression(hasDevice)?hasDevice.expression:hasDevice;const [number,zero]=branches(inner);a('user-device-count',number,2);a('user-device-zero',zero,0);
a('user-happ',branches(v(users,'happTag'))[0],1);
a('user-sub',branches(span(row,8))[0],2);a('user-mac',branches(span(row,9))[0],1);a('user-xray',branches(span(row,10))[0],1);a('user-win',branches(span(row,11))[0],1);a('user-qr',branches(span(row,12))[0],1);
const route=fn('renderDashboardRouteMap');const routeEmpty=one(route,n=>ts.isReturnStatement(n)&&n.expression&&ts.isNoSubstitutionTemplateLiteral(n.expression)&&n.expression.text.includes('data-state="empty"')).expression;a('route-empty',routeEmpty,0);
const routeOuter=one(route,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<div class="route-map">')).expression;a('route-outer',routeOuter,1);
const routeItem=one(route,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<article class="route-node ')).expression;a('route-item',routeItem,11);
const grid=fn('renderHealthGrid');const gridOuter=one(grid,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<div class="health-grid">')).expression;a('health-grid',gridOuter,1);
const gridItem=one(grid,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.startsWith('<div class="health-card">')).expression;a('health-item',gridItem,8);a('health-checked',branches(span(gridItem,7))[0],1);
const metric=all(grid,n=>ts.isBinaryExpression(n)&&n.left.getText(sf)==='metricsHtml'&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken).map(n=>n.right);assert.equal(metric.length,2);a('health-metrics',metric[0],5);a('health-no-metrics',metric[1],0);
const siteTag=one(grid,n=>ts.isTemplateExpression(n)&&n.head.text.startsWith('<span class="health-site '));a('health-site',siteTag,2);const sites=one(grid,n=>ts.isBinaryExpression(n)&&n.left.getText(sf)==='sitesHtml'&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken).right;a('health-sites',sites,1);
const dest='rust/bez-panel-server/src/presentation_assets';for(const [name,value] of Object.entries(assets))writeFileSync(dest+'/admin-dashboard-'+name+'.html',value.replace(/[ \t]+$/gm, '$&@@WS@@'));
writeFileSync('rust/bez-panel-server/tests/fixtures/admin-dashboard-template-contract.json',JSON.stringify(contract,null,2)+'\n');
console.log('source-derived admin dashboard assets',Object.keys(assets).length);

import ts from 'typescript';import {readFileSync,writeFileSync} from 'node:fs';import assert from 'node:assert/strict';
const sf=ts.createSourceFile('pages.ts',readFileSync('src/pages.ts','utf8'),ts.ScriptTarget.Latest,true);
function all(root,pred){let out=[];function go(n){if(pred(n))out.push(n);ts.forEachChild(n,go)}go(root);return out}
function one(root,pred){const q=all(root,pred);assert.equal(q.length,1);return q[0]}
function fn(name){return one(sf,n=>ts.isFunctionDeclaration(n)&&n.name?.text===name)}
function v(root,name){return one(root,n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text===name).initializer}
function span(node,i){assert.ok(ts.isTemplateExpression(node));return node.templateSpans[i].expression}
function branches(node){assert.ok(ts.isConditionalExpression(node));return [node.whenTrue,node.whenFalse]}
const assets={};function a(name,node,count){if(ts.isTemplateExpression(node)){assert.equal(node.templateSpans.length,count,name);assets[name]=node.head.text+node.templateSpans.map((s,i)=>'@@'+i+'@@'+s.literal.text).join('')}else{assert.equal(count,0,name);assert.ok(ts.isStringLiteral(node)||ts.isNoSubstitutionTemplateLiteral(node),name);assets[name]=node.text}}
const detail=fn('userDetailPage');const frame=one(detail,n=>ts.isCallExpression(n)&&n.expression.getText(sf)==='adminLayout').arguments[1];a('frame',frame,35);
const [sub,subNo]=branches(span(frame,26));a('sub',sub,8);a('sub-absent',subNo,0);a('sub-qr-btn',branches(span(sub,5))[0],1);a('sub-config-links',branches(span(sub,6))[0],3);a('sub-qr-img',branches(span(sub,7))[0],2);
a('legacy-mac',branches(span(frame,28))[0],2);a('xray-mac',branches(span(frame,29))[0],2);a('legacy-windows',branches(span(frame,30))[0],2);
const routing=v(detail,'routingSection');a('routing',routing,6);
const slots=v(detail,'slotsHtml');const slotTemplates=all(slots,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)).map(n=>n.expression);assert.equal(slotTemplates.length,2);a('slot-unavailable',slotTemplates[0],2);a('slot-available',slotTemplates[1],3);a('slot-empty',span(frame,33).right,0);
const checks=fn('endpointCheckboxes');a('endpoint-row',one(checks,n=>ts.isReturnStatement(n)&&n.expression&&ts.isTemplateExpression(n.expression)&&n.expression.head.text.includes('endpoint-check')).expression,16);
const [tags,emptyTags]=branches(v(checks,'siteTags'));a('endpoint-site',one(tags,n=>ts.isTemplateExpression(n)&&n.head.text.startsWith('<span class="health-site ')),4);a('endpoint-sites-empty',emptyTags,0);a('diagnostic-wrap',branches(v(checks,'diagnosticHtml'))[0],2);
a('qr-modal',one(fn('qrModal'),n=>ts.isReturnStatement(n)).expression,0);
const dest='rust/bez-panel-server/src/presentation_assets';for(const [name,value] of Object.entries(assets))writeFileSync(dest+'/admin-detail-'+name+'.html',value.replace(/(\n +)$/, '$1@@END@@'));
console.log('source-derived full frame assets',Object.keys(assets).length);

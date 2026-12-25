//! Transitional fixture adapter: preserve exact unknown JSON text when the
//! existing legacy VPS handler proposes changes to its typed VPS list only.
import type {SecureConfig} from "./secure-config.js";
type Row=SecureConfig["vps_list"][number];
type Span={start:number,end:number,fields?:Map<string,Span>,items?:Span[]};
type Edit={start:number,end:number,text:string};
const keys=["id","host","port","username","password","private_key","passphrase","label"] as const;
function deny():never{throw new Error("secure fixture owner admission denied");}
function scan(source:string):Span{
 // Built-in parser verifies scalar syntax; this bounded traversal retains spans
 // and rejects duplicate object keys (including otherwise unknown fields).
 JSON.parse(source);let i=0;
 const ws=()=>{while(i<source.length&&/[ \t\r\n]/.test(source[i]))i++;};
 function string():Span{
    const start=i;if(source[i++]!=='"')deny();
    while(i<source.length){const c=source[i++];if(c==="\\"){i++;continue;}if(c==='"')return{start,end:i};}
    return deny();
 }
 function value(depth:number):Span{
    if(depth>128)deny();ws();const start=i;const c=source[i];
    if(c==='"')return string();
    if(c==="{"){
      i++;ws();const fields=new Map<string,Span>();
      while(source[i]!=="}"){
        ws();const k=string();const name=JSON.parse(source.slice(k.start,k.end));
        if(typeof name!=="string"||fields.has(name))deny();ws();if(source[i++]!==":")deny();
        fields.set(name,value(depth+1));ws();if(source[i]==="}")break;if(source[i++]!==",")deny();ws();
      }
      if(source[i++]!=="}")deny();return{start,end:i,fields};
    }
    if(c==="["){
      i++;ws();const items:Span[]=[];
      while(source[i]!=="]"){
        items.push(value(depth+1));ws();if(source[i]==="]")break;if(source[i++]!==",")deny();ws();
      }
      if(source[i++]!=="]")deny();return{start,end:i,items};
    }
    while(i<source.length&&!/[\s,}\]]/.test(source[i]))i++;
    if(i===start)deny();return{start,end:i};
 }
 const root=value(0);ws();if(i!==source.length||!root.fields)deny();return root;
}
function apply(source:string,edits:Edit[]):string{
 let last=source.length;let out="";
 for(const e of edits.sort((a,b)=>b.start-a.start)){
    if(e.start<0||e.start>e.end||e.end>last)deny();
    out=e.text+source.slice(e.end,last)+out;last=e.start;
 }
 return source.slice(0,last)+out;
}
function text(raw:Buffer):string{try{return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(raw)}catch{return deny()}}
export function validateRawFixtureSecure(raw:Buffer):void{scan(text(raw));}
function rowText(source:string,span:Span,prior:Row,next:Row):string{
 const fields=span.fields;if(!fields)deny();const edits:Edit[]=[];const added:string[]=[];
 for(const key of keys){
    if(prior[key]===next[key])continue;
    const value=JSON.stringify(next[key]);if(value===undefined)deny();
    const old=fields.get(key);
    if(old)edits.push({start:old.start-span.start,end:old.end-span.start,text:value});
    else added.push(JSON.stringify(key)+":"+value);
 }
 if(added.length)edits.push({start:span.end-span.start-1,end:span.end-span.start-1,text:(fields.size?",":"")+added.join(",")});
 return apply(source.slice(span.start,span.end),edits);
}
export function spliceFixtureVpsList(raw:Buffer,before:readonly Row[],after:readonly Row[]):Buffer{
 const source=text(raw),root=scan(source),span=root.fields!.get("vps_list");
 const entries=span?.items??[];
 if((span&&!span.items)||entries.length!==before.length)deny();
 const prior=new Map<string,{row:Row,span:Span}>();
 for(let i=0;i<before.length;i++){
    const row=before[i],s=entries[i],id=s.fields?.get("id");
    if(!id||JSON.parse(source.slice(id.start,id.end))!==row.id||prior.has(row.id))deny();
    prior.set(row.id,{row,span:s});
 }
 const seen=new Set<string>();
 const rendered=after.map(row=>{
    if(seen.has(row.id))deny();seen.add(row.id);
    const old=prior.get(row.id);return old?rowText(source,old.span,old.row,row):JSON.stringify(row);
 });
 // Preserve all array and surrounding whitespace on an ordinary in-place edit.
 if(before.length===after.length&&before.every((r,i)=>r.id===after[i].id)){
    const edits=entries.flatMap((s,i)=>source.slice(s.start,s.end)===rendered[i]?[]:[{start:s.start,end:s.end,text:rendered[i]}]);
    return edits.length?Buffer.from(apply(source,edits)):raw;
 }
 const list="["+rendered.join(",")+"]";
 if(span)return Buffer.from(apply(source,[{start:span.start,end:span.end,text:list}]));
 const at=root.end-1;
 return Buffer.from(apply(source,[{start:at,end:at,text:(root.fields!.size?",":"")+'"vps_list":'+list}]));
}
/** Pure transitional registry field splice: only the local managed nodes
 * chosen by the existing registry planner, never arbitrary secure fields. */
type RegistryTarget={endpoint:string,address:string,port:number,sni:string,exitVpsId:string};
function strictText(v:unknown,max=253):v is string{return typeof v==="string"&&v.length>0&&v.length<=max&&!/[\x00-\x20\x7f]/.test(v)&&v!=="undefined";}
function patchObject(source:string,span:Span,fields:Map<string,string>):string{
 if(!span.fields)deny();const edits:Edit[]=[];const added:string[]=[];
 for(const [name,value] of fields){
    const old=span.fields.get(name);
    if(old){if(source.slice(old.start,old.end)!==value)edits.push({start:old.start-span.start,end:old.end-span.start,text:value});}
    else added.push(JSON.stringify(name)+":"+value);
 }
 if(added.length)edits.push({start:span.end-span.start-1,end:span.end-span.start-1,text:(span.fields.size?",":"")+added.join(",")});
 return apply(source.slice(span.start,span.end),edits);
}
function changedScalar(source:string,span:Span,key:string,value:string|number,edits:Map<string,string>){
 const old=span.fields?.get(key);
 if(!old||JSON.parse(source.slice(old.start,old.end))!==value)edits.set(key,JSON.stringify(value));
}
export function spliceFixtureRegistryNodes(raw:Buffer,targets:readonly RegistryTarget[]):Buffer{
 const source=text(raw),root=scan(source),nodes=root.fields!.get("nodes")?.items;
 if(!nodes)deny();
 const byId=new Map<string,Span>();
 for(const span of nodes){
    const id=span.fields?.get("id");if(!id)deny();
    const name=JSON.parse(source.slice(id.start,id.end));
    if(!strictText(name,128)||byId.has(name))deny();byId.set(name,span);
 }
 const seen=new Set<string>(),edits:Edit[]=[];
 for(const target of targets){
    if(!strictText(target.endpoint,128)||seen.has(target.endpoint)||!strictText(target.address)||!strictText(target.sni)||
        !strictText(target.exitVpsId,128)||!Number.isInteger(target.port)||target.port<1||target.port>65535)deny();
    seen.add(target.endpoint);const span=byId.get(target.endpoint);if(!span)deny();
    const fields=new Map<string,string>();
    for(const [k,v] of [["address",target.address],["port",target.port],["sni",target.sni],["exit_vps_id",target.exitVpsId]] as const)changedScalar(source,span,k,v,fields);
    const query=span.fields!.get("query");
    if(query){
        if(!query.fields)deny();const q=new Map<string,string>();changedScalar(source,query,"sni",target.sni,q);
        if(q.size)fields.set("query",patchObject(source,query,q));
    }else fields.set("query",JSON.stringify({sni:target.sni}));
    if(fields.size)edits.push({start:span.start,end:span.end,text:patchObject(source,span,fields)});
 }
 return edits.length?Buffer.from(apply(source,edits)):raw;
}

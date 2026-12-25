/** Opt-in fixture adapter for the actual legacy server's proposed VPS changes.
 * Config is published to the existing in-memory reader only after exact CAS.
 * It cannot open a real configured secure path. */
import path from "node:path";
import {createHash} from "node:crypto";
import {isDeepStrictEqual} from "node:util";
import {parseSecureConfigText,type SecureConfig} from "./secure-config.js";
import {readFixtureLegacySecure,writeFixtureLegacySecure} from "./secure-owner-fence.js";
import {spliceFixtureVpsList,validateRawFixtureSecure} from "./legacy-secure-vps-splice.js";
const sha=(v:Buffer)=>createHash("sha256").update(v).digest("hex");
export class LegacySecureOwnerConflict extends Error{
    constructor(){super("secure fixture owner admission denied");this.name="LegacySecureOwnerConflict";}
}
export class FixtureLegacySecureState{
    private constructor(private readonly root:string,private raw:Buffer,readonly view:SecureConfig){}
    static async open(file:string):Promise<FixtureLegacySecureState>{
        try{
            if(path.basename(file)!=="secure.json"||path.resolve(file)!==file)throw new LegacySecureOwnerConflict();
            const root=path.dirname(file);const raw=await readFixtureLegacySecure(root);
            validateRawFixtureSecure(raw);
            const view=parseSecureConfigText(raw.toString("utf8"));
            spliceFixtureVpsList(raw,view.vps_list,view.vps_list); // validate unique exact source identities
            return new FixtureLegacySecureState(root,raw,view);
        }catch{throw new LegacySecureOwnerConflict();}
    }
    async mutate<T>(change:(proposed:SecureConfig)=>T):Promise<T>{
        try{
            const raw=this.raw,prior=parseSecureConfigText(raw.toString("utf8"));
            const next=structuredClone(this.view);
            const result=change(next);
            if(result instanceof Promise){void result.catch(()=>{});throw new LegacySecureOwnerConflict();}
            if(result!==null&&(typeof result==="object"||typeof result==="function")&&"then" in result)throw new LegacySecureOwnerConflict();
            const candidate=spliceFixtureVpsList(raw,prior.vps_list,next.vps_list);
            const normalized=parseSecureConfigText(candidate.toString("utf8"));
            // Reject changes outside the existing typed VPS mutation boundary.
            // Avoid thrown assertion diffs containing protected config values.
            if(!isDeepStrictEqual(normalized,next))throw new LegacySecureOwnerConflict();
            await writeFixtureLegacySecure(this.root,sha(raw),candidate);
            this.raw=candidate;
            Object.assign(this.view,normalized);
            return result;
        }catch{throw new LegacySecureOwnerConflict();}
    }
}
/** Opt-in fixture owner mutations use same explicit browser-origin policy as
 * native admin writes, never Host or forwarded headers. Default legacy routes
 * retain their existing contract until the owner transition is approved. */
export function sameFixtureSecureOrigin(headers:Record<string,string|string[]|undefined>,base:string):boolean{
    const origin=(value:string):string|null=>{
        try{const u=new URL(value);return (u.protocol==="https:"||u.protocol==="http:")&&!u.username&&!u.password&&u.hostname?u.origin:null;}
        catch{return null;}
    };
    const expected=origin(base);
    if(!expected||!(headers["sec-fetch-site"]===undefined||headers["sec-fetch-site"]==="same-origin"))return false;
    if(headers.origin!==undefined)return headers.origin===expected;
    return typeof headers.referer==="string"&&!headers.referer.includes(",")&&origin(headers.referer)===expected;
}

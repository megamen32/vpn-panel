import {assertFixtureLegacyOwner,writeFixtureLegacySecure} from "../src/secure-owner-fence.js";
async function probe(){
 const [root,revision,scenario]=process.argv.slice(2);
 if(scenario==="restart"){await assertFixtureLegacyOwner(root);return;}
 const chunks:Buffer[]=[];for await(const chunk of process.stdin)chunks.push(Buffer.from(chunk));
 await writeFixtureLegacySecure(root,revision,Buffer.concat(chunks),async stage=>{
    if(scenario==="hold-before"&&stage==="before"){console.log(stage);await new Promise(r=>setTimeout(r,1500));}
    if(scenario==="crash-"+stage){console.log(stage);await new Promise<void>(()=>setTimeout(()=>process.exit(93),10000));}
 });
}
probe().catch(()=>{console.error("legacy fixture owner denied");process.exitCode=1;});

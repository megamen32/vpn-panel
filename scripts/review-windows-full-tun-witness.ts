import { reviewWindowsFullTunWitness } from "../src/windows-full-tun-witness.js";

async function review(args: string[]): Promise<string> {
  const [flag,candidate,capability]=args;
  if (args.length !== 3 || flag !== "--fixture-only" || capability !== "full" ||
      !/^[0-9a-f]{64}$/.test(candidate)) return "blocked";
  const chunks: Buffer[]=[];
  let length=0;
  for await (const chunk of process.stdin) {
    length+=chunk.length;
    if (length>16_384) return "malformed";
    chunks.push(chunk);
  }
  try {
    return reviewWindowsFullTunWitness({candidate,full:true},JSON.parse(Buffer.concat(chunks).toString("utf8")));
  } catch { return "malformed"; }
}
const result=await review(process.argv.slice(2));
console.log(JSON.stringify({schema:"bez.windows.full-tun.fixture-review.v1",result,activation:"not-authorized"}));
if (result !== "witness_matches") process.exitCode=2;

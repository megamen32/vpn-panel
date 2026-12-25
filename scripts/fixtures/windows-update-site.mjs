// The site of an account as the updater sees it: the folder that
// `bez-release-sign pack` made, over HTTPS and only on this computer.
import https from "node:https";
import { readFileSync, writeFileSync } from "node:fs";
import { join, normalize, sep } from "node:path";

const [pfx, password, folder, ready] = process.argv.slice(2);
const prefix = "/install/bezvpn/";
const server = https.createServer({ pfx: readFileSync(pfx), passphrase: password }, (request, response) => {
  const name = normalize(decodeURIComponent(new URL(request.url, "https://site").pathname).slice(prefix.length));
  try {
    if (!request.url.startsWith(prefix) || name.split(sep).includes("..")) throw Error("outside");
    response.end(readFileSync(join(folder, name)));
  } catch { response.writeHead(404).end(); }
});
server.listen(0, "127.0.0.1", () => writeFileSync(ready, `https://127.0.0.1:${server.address().port}`));

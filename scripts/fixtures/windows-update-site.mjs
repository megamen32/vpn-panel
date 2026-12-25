// The site of an account as the updaters see it, over HTTPS and only on this
// computer: the folder that `bez-release-sign pack` made, and the place where
// clients before 1.5.0 look, there with the key of the account.
import https from "node:https";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, normalize, sep } from "node:path";

const [pfx, password, folder, ready, older, key] = process.argv.slice(2);
const places = { "/install/bezvpn/": folder, "/install/bez/runtime/": older };
const server = https.createServer({ pfx: readFileSync(pfx), passphrase: password }, (request, response) => {
  const { pathname } = new URL(request.url, "https://site");
  const prefix = Object.keys(places).find(place => pathname.startsWith(place));
  try {
    const name = normalize(decodeURIComponent(pathname.slice(prefix.length)));
    if (name.split(sep).includes("..")) throw Error("outside");
    if (places[prefix] === older && request.headers.authorization !== `Bearer ${key}`) return response.writeHead(401).end();
    const file = join(places[prefix], name);
    // The programs are asked for without the ending that they have on Windows.
    response.end(readFileSync(existsSync(file) ? file : `${file}.exe`));
  } catch { response.writeHead(404).end(); }
});
server.listen(0, "127.0.0.1", () => writeFileSync(ready, `https://127.0.0.1:${server.address().port}`));

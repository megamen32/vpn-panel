// The site as a Mac with 1.4.4 sees it, only on this computer:
//   sudo node step-site.mjs CERT KEY TOKEN CHANNEL_DIR LISTS_DIR LOG
// CHANNEL_DIR is a platform folder of the site: current.json and COMMIT/files.
// LISTS_DIR holds geoip.dat and geosite.dat.
import https from "node:https";
import {appendFileSync, readFileSync, existsSync} from "node:fs";
import path from "node:path";

const [cert, key, token, channel, lists, log] = process.argv.slice(2);
const profile = {
  log: {loglevel: "warning"},
  inbounds: [
    {tag: "socks", listen: "127.0.0.1", port: 10808, protocol: "socks", settings: {auth: "noauth"}},
    {tag: "http", listen: "127.0.0.1", port: 10809, protocol: "http", settings: {}},
    {tag: "bez-api", listen: "127.0.0.1", port: 28111, protocol: "dokodemo-door", settings: {address: "127.0.0.1"}},
  ],
  api: {tag: "bez-api", services: ["RoutingService"]},
  outbounds: [{tag: "direct", protocol: "freedom", settings: {}}, {tag: "block", protocol: "blackhole", settings: {}}],
  routing: {domainStrategy: "AsIs", balancers: [], rules: [{type: "field", inboundTag: ["bez-api"], outboundTag: "bez-api"}]},
};
const bytesOf = ({pathname}) => {
  const geo = pathname.match(/^\/api\/user\/client-geo\/(geoip|geosite)\.dat$/);
  const runtimeFile = pathname.match(/^\/install\/bez\/runtime\/macos-(?:arm64|x64)\/(manifest\.json|[0-9a-f]{40}\/[a-z-]+)$/);
  if (pathname === "/api/user/client-xray-config") return JSON.stringify(profile);
  if (pathname === "/api/user/client-policy") return JSON.stringify({schema: 2, bezRecommendations: null});
  const file = geo ? path.join(lists, `${geo[1]}.dat`)
    : runtimeFile ? path.join(channel, runtimeFile[1].replace("manifest.json", "current.json")) : "";
  return file && existsSync(file) ? readFileSync(file) : null;
};
const answer = (request, response) => {
  const allowed = request.headers.authorization === `Bearer ${token}`;
  const body = allowed ? bytesOf(new URL(request.url, "https://site")) : null;
  const status = !allowed ? 401 : body === null ? 404 : 200;
  appendFileSync(log, `${status} ${request.url}\n`);
  response.writeHead(status, {connection: "close"}).end(body ?? "");
};
https.createServer({cert: readFileSync(cert), key: readFileSync(key)}, answer).listen({host: "127.0.0.1", port: 443});

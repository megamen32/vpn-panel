import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

// The site of the packed installers, for the checks on Windows and macOS.
// The actual package keeps its production origin. Only its disposable runner
// resolves that one hostname to this local, authenticated fixture.
export async function startInstallerFixture(config) {
  const hostname = 'vpn.example.com';
  if (config.hostname !== hostname) throw Error('Unexpected installer fixture hostname');
  const manifestBytes = fs.readFileSync(path.join(config.runtime, 'runtime-manifest.json'));
  const manifest = JSON.parse(manifestBytes);
  const prefix = `/install/bez/runtime/${manifest.platform}/`;
  const profile = {
    log: {loglevel: 'warning'},
    inbounds: [
      // The native macOS TUN requires the same loopback tag as the panel profile.
      {tag: 'socks-in', listen: '127.0.0.1', port: 10808, protocol: 'socks', settings: {auth: 'noauth'}},
      {tag: 'http', listen: '127.0.0.1', port: 10809, protocol: 'http', settings: {}},
      {tag: 'bez-api', listen: '127.0.0.1', port: 28111, protocol: 'dokodemo-door', settings: {address: '127.0.0.1'}},
    ],
    api: {tag: 'bez-api', services: ['RoutingService']},
    outbounds: [{tag: 'direct', protocol: 'freedom', settings: {}}, {tag: 'block', protocol: 'blackhole', settings: {}}],
    routing: {domainStrategy: 'AsIs', balancers: [], rules: [{type: 'field', inboundTag: ['bez-api'], outboundTag: 'bez-api'}]},
  };
  const handler = (request, response) => {
    // Published versions are for everybody. The folder is what
    // `bez-release-sign pack` made, and it may change while the site works.
    const published = '/install/bezvpn/';
    if (config.releases && request.url.startsWith(published)) {
      const name = path.normalize(request.url.slice(published.length));
      const file = path.join(config.releases, name);
      if (name.startsWith('..') || !fs.existsSync(file)) response.writeHead(404).end();
      else response.end(fs.readFileSync(file));
      return;
    }
    // Anybody may download the installer; an earlier client takes it from here.
    if (config.package && request.url === `/install/bez-package/${manifest.platform}`) {
      response.end(fs.readFileSync(config.package));
      return;
    }
    const loopback = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(request.socket.remoteAddress);
    const correctHost = [hostname, `${hostname}:443`].includes(request.headers.host);
    // The package and update tests send a real HTTPS CONNECT through Xray
    // to this fixture rather than depending on public DNS and Google.
    if (loopback && correctHost && request.method === 'GET' && request.url === '/fixture/proxy-204') {
      response.writeHead(204, {'cache-control': 'no-store', connection: 'close'}).end();
      return;
    }
    // The code of the invitation is the key here, and it is good for one device.
    const provision = request.url === `/join/${config.code}`;
    const authenticated = provision || request.headers.authorization === `Bearer ${config.token}`;
    let status = 404, body = Buffer.from('Not found'), type = 'text/plain';
    if (!loopback || !correctHost || !authenticated) status = 401;
    else if (request.method !== (provision ? 'POST' : 'GET')) status = 405;
    else if (provision) {
      status = 200; type = 'application/json';
      body = Buffer.from(JSON.stringify({schema: 'bez.native.provision.v1', baseUrl: `https://${hostname}`, configToken: config.token, version: manifest.version}));
    } else if (request.url === '/api/user/client-xray-config?mode=smart' || request.url === '/api/user/client-xray-config?mode=all') {
      status = 200; type = 'application/json'; body = Buffer.from(JSON.stringify(profile));
    } else if (request.url === '/api/user/client-policy?schema=2') {
      status = 200; type = 'application/json'; body = Buffer.from(JSON.stringify({schema: 2, bezRecommendations: null}));
    } else if (request.url === `${prefix}manifest.json`) {
      status = 200; type = 'application/json'; body = manifestBytes;
    } else if (['/api/user/client-geo/geoip.dat', '/api/user/client-geo/geosite.dat'].includes(request.url)) {
      status = 200; type = 'application/octet-stream'; body = fs.readFileSync(path.join(config.runtime, path.basename(request.url)));
    }
    // Credentials never enter the evidence bundle.
    fs.appendFileSync(config.audit, JSON.stringify({method: request.method, path: provision ? '/join/CODE' : request.url, status, authenticated, loopback, correctHost}) + '\n');
    response.writeHead(status, {'content-type': type, 'content-length': body.length, 'cache-control': 'no-store', connection: 'close'});
    response.end(body);
  };
  const servers = [];
  try {
    for (const address of config.addresses ?? ['127.0.0.1', '::1']) {
      if (!['127.0.0.1', '::1'].includes(address)) throw Error('Fixture must bind only loopback');
      const server = https.createServer(config.pfx ? {pfx: fs.readFileSync(config.pfx), passphrase: config.password} : {cert: fs.readFileSync(config.cert), key: fs.readFileSync(config.key)}, handler);
      server.requestTimeout = 15000; server.headersTimeout = 10000;
      servers.push(server);
      await new Promise((resolve, reject) => {server.once('error', reject); server.listen({host: address, port: config.port ?? 443, ipv6Only: address === '::1'}, resolve);});
    }
  } catch (error) {for (const server of servers) server.close(); throw error;}
  const close = () => Promise.all(servers.map(server => new Promise(resolve => {server.close(resolve); server.closeAllConnections();})));
  return {servers, close};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const fixture = await startInstallerFixture(config);
  fs.writeFileSync(config.ready, JSON.stringify({hostname: config.hostname, addresses: fixture.servers.map(server => server.address())}));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => fixture.close().then(() => process.exit(0)));
}

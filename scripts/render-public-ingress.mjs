#!/usr/bin/env node
/** Render generated Smart/Full blocks from the canonical ingress topology. */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoDir = path.dirname(scriptDir);
const topologyPath = path.join(repoDir, 'deploy/public-ingress/topology.json');
const action = process.argv[2] || '--check';

if (!['--check', '--write'].includes(action)) {
  console.error('Usage: render-public-ingress.mjs [--check|--write]');
  process.exit(2);
}

const topology = JSON.parse(fs.readFileSync(topologyPath, 'utf8'));
const routes = topology.routes;
const REQUIRED_PRODUCT_ROUTE_IDS = new Set([
  'smart-de-relay',
  'full-de-relay',
  'smart-us-relay',
  'full-us-relay',
  'fi-helsinki-relay',
]);

if (!Array.isArray(routes) || routes.length !== REQUIRED_PRODUCT_ROUTE_IDS.size
  || routes.some((route) => !REQUIRED_PRODUCT_ROUTE_IDS.has(route.id))) {
  throw new Error('topology.routes must contain the four canonical products and the owner-managed Helsinki relay');
}

for (const route of routes) {
  for (const address of [route.relayHost, route.relayBackupHost].filter(Boolean)) {
    if (!['127.0.0.1', '10.77.0.11', '10.77.0.40', '10.77.0.12'].includes(address)) throw new Error('invalid regional relay host');
  }
  if (!/^[a-z0-9-]+$/.test(route.id)) throw new Error(`invalid route id: ${route.id}`);
  if (!/^be_[a-z0-9_]+$/.test(route.backend)) throw new Error(`invalid backend: ${route.backend}`);
  if (!/^[a-z0-9.-]+$/.test(route.sni)) throw new Error(`invalid route SNI: ${route.sni}`);
  if (!Number.isInteger(route.relayPort)) throw new Error(`invalid relay port: ${route.relayPort}`);
}

function replaceGeneratedBlock(content, name, body) {
  const start = `# BEGIN GENERATED: ${name}`;
  const end = `# END GENERATED: ${name}`;
  const startIndex = content.indexOf(start);
  const endIndex = content.indexOf(end);
  if (startIndex < 0 || endIndex < startIndex) throw new Error(`missing generated block: ${name}`);
  const bodyStart = startIndex + start.length;
  return `${content.slice(0, bodyStart)}\n${body}\n${content.slice(endIndex)}`;
}

function aclName(route) {
  return route.backend.replace(/^be_/, 'sni_');
}

function renderAcls() {
  return routes.map((route) => {
    const names = [route.sni, ...(route.aliases || [])];
    return `    acl ${aclName(route)} req.ssl_sni -i ${names.join(' ')}`;
  }).join('\n');
}

function renderSelections() {
  return routes.map((route) => `    use_backend ${route.backend} if ${aclName(route)}`).join('\n');
}

function renderBackends(relayHost) {
  return routes.map((route) => [
    `backend ${route.backend}`,
    '    mode tcp',
    `    server ${route.id} ${route.relayHost || relayHost}:${route.relayPort} check inter 5s fall 2 rise 1`,
    ...(route.relayBackupHost ? [`    server ${route.id}-backup ${route.relayBackupHost}:${route.relayPort} check inter 5s fall 2 rise 1 backup`] : []),
  ].join('\n')).join('\n\n');
}

function recoveryNginxServices() {
  const registry = topology.ingressServicePlacement;
  if (!registry || !registry.nodes || !Array.isArray(registry.services)) {
    throw new Error("missing ingressServicePlacement registry");
  }
  if (registry.nodes.haos?.endpointConsumer !== "recovery-nginx") {
    throw new Error("HAOS must be declared as the recovery-nginx consumer");
  }
  return registry.services.filter((service) => {
    if (!service.allowedIngressNodes?.includes("haos")) return false;
    return service.recoveryAuth === "anonymous" || service.recoveryAuth === "managed" && service.recoveryGateway === "owner-cookie";
  });
}

function recoveryAclName(service, prefix) {
  return `${prefix}_recovery_${service.id.replaceAll("-", "_")}`;
}

function renderRecoverySniAcls() {
  return recoveryNginxServices().map((service) => `    acl ${recoveryAclName(service, "sni")} req.ssl_sni -i ${service.hostnames.join(" ")}`).join("\n");
}

function renderRecoverySniSelections() {
  return recoveryNginxServices().map((service) => `    use_backend be_local_tls if ${recoveryAclName(service, "sni")}`).join("\n");
}

function renderRecoveryHttpAcls() {
  return recoveryNginxServices().map((service) => `    acl ${recoveryAclName(service, "host")} hdr(host),field(1,:),lower -i ${service.hostnames.join(" ")}`).join("\n");
}

function renderRecoveryHttpSelections(secure = true) {
  return recoveryNginxServices().map((service) => service.recoveryGateway === "owner-cookie"
    ? secure ? `    use_backend be_owner_${service.id.replaceAll("-", "_")} if ${recoveryAclName(service, "host")}` : `    http-request redirect scheme https code 301 if ${recoveryAclName(service, "host")}`
    : `    use_backend be_recovery_nginx_public if ${recoveryAclName(service, "host")}`).join("\n");
}

function recoveryDirectRoutes() {
  const routes = topology.recoveryDirectRoutes;
  if (!Array.isArray(routes)) throw new Error("missing recoveryDirectRoutes registry");
  for (const route of routes) {
    if (!/^[a-z0-9-]+$/.test(route.id) || !Array.isArray(route.hostnames) || route.hostnames.length === 0
      || !route.hostnames.every(host => /^[a-z0-9.-]+$/.test(host))) throw new Error(`invalid recovery direct route: ${route.id}`);
    if (!topology.ingressServicePlacement.nodes[route.targetNode]) throw new Error(`unknown recovery direct target: ${route.targetNode}`);
    if (!Number.isInteger(route.port) || !route.health?.path || !route.health?.host
      || !Array.isArray(route.health.expectedStatus) || route.health.expectedStatus.length === 0
      || !route.health.expectedStatus.every(status => Number.isInteger(status) && status >= 100 && status <= 599)
      || (route.health.expectedContentType !== undefined
        && (typeof route.health.expectedContentType !== "string"
          || !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(route.health.expectedContentType)))) {
      throw new Error(`invalid recovery direct health contract: ${route.id}`);
    }
  }
  return routes;
}

function renderRecoveryDirectSniAcls() {
  return recoveryDirectRoutes().map(route => `    acl sni_${route.id} req.ssl_sni -i ${route.hostnames.join(" ")}`).join("\n");
}

function renderRecoveryDirectSniSelections() {
  return recoveryDirectRoutes().map(route => `    use_backend be_local_tls if sni_${route.id}`).join("\n");
}

function renderRecoveryDirectHttpAcls() {
  return recoveryDirectRoutes().map(route => `    acl host_${route.id} hdr(host),field(1,:),lower -i ${route.hostnames.join(" ")}`).join("\n");
}

function renderRecoveryDirectHttpSelections() {
  return recoveryDirectRoutes().map(route => `    use_backend be_${route.id}_http if host_${route.id}`).join("\n");
}

function renderRecoveryDirectBackends() {
  return recoveryDirectRoutes().map(route => {
    const address = topology.ingressServicePlacement.nodes[route.targetNode].lanAddress;
    const { expectedStatus, expectedContentType } = route.health;
    const statusCheck = expectedStatus.length === 1
      ? `status ${expectedStatus[0]}`
      : `rstatus ^(${expectedStatus.join("|")})$`;
    const roleComment = route.id.startsWith("gptadmin") && expectedStatus.includes(503)
      ? ["    # A ready Raft follower reports 503 on its physical HTTPS origin."] : [];
    return [
      `backend be_${route.id}_http`,
      "    mode http",
      "    option httpchk",
      `    http-check send meth GET uri ${route.health.path} ver HTTP/1.1 hdr Host ${route.health.host}`,
      ...roleComment,
      `    http-check expect ${statusCheck}`,
      ...(expectedContentType
        ? [`    http-check expect hdr name content-type value -m beg ${expectedContentType}`] : []),
      `    server ${route.id}_hub ${address}:${route.port} check inter 5s fall 2 rise 1`,
    ].join("\n");
  }).join("\n\n");
}

function renderConfig(target) {
  let content = fs.readFileSync(target.path, 'utf8');
  content = replaceGeneratedBlock(content, 'regional ACLs', renderAcls());
  content = replaceGeneratedBlock(content, 'regional selections', renderSelections());
  content = replaceGeneratedBlock(content, 'regional backends', renderBackends(target.relayHost));
  if (target.kind === "haos") {
    content = replaceGeneratedBlock(content, "recovery nginx plain HTTP ACLs", renderRecoveryHttpAcls());
    content = replaceGeneratedBlock(content, "recovery nginx plain HTTP selections", renderRecoveryHttpSelections(false));
    content = replaceGeneratedBlock(content, "recovery nginx SNI ACLs", renderRecoverySniAcls());
    content = replaceGeneratedBlock(content, "recovery nginx SNI selections", renderRecoverySniSelections());
    content = replaceGeneratedBlock(content, "recovery nginx TLS HTTP ACLs", renderRecoveryHttpAcls());
    content = replaceGeneratedBlock(content, "recovery nginx TLS HTTP selections", renderRecoveryHttpSelections());
    content = replaceGeneratedBlock(content, "recovery direct SNI ACLs", renderRecoveryDirectSniAcls());
    content = replaceGeneratedBlock(content, "recovery direct SNI selections", renderRecoveryDirectSniSelections());
    content = replaceGeneratedBlock(content, "recovery direct TLS HTTP ACLs", renderRecoveryDirectHttpAcls());
    content = replaceGeneratedBlock(content, "recovery direct TLS HTTP selections", renderRecoveryDirectHttpSelections());
    content = replaceGeneratedBlock(content, "recovery direct backends", renderRecoveryDirectBackends());
    const marker = "# BEGIN GENERATED: owner-cookie native backends";
    const owners = recoveryNginxServices().filter(service => service.recoveryGateway === "owner-cookie");
    const backends = owners.map(service => {
      if (service.recoveryAuth !== "managed" || service.protocol !== "http" || service.placements.length !== 1) throw new Error("invalid managed native recovery placement");
      const address = topology.ingressServicePlacement.nodes[service.placements[0]].lanAddress;
      return `backend be_owner_${service.id.replaceAll("-", "_")}\n    mode http\n    server native ${address}:${service.port} check inter 5s fall 2 rise 1`;
    }).join("\n\n");
    if (content.includes(marker)) content = replaceGeneratedBlock(content, "owner-cookie native backends", backends);
    else content += `\n${marker}\n${backends}\n# END GENERATED: owner-cookie native backends\n`;

  }
  return content;
}

const targets = [
  {
    path: path.join(repoDir, 'deploy/server-100/haproxy/public-ingress.cfg'),
    relayHost: topology.server100.relayHost,
    kind: "server100",
  },
  {
    path: path.join(repoDir, 'deploy/haos/recovery-haproxy/haproxy.cfg'),
    relayHost: topology.haos.relayHost,
    kind: "haos",
  },
];

let drift = false;
for (const target of targets) {
  const current = fs.readFileSync(target.path, 'utf8');
  const rendered = renderConfig(target);
  if (current === rendered) continue;
  if (action === '--write') {
    fs.writeFileSync(target.path, rendered);
    console.log(`rendered ${path.relative(repoDir, target.path)}`);
  } else {
    drift = true;
    console.error(`generated ingress blocks are stale: ${path.relative(repoDir, target.path)}`);
  }
}

if (drift) process.exit(1);
if (action === '--check') console.log('public ingress generated blocks are current');

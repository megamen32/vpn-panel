/** Pure browser recovery policy. All time, browser state and native replies are inputs. */
import { descriptorFromStatus } from './proxy-core.js';

export const LIMITS = Object.freeze({
  maxTabs: 32,
  maxCooldowns: 64,
  maxJobs: 2,
  maxPerMinute: 6,
  cooldownMs: 300_000,
  staleMs: 1_800_000,
  jobMs: 45_000,
  // A chosen route restarts the client; closing the port earlier could cut it short.
  choiceMs: 120_000,
  maxExpirySeconds: 86_460,
});

const NATIVE_STATUSES = new Set(['ready', 'repaired', 'direct_available', 'proxy_failed', 'disabled', 'disconnected', 'busy', 'unsupported', 'invalid_request', 'error']);
const READINESS_STATUSES = new Set(['ready', 'disabled', 'disconnected', 'unsupported']);
const PHASES = new Set(['loading', 'failed', 'probing', 'ready', 'checking', 'retrying', 'loaded']);
const LOCAL_SUFFIXES = ['localhost', 'local', 'localdomain', 'lan', 'internal', 'home', 'home.arpa', 'corp', 'test', 'invalid', 'example', 'onion'];
const validTab = value => Number.isSafeInteger(value) && value >= 0;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const requestId = value => typeof value === 'string' && value.length > 0 && value.length <= 160;
const time = value => Number.isSafeInteger(value) && value >= 0;

export function normalizeTarget(raw) {
  if (typeof raw !== 'string' || raw.length > 8192 || /[\s\u0000-\u001f\u007f]/u.test(raw)) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443')) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/u, '');
    if (host.length > 253 || !host.includes('.') || /^[\d.]+$/u.test(host) || host.includes(':') || host.includes('[')) return null;
    if (LOCAL_SUFFIXES.some(suffix => host === suffix || host.endsWith(`.${suffix}`))) return null;
    if (!host.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/u.test(label))) return null;
    url.hostname = host;
    url.hash = '';
    return { host, url: url.href };
  } catch {
    return null;
  }
}

export function initialState(automatic = true) {
  return { schema: 1, automatic: automatic === true, nextId: 1, tabs: {}, jobs: {}, cooldowns: {}, recent: [], connection: { status: 'unknown', enabled: false, connected: false } };
}

function memberMatches(tab, member) {
  return Boolean(tab && tab.requestId === member.requestId && tab.url === member.url && tab.jobId === member.jobId);
}

function finishJob(state, job, status, now) {
  for (const member of job.members) {
    const tab = state.tabs[member.tabId];
    if (memberMatches(tab, member) && tab.phase === 'probing') {
      tab.phase = 'failed';
      tab.status = status;
      tab.updatedAt = now;
    }
  }
  delete state.jobs[job.id];
}

function prune(state, now) {
  state.recent = state.recent.filter(stamp => stamp > now - 60_000 && stamp <= now).slice(-LIMITS.maxPerMinute);
  for (const [host, until] of Object.entries(state.cooldowns)) if (until <= now) delete state.cooldowns[host];
  state.cooldowns = Object.fromEntries(Object.entries(state.cooldowns).sort((a, b) => b[1] - a[1]).slice(0, LIMITS.maxCooldowns));
  for (const job of Object.values(state.jobs)) if (job.deadline <= now) finishJob(state, job, 'interrupted', now);
  for (const [key, tab] of Object.entries(state.tabs)) if (tab.updatedAt < now - LIMITS.staleMs) delete state.tabs[key];
  state.tabs = Object.fromEntries(Object.entries(state.tabs).sort((a, b) => b[1].updatedAt - a[1].updatedAt).slice(0, LIMITS.maxTabs));
  for (const job of Object.values(state.jobs)) job.members = job.members.filter(member => memberMatches(state.tabs[member.tabId], member) && state.tabs[member.tabId].phase === 'probing').slice(-LIMITS.maxTabs);
}

/** Restore only bounded, validated data; an interrupted side effect is never replayed. */
export function restoreState(raw, now) {
  const state = initialState();
  if (!record(raw) || raw.schema !== 1 || !time(now)) return state;
  state.automatic = raw.automatic !== false;
  state.nextId = Number.isSafeInteger(raw.nextId) && raw.nextId > 0 && raw.nextId < 1_000_000_000 ? raw.nextId : 1;
  if (record(raw.tabs)) {
    for (const [key, tab] of Object.entries(raw.tabs).slice(0, LIMITS.maxTabs * 2)) {
      if (!record(tab) || !validTab(tab.tabId) || String(tab.tabId) !== key || !requestId(tab.requestId) || !PHASES.has(tab.phase)) continue;
      const target = normalizeTarget(tab.url);
      if (!target || target.host !== tab.host || !time(tab.updatedAt) || tab.updatedAt > now || tab.updatedAt < now - LIMITS.staleMs) continue;
      const uncertain = ['probing', 'checking', 'retrying'].includes(tab.phase) || tab.status === 'background_pending';
      state.tabs[key] = {
        tabId: tab.tabId, requestId: tab.requestId, ...target,
        phase: uncertain ? 'failed' : tab.phase,
        status: uncertain ? 'interrupted' : (typeof tab.status === 'string' ? tab.status.slice(0, 40) : 'interrupted'),
        eligible: tab.eligible === true,
        attempted: tab.attempted === true || uncertain,
        retried: tab.retried === true || tab.phase === 'retrying',
        trigger: tab.trigger === 'manual' ? 'manual' : 'auto',
        updatedAt: tab.updatedAt,
      };
      // A confirmed but not yet used route may be offered manually after restart.
      if (tab.phase === 'ready' && validExpiry(tab.repairExpiresAt, now) && requestId(tab.jobId)) {
        state.tabs[key].repairExpiresAt = tab.repairExpiresAt;
        state.tabs[key].jobId = tab.jobId;
      } else if (tab.phase === 'ready') {
        state.tabs[key].phase = 'failed';
        state.tabs[key].status = 'interrupted';
      }
    }
  }
  if (record(raw.cooldowns)) {
    for (const [host, until] of Object.entries(raw.cooldowns).slice(0, LIMITS.maxCooldowns * 2)) {
      const target = normalizeTarget(`https://${host}/`);
      if (target?.host === host && time(until) && until > now && until <= now + LIMITS.cooldownMs) state.cooldowns[host] = until;
    }
  }
  if (Array.isArray(raw.recent)) state.recent = raw.recent.filter(time).slice(-LIMITS.maxPerMinute);
  prune(state, now);
  return state;
}

function validExpiry(expiry, now) {
  return Number.isSafeInteger(expiry) && expiry > now / 1000 && expiry <= now / 1000 + LIMITS.maxExpirySeconds;
}

export function validateStatusReply(reply, id) {
  if (!record(reply) || reply.version !== 1 || reply.id !== id || !READINESS_STATUSES.has(reply.status) || reply.ok !== (reply.status === 'ready') || typeof reply.enabled !== 'boolean' || typeof reply.connected !== 'boolean') return null;
  return { status: reply.status, enabled: reply.enabled, connected: reply.connected, joinable: descriptorFromStatus(reply, id) !== null && !reply.connected };
}

function repairStatus(reply, job, now) {
  if (!record(reply) || reply.version !== 1 || reply.id !== job.id || typeof reply.ok !== 'boolean' || !NATIVE_STATUSES.has(reply.status)) return 'invalid_reply';
  if (reply.status === 'repaired') return reply.ok === true && reply.host === job.host && validExpiry(reply.expiresAt, now) ? 'repaired' : 'invalid_reply';
  return reply.status;
}

function startRepair(state, tab, trigger, now, effects) {
  if (!tab.eligible || tab.attempted || tab.retried || tab.phase !== 'failed') return;
  const shared = Object.values(state.jobs).find(job => job.host === tab.host);
  if (shared) {
    tab.phase = 'probing';
    tab.status = 'probing';
    tab.attempted = true;
    tab.trigger = trigger;
    tab.jobId = shared.id;
    shared.members.push({ tabId: tab.tabId, requestId: tab.requestId, url: tab.url, jobId: shared.id });
    return;
  }
  if (state.cooldowns[tab.host] > now) { tab.status = 'cooldown'; return; }
  if (state.recent.length >= LIMITS.maxPerMinute) { tab.status = 'rate_limited'; return; }
  if (Object.keys(state.jobs).length >= LIMITS.maxJobs) { tab.status = 'busy'; return; }
  const id = `bez-${now.toString(36)}-${state.nextId++}`;
  tab.phase = 'probing';
  tab.status = 'probing';
  tab.attempted = true;
  tab.trigger = trigger;
  tab.jobId = id;
  state.cooldowns[tab.host] = now + LIMITS.cooldownMs;
  state.recent.push(now);
  state.jobs[id] = { id, host: tab.host, deadline: now + LIMITS.jobMs, members: [{ tabId: tab.tabId, requestId: tab.requestId, url: tab.url, jobId: id }] };
  effects.push({ type: 'native', id, request: { version: 1, id, op: 'repair', host: tab.host, method: 'GET' } });
}

function requestTabCheck(tab, effects) {
  tab.phase = 'checking';
  tab.status = 'checking';
  effects.push({ type: 'check_tab', tabId: tab.tabId, requestId: tab.requestId, url: tab.url, jobId: tab.jobId });
}

function samePage(observed, url) {
  // pendingUrl means a fresh user navigation has already started in the browser.
  return record(observed) && observed.status === 'complete' && !observed.pendingUrl && normalizeTarget(observed.url)?.url === url;
}

export function mayReload(state, effect, observed, now) {
  const tab = state.tabs[effect.tabId];
  return Boolean(memberMatches(tab, effect) && tab.phase === 'retrying' && tab.retried && validExpiry(tab.repairExpiresAt, now) && (tab.trigger === 'manual' || state.automatic) && samePage(observed, tab.url));
}

export function mayStartNative(state, effect, now) {
  const job = state.jobs[effect.id];
  return Boolean(time(now) && job && job.deadline > now && job.host === effect.request.host && job.members.some(member => {
    const tab = state.tabs[member.tabId];
    return memberMatches(tab, member) && tab.phase === 'probing' && (state.automatic || tab.trigger === 'manual');
  }));
}

export function reduce(previous, event) {
  if (!record(event) || !time(event.now)) return { state: previous, effects: [] };
  const now = event.now;
  const state = structuredClone(previous);
  const effects = [];
  if (event.type === 'native_pending') {
    const job = state.jobs[event.id];
    if (job) finishJob(state, job, 'background_pending', now);
    else for (const candidate of Object.values(state.tabs)) {
      if (candidate.jobId === event.id && candidate.status === 'interrupted') candidate.status = 'background_pending';
    }
  }
  prune(state, now);
  let tab = validTab(event.tabId) ? state.tabs[event.tabId] : undefined;
  switch (event.type) {
    case 'navigate': {
      if (!validTab(event.tabId) || event.frameId !== 0 || event.resourceType !== 'main_frame') break;
      const target = normalizeTarget(event.url);
      if (event.method !== 'GET' || !target || !requestId(event.requestId)) { delete state.tabs[event.tabId]; break; }
      if (tab?.requestId === event.requestId && tab.url === target.url) break;
      const retry = tab?.phase === 'retrying' && tab.url === target.url;
      state.tabs[event.tabId] = { tabId: event.tabId, requestId: event.requestId, ...target, phase: 'loading', status: retry ? 'retrying' : 'loading', eligible: true, attempted: retry, retried: retry, trigger: retry ? tab.trigger : 'auto', updatedAt: now };
      break;
    }
    case 'failed': {
      if (!tab || tab.phase !== 'loading' || event.frameId !== 0 || event.resourceType !== 'main_frame' || event.method !== 'GET' || event.requestId !== tab.requestId || normalizeTarget(event.url)?.url !== tab.url) break;
      tab.phase = 'failed';
      tab.updatedAt = now;
      tab.status = tab.retried ? 'retry_failed' : 'failed';
      // These descriptions are conservative vetoes only. A positive recovery
      // decision always requires independent native probes and a valid receipt.
      if (typeof event.error === 'string' && /ERR_CERT_|ERR_SSL_|ERR_ABORTED|ERR_BLOCKED_BY_|ERR_ACCESS_DENIED|ERR_INVALID_/u.test(event.error)) {
        tab.eligible = false;
        tab.status = 'unsupported';
      }
      if (state.automatic) startRepair(state, tab, 'auto', now, effects);
      break;
    }
    case 'manual':
      if (tab?.phase === 'ready' && !tab.retried && validExpiry(tab.repairExpiresAt, now)) { tab.trigger = 'manual'; requestTabCheck(tab, effects); }
      else if (tab?.phase === 'ready') { tab.phase = 'failed'; tab.status = 'route_expired'; }
      else if (tab) startRepair(state, tab, 'manual', now, effects);
      break;
    case 'set_automatic':
      if (typeof event.value === 'boolean') state.automatic = event.value;
      break;
    case 'native_failed': {
      const job = state.jobs[event.id];
      const failure = ['browser_proxy_unavailable', 'browser_proxy_changed'].includes(event.status) ? event.status : 'native_unavailable';
      if (job) finishJob(state, job, failure, now);
      else for (const candidate of Object.values(state.tabs)) {
        if (candidate.jobId === event.id && candidate.status === 'background_pending') candidate.status = 'interrupted';
      }
      break;
    }
    case 'native_cancelled':
      if (state.jobs[event.id]) finishJob(state, state.jobs[event.id], 'interrupted', now);
      break;
    case 'browser_ingress_changed': {
      const status = event.status === 'browser_proxy_unavailable' ? event.status : 'browser_proxy_changed';
      for (const job of Object.values(state.jobs)) finishJob(state, job, status, now);
      for (const candidate of Object.values(state.tabs)) {
        if (['ready', 'checking', 'retrying'].includes(candidate.phase)) { candidate.phase = 'failed'; candidate.status = status; candidate.updatedAt = now; }
      }
      state.connection = { ...state.connection, status: 'disconnected', connected: false };
      break;
    }
    case 'browser_ingress_activated':
      // Only a definitive no-operation refusal may be retried after the user
      // establishes ingress. Lost/uncertain native replies retain their guard.
      for (const candidate of Object.values(state.tabs)) {
        if (candidate.phase === 'failed' && candidate.status === 'disconnected' && candidate.eligible && !candidate.retried) {
          candidate.attempted = false;
          candidate.status = 'failed';
          candidate.updatedAt = now;
          if (!Object.values(state.jobs).some(job => job.host === candidate.host)) delete state.cooldowns[candidate.host];
        }
      }
      break;
    case 'native_reply': {
      const job = state.jobs[event.id];
      if (!job) {
        for (const candidate of Object.values(state.tabs)) {
          if (candidate.jobId === event.id && candidate.status === 'background_pending') candidate.status = 'finished_no_retry';
        }
        break;
      }
      const status = repairStatus(event.reply, job, now);
      if (status !== 'repaired') { finishJob(state, job, status, now); break; }
      for (const member of job.members) {
        tab = state.tabs[member.tabId];
        if (!memberMatches(tab, member) || tab.phase !== 'probing') continue;
        tab.repairExpiresAt = event.reply.expiresAt;
        tab.updatedAt = now;
        if (state.automatic || tab.trigger === 'manual') requestTabCheck(tab, effects);
        else { tab.phase = 'ready'; tab.status = 'ready_to_retry'; }
      }
      delete state.jobs[event.id];
      break;
    }
    case 'tab_checked':
      if (!memberMatches(tab, event) || tab.phase !== 'checking') break;
      if (!validExpiry(tab.repairExpiresAt, now) || !samePage(event.observed, tab.url)) { tab.phase = 'failed'; tab.status = 'page_changed'; break; }
      if (!state.automatic && tab.trigger !== 'manual') { tab.phase = 'ready'; tab.status = 'ready_to_retry'; break; }
      tab.phase = 'retrying';
      tab.status = 'retrying';
      tab.retried = true;
      tab.updatedAt = now;
      effects.push({ type: 'reload', tabId: tab.tabId, requestId: tab.requestId, url: tab.url, jobId: tab.jobId });
      break;
    case 'reload_cancelled':
    case 'reload_failed':
    case 'reload_ingress_lost':
      if (memberMatches(tab, event) && tab.phase === 'retrying') { tab.phase = 'failed'; tab.status = event.type === 'reload_failed' ? 'retry_failed' : event.type === 'reload_ingress_lost' ? 'browser_proxy_changed' : 'page_changed'; }
      break;
    case 'completed':
      if (tab && tab.requestId === event.requestId) { tab.phase = 'loaded'; tab.status = tab.retried ? 'recovered' : 'loaded'; tab.updatedAt = now; }
      break;
    case 'tab_changed':
      if (tab && (event.force === true || normalizeTarget(event.url)?.url !== tab.url)) delete state.tabs[event.tabId];
      break;
    case 'closed':
      if (validTab(event.tabId)) delete state.tabs[event.tabId];
      break;
    case 'connection':
      state.connection = record(event.connection) && READINESS_STATUSES.has(event.connection.status) ? { status: event.connection.status, enabled: event.connection.enabled === true, connected: event.connection.connected === true, joinable: event.connection.joinable === true } : { status: 'native_unavailable', enabled: false, connected: false };
      break;
    default:
      break;
  }
  prune(state, now);
  return { state, effects };
}

/** This view is safe for extension UI: URL, request IDs and native jobs stay private. */
export function publicView(state, tabId) {
  const tab = state.tabs[tabId];
  return {
    automatic: state.automatic,
    connection: state.connection,
    host: tab?.host ?? null,
    status: tab?.status ?? 'unobserved',
    canRepair: Boolean(tab && !tab.retried && ((tab.phase === 'failed' && tab.eligible && !tab.attempted) || tab.phase === 'ready')),
  };
}

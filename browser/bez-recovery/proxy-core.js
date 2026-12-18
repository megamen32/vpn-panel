/** Pure browser-ingress policy. No Chrome API, clock, storage or native calls. */
export const BYPASS_LIST = Object.freeze([
  '<local>', 'localhost', '*.localhost', '*.local', '*.localdomain', '*.lan',
  '*.internal', '*.home', 'home.arpa', '*.home.arpa', '*.corp',
  '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
  '169.254.0.0/16', '100.64.0.0/10', '[::1]', 'fc00::/7', 'fe80::/10',
]);

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keysAre = (value, names) => record(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

export function validateBrowserProxy(value) {
  if (!keysAre(value, ['scheme', 'host', 'port', 'revision']) || value.scheme !== 'http' || value.host !== '127.0.0.1' || !Number.isSafeInteger(value.port) || value.port < 1024 || value.port > 65535 || typeof value.revision !== 'string' || !/^[a-f0-9]{64}$/u.test(value.revision)) return null;
  return { scheme: 'http', host: '127.0.0.1', port: value.port, revision: value.revision };
}

export function descriptorFromStatus(reply, id) {
  if (!record(reply) || reply.version !== 1 || reply.id !== id || !['ready', 'disconnected'].includes(reply.status) || reply.ok !== (reply.status === 'ready') || reply.enabled !== true || typeof reply.connected !== 'boolean') return null;
  return validateBrowserProxy(reply.browserProxy);
}

export function sameDescriptor(left, right) {
  return Boolean(left && right && left.port === right.port && left.revision === right.revision);
}

export function proxySetting(descriptor) {
  const valid = validateBrowserProxy(descriptor);
  if (!valid) throw new Error('Invalid browser proxy descriptor');
  return { mode: 'fixed_servers', rules: { singleProxy: { scheme: 'http', host: '127.0.0.1', port: valid.port }, bypassList: [...BYPASS_LIST] } };
}

function valueMatches(value, descriptor) {
  if (!validateBrowserProxy(descriptor) || !keysAre(value, ['mode', 'rules']) || value.mode !== 'fixed_servers' || !keysAre(value.rules, ['singleProxy', 'bypassList'])) return false;
  const proxy = value.rules.singleProxy;
  // Chrome documents HTTP as the default when readback omits the scheme.
  if (!(keysAre(proxy, ['scheme', 'host', 'port']) || keysAre(proxy, ['host', 'port'])) || (proxy.scheme ?? 'http') !== 'http' || proxy.host !== '127.0.0.1' || proxy.port !== descriptor.port) return false;
  return Array.isArray(value.rules.bypassList) && value.rules.bypassList.length === BYPASS_LIST.length && BYPASS_LIST.every((rule, index) => value.rules.bypassList[index] === rule);
}

export function ownedProxyMatches(setting, descriptor) {
  return record(setting) && setting.incognitoSpecific !== true && setting.levelOfControl === 'controlled_by_this_extension' && valueMatches(setting.value, descriptor);
}

export function recognizedOwnSetting(setting) {
  const port = setting?.value?.rules?.singleProxy?.port;
  return ownedProxyMatches(setting, { scheme: 'http', host: '127.0.0.1', port, revision: '0'.repeat(64) });
}

export function initialProxyState() {
  return { enabled: false, status: 'off', generation: 0, descriptor: null, configured: false };
}

export function reduceProxy(previous, event) {
  const state = { ...previous };
  if (event.type === 'intent') {
    state.enabled = event.enabled === true;
    state.status = state.enabled ? 'enabling' : 'disabling';
    state.generation++;
  } else if (event.type === 'expected') {
    state.descriptor = validateBrowserProxy(event.descriptor);
  } else if (event.type === 'invalidate' || event.type === 'unavailable') {
    state.status = event.type === 'unavailable' ? 'unavailable' : (state.enabled ? 'checking' : 'off');
    state.generation++;
  } else if (event.type === 'observed') {
    const descriptor = validateBrowserProxy(event.descriptor);
    const setting = event.setting;
    state.configured = setting?.levelOfControl === 'controlled_by_this_extension';
    if (!state.enabled) state.status = state.configured ? 'changed' : 'off';
    else if (!record(setting)) state.status = 'unavailable';
    else if (['not_controllable', 'controlled_by_other_extensions'].includes(setting.levelOfControl)) state.status = 'blocked';
    else if (!descriptor) state.status = 'unavailable';
    else state.status = ownedProxyMatches(setting, descriptor) ? 'ready' : 'changed';
    if ((previous.status === 'ready' && state.status !== 'ready') || (previous.descriptor && descriptor && !sameDescriptor(previous.descriptor, descriptor))) state.generation++;
    state.descriptor = descriptor;
  }
  return state;
}

export function proxyView(state, storageHealthy = true) {
  return { enabled: state.enabled, active: storageHealthy && state.status === 'ready', status: storageHealthy ? state.status : 'storage_unavailable', canDisable: state.enabled || state.configured || !storageHealthy };
}

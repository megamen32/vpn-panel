import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { RoutingRule } from './routing-rules.js';

interface OpenAiLanPolicy {
  schemaVersion: 2;
  preferredCountry: 'auto';
  fallback: 'healthy-tunnel';
  suffixes: string[];
  domains: string[];
}
const file = fileURLToPath(new URL('../deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json', import.meta.url));
const value = JSON.parse(readFileSync(file, 'utf8')) as OpenAiLanPolicy;
const normalizedDomain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
if (value.schemaVersion !== 2 || value.preferredCountry !== 'auto' || value.fallback !== 'healthy-tunnel'
  || !Array.isArray(value.suffixes) || !value.suffixes.length || !Array.isArray(value.domains)
  || [...value.suffixes, ...value.domains].some(domain => typeof domain !== 'string' || !normalizedDomain.test(domain))) {
  throw new Error('invalid canonical OpenAI LAN policy');
}
export const OPENAI_US_LAN_POLICY = Object.freeze({
  preferredCountry: 'auto' as const, fallback: 'healthy-tunnel' as const, suffixes: Object.freeze([...new Set(value.suffixes)]),
  domains: Object.freeze([...new Set(value.domains)]),
});
export function isOpenAiLanHost(host: string): boolean {
  const name = host.toLowerCase().replace(/\.$/, '');
  return OPENAI_US_LAN_POLICY.domains.includes(name)
    || OPENAI_US_LAN_POLICY.suffixes.some(domain => name === domain || name.endsWith('.' + domain));
}
/** LAN DNS directs these names to Smart Edge. The deployed DNS projection
 * uses the vusa tag to identify this edge; its regional exit is selected
 * at runtime by the shared health controller. */
export function applyOpenAiLanPolicy(input: readonly RoutingRule[]): RoutingRule[] {
  const retained: RoutingRule[] = [];
  for (const rule of input) {
    if (rule.id.startsWith('openai-us:')) continue;
    if (rule.match === 'set' || !rule.conditions.includes('internalDns') || !isOpenAiLanHost(rule.text)) {
      retained.push(rule); continue;
    }
    const rest = rule.conditions.filter(condition => condition !== 'internalDns');
    if (rest.length) retained.push({...rule, conditions: rest});
    else retained.push({...rule, through: ['vusa']});
  }
  const defaults: RoutingRule[] = [
    ...OPENAI_US_LAN_POLICY.suffixes.map(text => ({id:'openai-us:suffix:'+text, text,
      match:'suffix' as const, through:['vusa'] as RoutingRule['through'], conditions:['internalDns'] as RoutingRule['conditions']})),
    ...OPENAI_US_LAN_POLICY.domains.map(text => ({id:'openai-us:exact:'+text, text,
      match:'exact' as const, through:['vusa'] as RoutingRule['through'], conditions:['internalDns'] as RoutingRule['conditions']})),
  ];
  return [...defaults, ...retained];
}

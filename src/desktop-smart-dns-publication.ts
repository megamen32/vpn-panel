import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { RoutingRule } from "./routing-rules.js";

export interface ReviewedDesktopSmartDnsPolicy {
  readonly accountId: string;
  // Server-owned, audience-specific receipt; never derived from HTTP input.
  // Review the full ordered selection, because overlapping rules are ordered.
  readonly orderedRuleDigests: readonly string[];
}

interface DesktopPolicy {
  rules: RoutingRule[];
  revision: string;
}

const sha256 = (data: string): string => createHash("sha256").update(data).digest("hex");
const MAX_DESKTOP_RULES = 2_048;
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const LOCAL_SUFFIXES = ["localhost", "local", "lan", "internal", "home.arpa"];

export function desktopRuleDigest(rule: RoutingRule): string {
  return sha256(JSON.stringify([rule.id, rule.text, rule.match, rule.through, rule.conditions]));
}

function externalDomainSelector(text: string): boolean {
  const labels = text.split(".");
  return text.length <= 253 && labels.length > 1
    && labels.every(label => DNS_LABEL.test(label))
    && !isIP(text)
    && !LOCAL_SUFFIXES.some(suffix => text === suffix || text.endsWith(`.${suffix}`));
}

function desktopRule(rule: RoutingRule): RoutingRule | null {
  if (
    !rule.id || rule.id.length > 128 ||
    (rule.match !== "exact" && rule.match !== "suffix") ||
    !rule.conditions.includes("externalDns") ||
    !externalDomainSelector(rule.text) ||
    !rule.through.length || rule.through.length > 2 ||
    new Set(rule.through).size !== rule.through.length ||
    rule.through.some(target => target !== "direct" && target !== "vpn2" && target !== "vusa") ||
    (rule.through.includes("direct") && rule.through.length !== 1)
  ) return null;
  const {id, text, match, through} = rule;
  return {id, text, match, through: [...through], conditions: ["externalDns"]};
}

/**
 * Project only the exact, ordered desktop rules already reviewed for the
 * authenticated principal. "externalDns" and public-looking names are not
 * audience classification. A trusted out-of-band publication is required,
 * and no client registry, metadata or global revision may cross this seam.
 */
export function projectDesktopSmartDnsPolicy(
  authenticatedAccountId: string | null,
  canonical: { readonly rules: readonly RoutingRule[] },
  review: ReviewedDesktopSmartDnsPolicy | null,
): DesktopPolicy | null {
  if (!authenticatedAccountId || review?.accountId !== authenticatedAccountId) return null;
  const approved = review.orderedRuleDigests;
  const approvedDigests = new Set(approved);
  if (!approved.length || approved.length > MAX_DESKTOP_RULES ||
      approvedDigests.size !== approved.length || approved.some(value => !/^[0-9a-f]{64}$/.test(value))) return null;

  const matches = canonical.rules
    .map(rule => ({rule, digest: desktopRuleDigest(rule)}))
    .filter(({digest}) => approvedDigests.has(digest));
  if (matches.length !== approved.length ||
      matches.some(({digest}, index) => digest !== approved[index])) return null;

  const rules = matches.map(({rule}) => desktopRule(rule));
  if (!rules.every((rule): rule is RoutingRule => rule !== null)) return null;
  return {rules, revision: sha256(JSON.stringify(rules))};
}

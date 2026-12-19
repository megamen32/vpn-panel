import { z } from "zod";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const order = z.number().int().positive().safe();
const snapshot = z.object({order,state:digest}).strict();
const legs = ["ipv4-tcp","ipv4-udp","ipv6-tcp","ipv6-udp"] as const;
const witness = z.object({
  candidate:digest, before:snapshot, active:snapshot, restored:snapshot,
  probes:z.array(z.object({leg:z.enum(legs),order,viaExpectedExit:z.boolean()}).strict()).max(4),
}).strict();
export type FullTunWitness = z.infer<typeof witness>;

export function reviewWindowsFullTunWitness(
  gate: Readonly<{candidate:string;full:boolean}> | null, input: unknown,
): string {
  if (gate?.full !== true || !digest.safeParse(gate.candidate).success) return "blocked";
  const parsed=witness.safeParse(input);
  if (!parsed.success) return "malformed";
  const {candidate,before,active,restored,probes}=parsed.data;
  if (candidate !== gate.candidate) return "candidate_mismatch";
  if (active.state === before.state) return "activation_not_witnessed";
  if (restored.state !== before.state) return "restore_mismatch";
  if (new Set(probes.map(p=>p.leg)).size !== legs.length) return "probe_missing";
  if (!probes.every(p=>p.viaExpectedExit)) return "probe_failed";
  if (!(before.order < active.order && active.order < restored.order)
    || new Set(probes.map(p=>p.order)).size !== legs.length
    || probes.some(p=>!(active.order < p.order && p.order < restored.order))) return "event_order";
  return "witness_matches";
}

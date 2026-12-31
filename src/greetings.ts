import { readFileSync } from "node:fs";

/**
 * A greeting is one line of Russian text with the name of the account owner
 * inlined by the selector. The kind decides which pool the line belongs to.
 */
export type GreetingKind =
  | "monday" | "friday" | "weekend" | "morning" | "day" | "evening" | "night" | "general" | "oleg"
  | `holiday-${string}`;

export type Greeting = {
  /** Russian greeting text. May contain {name} and {weekday}. */
  text: string;
  kind: GreetingKind;
};

/** The greeting pools, one list per kind. The Rust server reads the same file. */
export const GREETING_POOLS: Record<GreetingKind, string[]> =
  JSON.parse(readFileSync(new URL("../config/greetings.json", import.meta.url), "utf8"));

/** Every greeting line the panel knows about, in one list. */
export const ALL_GREETINGS: Greeting[] = (Object.entries(GREETING_POOLS) as [GreetingKind, string[]][])
  .flatMap(([kind, lines]) => lines.map(text => ({ kind, text })));

export type TimeOfDay = "night" | "morning" | "day" | "evening";

/**
 * The time-of-day buckets the owner asked for.
 *
 * Night is 22:00-07:00, morning 07:00-12:00, day 12:00-17:00 and evening
 * 17:00-22:00. Three of those four boundaries were named by the owner; the
 * 12:00 morning/day split is an assumption and the first thing to correct if
 * the owner wants a different noon.
 */
export function timeOfDay(hour: number): TimeOfDay {
  if (hour >= 22 || hour < 7) return "night";
  if (hour < 12) return "morning";
  if (hour < 17) return "day";
  return "evening";
}

/**
 * Accounts with a themed pool.
 *
 * The login is matched case-insensitively: the account is created as "Oleg"
 * and the themed lines are written for exactly that person.
 */
const THEMED_LOGINS: Record<string, GreetingKind> = {
  oleg: "oleg",
};

/**
 * How often a themed account gets its themed lines.
 *
 * The joke should be the rule, not the wallpaper: seven times out of ten the
 * themed pool wins, the rest of the time the ordinary pools take over.
 */
const THEMED_CHANCE = 0.7;

/**
 * How often an ordinary account runs into the themed pool.
 *
 * The themed lines are not secret and not private: they are part of the
 * rotation for everybody. For the account they were written for, the pool is
 * bound to the profile and shows up far more often.
 */
const SHARED_THEMED_CHANCE = 0.12;

function pick<T>(items: T[]): T {
  return items[Math.floor(Math.random() * items.length)];
}

/**
 * Pick a greeting line that addresses the person by name when the pool has
 * such a line. A greeting without a name reads like a broadcast, and the
 * panel's own tests expect the name to be part of the line.
 */
function pickLine(pool: string[]): string {
  const addressed = pool.filter((line) => line.includes("{name}"));
  return pick(addressed.length ? addressed : pool);
}

/**
 * Choose the greeting line for an account at a given moment.
 *
 * The weekday wins over the hour: Monday, Friday and the weekend have their
 * own lines, every other day follows the time of day. A themed account keeps
 * its own pool most of the time.
 */
export function pickGreeting(login: string, now: Date = new Date()): string {
  const themed = THEMED_LOGINS[(login || "").toLowerCase()];
  if (themed && Math.random() < THEMED_CHANCE) {
    const themedPool = GREETING_POOLS[themed];
    if (themedPool.length) return pickLine(themedPool);
  }
  // The themed lines are part of the common rotation as well, so every
  // account can run into them.
  if (Math.random() < SHARED_THEMED_CHANCE) {
    const themedPool = GREETING_POOLS.oleg;
    if (themedPool.length) return pickLine(themedPool);
  }

  const hour = now.getHours();
  const day = now.getDay();

  if (day === 1 && Math.random() < 0.4) return pickLine(GREETING_POOLS.monday);
  if (day === 5 && Math.random() < 0.4) return pickLine(GREETING_POOLS.friday);
  if (day === 6 || day === 0) {
    return Math.random() < 0.6
      ? pickLine(GREETING_POOLS.weekend)
      : pickLine(GREETING_POOLS.general);
  }

  const bucket = GREETING_POOLS[timeOfDay(hour)];
  return bucket.length ? pickLine(bucket) : pickLine(GREETING_POOLS.general);
}

/** Fill the placeholders of a greeting with the account name and the weekday. */
export function renderGreeting(text: string, name: string, weekday: string): string {
  return text.replace(/\{name\}/g, name).replace(/\{weekday\}/g, weekday);
}

/**
 * Shared contract for the greeting pools.
 *
 * A greeting is one line of Russian text with the name of the account owner
 * inlined by the selector. The kind decides which pool the line belongs to,
 * so the selection logic can stay independent from the wording.
 */
export type GreetingKind =
  | "monday"
  | "friday"
  | "weekend"
  | "morning"
  | "day"
  | "evening"
  | "night"
  | "general"
  | "oleg";

export type Greeting = {
  /** Russian greeting text. May contain {name} and {weekday}. */
  text: string;
  kind: GreetingKind;
};

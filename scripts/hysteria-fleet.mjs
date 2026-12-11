/** Attempt every independent host once and return failures without retrying. */
export function forEachFleetTarget(targets, runTarget) {
  const failures = [];
  for (const target of targets) {
    try {
      runTarget(target);
    } catch (error) {
      failures.push(error);
    }
  }
  return failures;
}

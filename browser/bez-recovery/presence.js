/** The client cannot look into Chrome, so the extension says that it is here. */
export const HELLO_PAUSE_MS = 60 * 60 * 1000;
/** A client that did not answer is asked again sooner, but not at every page. */
export const HELLO_RETRY_MS = 5 * 60 * 1000;

/** Pure: is it time to speak up again? A changed permission is told at once. */
export function helloDue(last, now, urgent = false) {
  return urgent || !Number.isFinite(last) || last > now || now - last >= HELLO_PAUSE_MS;
}
/** Pure: the moment to remember, so that the next hello comes after the right pause. */
export function helloMark(now, answered) {
  return answered ? now : now - HELLO_PAUSE_MS + HELLO_RETRY_MS;
}
export function helloRequest(id, version, siteAccess) {
  return { version: 1, id, op: 'hello', extension: { version, siteAccess } };
}
/** Pure: the version to load, if the client has laid out another one.
 *  One attempt for each version: a copy loaded from another folder stays as it is. */
export function versionToLoad(reply, id, running, attempted) {
  if (!reply || reply.version !== 1 || reply.id !== id || reply.ok !== true) return null;
  const carried = reply.extensionVersion;
  if (typeof carried !== 'string' || !/^\d{1,5}(\.\d{1,5}){1,3}$/.test(carried)) return null;
  return carried === running || carried === attempted ? null : carried;
}

/** Effects are supplied by the caller. Never rejects: silence is an answer too. */
export function createPresence(io) {
  let running = Promise.resolve();
  const speak = async urgent => {
    const now = io.now();
    if (!helloDue(await io.loadLast(), now, urgent)) return;
    const id = `hello-${now.toString(36)}`;
    await io.saveLast(helloMark(now, false));
    const reply = await io.nativeMessage(helloRequest(id, io.version, await io.hasSiteAccess()));
    if (!reply || reply.id !== id || reply.ok !== true) return;
    await io.saveLast(helloMark(now, true));
    const next = versionToLoad(reply, id, io.version, await io.loadAttempted());
    if (!next) return;
    await io.saveAttempted(next);
    io.reload();
  };
  return (urgent = false) => {
    running = running.then(() => speak(urgent)).catch(() => {});
    return running;
  };
}

import { LIMITS } from './core.js';

/** The client asks the names directly and then through the VPN. */
const STALLED_MS = 25_000;

/** Injectable native-port lifetime adapter. A UI deadline cannot kill a repair. */
export function createNativeTransport(io) {
  let activeRepairs = 0;
  return request => {
    const repair = request.op === 'repair';
    if (repair && activeRepairs >= LIMITS.maxJobs) {
      return Promise.resolve({ version: 1, id: request.id, ok: false, status: 'busy' });
    }
    if (repair) activeRepairs++;
    return new Promise((resolve, reject) => {
      let port;
      let timer;
      let settled = false;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        io.cancel(timer);
        if (repair) activeRepairs--;
        try { port?.disconnect(); } catch { /* Already disconnected. */ }
        if (error) reject(new Error('Native host unavailable'));
        else resolve(value);
      };
      try {
        timer = io.schedule(() => {
          if (settled) return;
          if (repair) {
            // The host may be updating routes. Keep its process/port alive until
            // completion, but revoke this attempt's authority to reload a tab.
            try { io.onStale(request.id); } catch { /* Lifetime is still retained. */ }
          } else {
            finish(true);
          }
        }, repair ? LIMITS.jobMs : request.choice ? LIMITS.choiceMs : request.op === 'stalled' ? STALLED_MS : 10_000);
        port = io.connect();
        port.onMessage.addListener(reply => finish(false, reply));
        port.onDisconnect.addListener(() => {
          try { io.consumeError(); } finally { finish(true); }
        });
        port.postMessage(request);
      } catch { finish(true); }
    });
  };
}

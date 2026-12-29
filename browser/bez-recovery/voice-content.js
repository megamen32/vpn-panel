(() => {
  let session;
  window.addEventListener('bez-voice', event => {
    if (location.origin !== 'https://claude.ai' || typeof event.detail !== 'string' || event.detail.length > 2048) return;
    let voice;
    try { voice = JSON.parse(event.detail); } catch { return; }
    if (voice === null) return session?.disconnect();
    const {ips, username, key} = voice;
    if (!Array.isArray(ips) || !ips.length || ips.length > 8 || !ips.every(ip => typeof ip === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip))) return;
    if ([username,key].some(v => v !== undefined && (typeof v !== 'string' || v.length > 513))) return;
    session?.disconnect();
    const port = session = chrome.runtime.connect({name:'voice'});
    port.postMessage({ips, username, key});
  });
})();

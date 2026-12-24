(() => {
  const root = document.getElementById('user-detail');
  const api = root.dataset.api;
  const form = document.getElementById('user-settings-form');
  form.oninput = () => { document.getElementById('edit-state').textContent = 'Unsaved changes'; };
  form.onsubmit = () => !form.elements.password.value || confirm('Replace this user’s password?');
  root.querySelectorAll('[data-action]').forEach(button => {
    button.onclick = async () => {
      const [path, scope] = button.dataset.action.split('?');
      const warning = !path ? 'Delete this account and its subscriptions permanently?' : path === '/rotate-token' ? 'Invalidate all existing subscription links?' : button.textContent + '?';
      if (!confirm(warning)) return;
      const data = scope ? {scope} : {};
      if (path === '/happ/update-limit') {
        const n = prompt('Device limit (1–100)');
        if (n === null) return;
        data.installLimit = Number(n);
      }
      button.disabled = true;
      try {
        if (path) { await postJson(api + path, data); location.reload(); }
        else { await deleteJson(api); location.assign('/admin'); }
      } catch (e) { button.disabled = false; alert(e.message || 'Operation failed'); }
    };
  });
  const list = document.getElementById('individual-links');
  fetch(api + '/links').then(r => r.ok ? r.json() : Promise.reject()).then(({links}) => {
    links.forEach(link => {
      const button = document.createElement('button');
      button.className = 'btn btn-secondary btn-sm';
      button.textContent = link.label + (link.available ? ' · Copy' : ' · ' + link.reason);
      button.disabled = !link.available;
      button.onclick = () => copyText(link.url);
      list.append(button);
    });
  }).catch(() => { list.textContent = 'Individual links unavailable'; });
})();

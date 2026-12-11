import { escapeHtml } from "./html.js";
import type { HaosPolicyDeliveryStatus } from "./haos-policy-sync.js";

export function smartDnsDeliveryHtml(status:HaosPolicyDeliveryStatus): string {
  const labels = {pending:"Saved; waiting for delivery",applying:"Applying policy",applied:"Applied on HAOS and standby",failed:"Delivery failed",disabled:"Automatic delivery disabled"};
  const confirmed = (target:"haos"|"standby") => status.state === "applied" && status.targets?.[target]?.appliedPolicyRevision === status.desiredRevision;
  return `<section class="card" id="policy-delivery" aria-live="polite">
    <div class="card-header"><h3>Policy delivery</h3><span class="tag ${status.state === "applied" ? "tag-success" : "tag-warning"}" id="policy-delivery-state">${labels[status.state]}</span></div>
    <p id="policy-delivery-targets">HAOS: ${confirmed("haos") ? "confirmed" : "unconfirmed"} · Standby: ${confirmed("standby") ? "confirmed" : "unconfirmed"}</p>
    <p id="policy-delivery-error">${escapeHtml(status.error || "")}</p>
    <p>Last update: ${escapeHtml(status.updatedAt)}</p>
    <p>Saving stores the routing rules. Delivery is confirmed only when both DNS gateways acknowledge these rules.</p>
    <form method="post" action="/api/admin/smart-dns/apply"><input type="hidden" name="revision" value="${escapeHtml(status.desiredRevision)}"><button class="btn btn-secondary btn-sm" type="submit">Retry delivery</button></form>
  </section>
  <script>
  (function () {
    const labels = ${JSON.stringify(labels)};
    const revision = ${JSON.stringify(status.desiredRevision)};
    async function refresh() {
      try {
        const response = await fetch('/api/admin/smart-dns/delivery', {cache:'no-store'});
        if (!response.ok) throw new Error('Delivery status is unavailable');
        const status = await response.json();
        if (status.desiredRevision !== revision) {
          document.getElementById('policy-delivery-state').textContent = 'Newer rules were saved. Reload before editing.';
          return;
        }
        const state = document.getElementById('policy-delivery-state');
        state.textContent = labels[status.state] || 'Delivery unconfirmed';
        state.className = 'tag ' + (status.state === 'applied' ? 'tag-success' : 'tag-warning');
        const confirmed = (target) => status.state === 'applied' && status.targets && status.targets[target] && status.targets[target].appliedPolicyRevision === revision;
        document.getElementById('policy-delivery-targets').textContent = 'HAOS: ' + (confirmed('haos') ? 'confirmed' : 'unconfirmed') + ' · Standby: ' + (confirmed('standby') ? 'confirmed' : 'unconfirmed');
        document.getElementById('policy-delivery-error').textContent = status.error || '';
        if (status.state === 'pending' || status.state === 'applying') setTimeout(refresh, 3000);
      } catch (_) {
        document.getElementById('policy-delivery-error').textContent = 'Could not refresh delivery status. Reload to check again.';
      }
    }
    if (${JSON.stringify(status.state)} === 'pending' || ${JSON.stringify(status.state)} === 'applying') setTimeout(refresh, 3000);
  }());
  </script>`;
}

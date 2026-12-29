
    function syncAllHwids() {
      if (!confirm('Sync HWIDs from Happ for all users? This may take a moment.')) return;
      postJson('/api/admin/happ/sync-all-hwids', {}).then(r => {
        showToast('Synced ' + r.synced + ' HWIDs from ' + r.total_installs + ' installs' + (r.errors > 0 ? ' (' + r.errors + ' errors)' : ''));
        setTimeout(() => location.reload(), 1500);
      }).catch(e => alert('Error: ' + e.message));
    }
    function bulkGrant(scope) {
      const msg = scope === 'all'
        ? 'Grant ALL endpoints to ALL users? This overrides the working-set filter.'
        : 'Grant only WORKING endpoints to non-privileged users (full-access accounts get all)?';
      if (!confirm(msg)) return;
      postJson('/api/admin/clients/grant-' + scope, {}).then(r => {
        showToast('Granted ' + r.granted + ' profile rows across ' + r.users + ' users');
        setTimeout(() => location.reload(), 1200);
      }).catch(e => alert('Error: ' + e.message));
    }
    function checkEndpointHealth() {
      const btn = document.getElementById('check-health-btn');
      if (btn) { btn.disabled = true; btn.textContent = 'Starting...'; }
      postJson('/api/admin/endpoint-health/check', {}).then(r => {
        showToast('Quick check started — testing Telegram via all endpoints (~30s)');
        pollQuickCheckStatus();
      }).catch(e => {
        if (e.message && e.message.includes('already running')) {
          showToast('Quick check already running...');
          pollQuickCheckStatus();
        } else {
          if (btn) { btn.disabled = false; btn.textContent = 'Quick Check'; }
          alert('Error: ' + e.message);
        }
      });
    }
    function pollQuickCheckStatus() {
      const btn = document.getElementById('check-health-btn');
      const startTime = Date.now();
      const poll = () => {
        fetch('/api/admin/endpoint-health/check/status', { headers: { 'Accept': 'application/json' } })
          .then(r => r.json())
          .then(data => {
            if (!data.running) {
              showToast('Quick check complete!');
              setTimeout(() => location.reload(), 1000);
            } else {
              const elapsed = Math.floor((Date.now() - startTime) / 1000);
              if (btn) { btn.textContent = 'Checking (' + elapsed + 's)...'; }
              setTimeout(poll, 3000);
            }
          })
          .catch(() => setTimeout(poll, 3000));
      };
      setTimeout(poll, 3000);
    }
    function runBenchmark() {
      const btn = document.getElementById('run-bench-btn');
      if (!confirm('Run full benchmark on VPS? This takes 2-5 minutes and tests all endpoints through Xray.')) return;
      if (btn) { btn.disabled = true; btn.textContent = 'Starting...'; }
      postJson('/api/admin/endpoint-health/benchmark', {}).then(r => {
        if (btn) { btn.textContent = 'Running...'; }
        showToast('Benchmark started on VPS — results will appear automatically');
        pollBenchmarkStatus();
      }).catch(e => {
        if (e.message && e.message.includes('already running')) {
          showToast('Benchmark already running, waiting for results...');
          pollBenchmarkStatus();
        } else {
          if (btn) { btn.disabled = false; btn.textContent = 'Run Benchmark'; }
          alert('Error: ' + e.message);
        }
      });
    }
    function pollBenchmarkStatus() {
      const btn = document.getElementById('run-bench-btn');
      const poll = () => {
        fetch('/api/admin/endpoint-health/benchmark/status', { headers: { 'Accept': 'application/json' } })
          .then(r => r.json())
          .then(data => {
            if (!data.running) {
              showToast('Benchmark complete!');
              setTimeout(() => location.reload(), 1000);
            } else {
              if (btn) { btn.textContent = 'Running (' + Math.floor((Date.now() - benchmarkStart) / 1000) + 's)...'; }
              setTimeout(poll, 5000);
            }
          })
          .catch(() => setTimeout(poll, 5000));
      };
      window.benchmarkStart = Date.now();
      setTimeout(poll, 5000);
    }

    // ─── Probe Results ─────────────────────────────────────────────
    const PROBE_SITES = ['chatgpt.com','youtube.com','telegram.org','instagram.com','discord.com','whatsapp.com'];
    const PROBE_SITE_LABELS = {'chatgpt.com':'ChatGPT','youtube.com':'YouTube','telegram.org':'Telegram','instagram.com':'Instagram','discord.com':'Discord','whatsapp.com':'WhatsApp'};

    function runProbe() {
      const btn = document.getElementById('run-probe-btn');
      const node = document.getElementById('probe-node').value;
      const engine = document.getElementById('probe-engine').value;
      if (btn) { btn.disabled = true; btn.textContent = 'Starting...'; }

      // Clear previous logs
      const logsDiv = document.getElementById('probe-logs');
      if (logsDiv) { logsDiv.innerHTML = ''; logsDiv.style.display = 'block'; }
      document.getElementById('probe-status').textContent = 'Starting probe...';

      fetch('/api/admin/probe/run?node=' + encodeURIComponent(node) + '&engine=' + encodeURIComponent(engine), {
        method: 'POST', credentials: 'include'
      }).then(r => r.json()).then(data => {
        if (data.error) {
          if (btn) { btn.disabled = false; btn.textContent = 'Run Probe'; }
          if (logsDiv) logsDiv.style.display = 'none';
          alert('Error: ' + data.error);
          return;
        }
        if (btn) { btn.textContent = 'Running...'; }
        document.getElementById('probe-status').textContent = 'Probe running (PID ' + data.pid + ')... Streaming logs below.';

        // Start SSE log streaming
        streamProbeLogs();
        pollProbeStatus();
      }).catch(e => {
        if (btn) { btn.disabled = false; btn.textContent = 'Run Probe'; }
        if (logsDiv) logsDiv.style.display = 'none';
        alert('Failed: ' + e.message);
      });
    }

    function streamProbeLogs() {
      const logsDiv = document.getElementById('probe-logs');
      if (!logsDiv) return;

      const eventSource = new EventSource('/api/admin/probe/logs');

      eventSource.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);

          if (data.type === 'init' || data.type === 'logs') {
            // Append new logs
            for (const log of data.logs) {
              const line = document.createElement('div');
              line.style.marginBottom = '2px';

              // Color-code different log types
              if (log.includes('[OK]') || log.includes('✓')) {
                line.style.color = 'var(--success)';
              } else if (log.includes('[FAIL]') || log.includes('✗') || log.includes('ERROR')) {
                line.style.color = 'var(--error)';
              } else if (log.includes('[WARN]')) {
                line.style.color = 'var(--warning)';
              } else if (log.includes('[DONE]')) {
                line.style.color = 'var(--success)';
                line.style.fontWeight = 'bold';
                line.style.marginTop = '8px';
              }

              line.textContent = log;
              logsDiv.appendChild(line);
            }

            // Auto-scroll to bottom
            logsDiv.scrollTop = logsDiv.scrollHeight;
          }

          if (data.type === 'done') {
            eventSource.close();
          }
        } catch (e) {
          console.error('Failed to parse log:', e);
        }
      };

      eventSource.onerror = (err) => {
        console.error('SSE connection error:', err);
        eventSource.close();
      };

      // Store reference to close later if needed
      window._probeEventSource = eventSource;
    }

    function pollProbeStatus() {
      const btn = document.getElementById('run-probe-btn');
      const poll = () => {
        fetch('/api/admin/probe/status', { credentials: 'include' })
          .then(r => r.json())
          .then(data => {
            if (data.status === 'running') {
              const elapsed = data.started_at ? Math.floor((Date.now() - new Date(data.started_at).getTime()) / 1000) : 0;
              if (btn) { btn.textContent = 'Running (' + elapsed + 's)...'; }
              document.getElementById('probe-status').textContent = 'Probe running (PID ' + data.pid + ')... ' + elapsed + 's elapsed';
              setTimeout(poll, 5000);
            } else {
              if (btn) { btn.disabled = false; btn.textContent = 'Run Probe'; }
              document.getElementById('probe-status').textContent = 'Probe complete.';
              showToast('Probe complete!');
              loadProbeResults();
            }
          })
          .catch(() => setTimeout(poll, 5000));
      };
      setTimeout(poll, 5000);
    }

    function loadProbeResults() {
      fetch('/api/admin/probe/results', { credentials: 'include' })
        .then(r => r.json())
        .then(data => {
          const container = document.getElementById('probe-results-container');
          if (!data.results || data.results.length === 0) {
            container.innerHTML = '<div style="color:var(--text-muted);font-size:13px;padding:8px 0">No probe results yet. Run a probe to test endpoints.</div>';
            return;
          }
          container.innerHTML = renderProbeResults(data.results);
        })
        .catch(e => {
          document.getElementById('probe-results-container').innerHTML = '<div style="color:var(--error)">Failed to load: ' + e.message + '</div>';
        });
    }

    function renderProbeResults(results) {
      // Show most recent result first
      const latest = results[0];
      if (!latest || !latest.endpoints) return '<div style="color:var(--text-muted)">No data</div>';

      const header = '<div style="font-size:11px;color:var(--text-muted);margin-bottom:8px">' +
        'Tested from: <strong style="color:var(--text)">' + escapeHtml(latest.node || '?') + '</strong>' +
        (latest.network_ip ? ' (' + escapeHtml(latest.network_ip) + ')' : '') +
        ' &nbsp;|&nbsp; Engine: <strong style="color:var(--text)">' + escapeHtml(latest.engine || '?') + '</strong>' +
        ' &nbsp;|&nbsp; ' + escapeHtml(latest.timestamp ? new Date(latest.timestamp).toLocaleString() : '') +
        '</div>';

      // Build table
      const siteHeaders = PROBE_SITES.map(s => '<th style="font-size:10px;text-align:center;min-width:60px">' + (PROBE_SITE_LABELS[s] || s) + '</th>').join('');
      let rows = '';
      for (const ep of latest.endpoints) {
        const tcpIcon = ep.tcp_reachable ? '<span style="color:var(--success)">✓</span>' : '<span style="color:var(--error)">✗</span>';
        const tunnelIcon = ep.tunnel_up ? '<span style="color:var(--success)">✓</span>' : '<span style="color:var(--error)">✗</span>';
        const exitIp = ep.exit_ip || '—';
        const speed = ep.speed_mbps ? parseFloat(ep.speed_mbps).toFixed(1) + ' Mbps' : '—';
        const largeTransfer = ep.large_transfer_ok
          ? '<span style="color:var(--success)">' + (ep.large_transfer_mbps ? parseFloat(ep.large_transfer_mbps).toFixed(1) : '0') + ' Mbps</span>'
          : '<span style="color:var(--error)">' + (ep.large_transfer_mbps ? parseFloat(ep.large_transfer_mbps).toFixed(1) : '0') + ' Mbps</span>';

        const siteCells = PROBE_SITES.map(siteUrl => {
          const siteResult = (ep.sites || []).find(s => s.url === siteUrl);
          if (!siteResult) return '<td style="text-align:center;background:var(--bg-elevated)">—</td>';
          const code = siteResult.http_code || 0;
          const ms = siteResult.latency_ms || 0;
          const isOk = code === 200;
          const isSlow = ms > 2000;
          const bg = isOk && !isSlow ? 'rgba(34,197,94,0.15)' : isOk && isSlow ? 'rgba(234,179,8,0.15)' : 'rgba(239,68,68,0.15)';
          const color = isOk && !isSlow ? 'var(--success)' : isOk && isSlow ? 'var(--warning)' : 'var(--error)';
          return '<td style="text-align:center;background:' + bg + ';color:' + color + ';font-size:10px;font-weight:600">' +
            (code === 0 ? '×' : code + '<br><span style="font-weight:400;opacity:.7">' + ms + 'ms</span>') + '</td>';
        }).join('');

        rows += '<tr>' +
          '<td style="font-weight:600;font-size:12px;white-space:nowrap">' + escapeHtml(ep.id || '?') + '</td>' +
          '<td style="text-align:center">' + tcpIcon + '</td>' +
          '<td style="text-align:center">' + tunnelIcon + '</td>' +
          '<td style="font-size:11px;font-family:monospace">' + escapeHtml(exitIp) + '</td>' +
          siteCells +
          '<td style="text-align:right;font-size:11px">' + speed + '</td>' +
          '<td style="text-align:right;font-size:11px">' + largeTransfer + '</td>' +
          '</tr>';
      }

      return header + '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:12px">' +
        '<thead><tr style="border-bottom:2px solid var(--border)">' +
        '<th style="text-align:left;padding:4px 8px">Endpoint</th>' +
        '<th style="text-align:center;padding:4px">TCP</th>' +
        '<th style="text-align:center;padding:4px">Tunnel</th>' +
        '<th style="text-align:left;padding:4px">Exit IP</th>' +
        siteHeaders +
        '<th style="text-align:right;padding:4px">Speed</th>' +
        '<th style="text-align:right;padding:4px">10MB</th>' +
        '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    }

    function escapeHtml(s) {
      const d = document.createElement('div');
      d.textContent = s;
      return d.innerHTML;
    }

    // Load probe results on page load
    loadProbeResults();

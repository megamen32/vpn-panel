-- Diagnostic throughput, not the user's line speed or live transfer rate.
SELECT a.id::text,
       to_char(heartbeat.seen AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI "UTC"'),
       measured.speed,
       to_char(measured.checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI "UTC"')
FROM accounts a JOIN vpn_clients v ON v.account_id = a.id
LEFT JOIN LATERAL (
    SELECT max(d.last_seen) AS seen
    FROM bez_device_status d WHERE d.account_id = a.id
) heartbeat ON true
LEFT JOIN LATERAL (
    SELECT r.checked_at, sample.speed
    FROM bez_endpoint_reports r
    CROSS JOIN LATERAL (
        SELECT max(CASE
            WHEN s->'reachable' = 'true'::jsonb AND jsonb_typeof(s->'speedMbps') = 'number'
            THEN (s->>'speedMbps')::double precision END) AS speed
        FROM jsonb_array_elements(r.samples) s
    ) sample
    WHERE r.account_id = a.id AND sample.speed > 0
    ORDER BY r.checked_at DESC, r.installation
    LIMIT 1
) measured ON true
WHERE a.role = 'user' AND (heartbeat.seen IS NOT NULL OR measured.speed IS NOT NULL)

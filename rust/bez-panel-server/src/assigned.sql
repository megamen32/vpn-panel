WITH results AS (
    SELECT endpoint_id,
        count(*) FILTER(WHERE nullif(payload->>'error','') IS NULL) AS effective,
        count(*) FILTER(WHERE (payload->>'eligible')::boolean) AS passed
    FROM vpn_test_events WHERE event_type='endpoint_finished' AND endpoint_id IS NOT NULL
      AND event_timestamp>=now()-interval '3 days' GROUP BY endpoint_id
), speeds AS (
    SELECT endpoint_id,round((percentile_cont(0.5) WITHIN GROUP (ORDER BY
        coalesce(nullif(payload->>'latencyMs','')::numeric,nullif(payload->>'latency_ms','')::numeric)))::numeric)::float8 AS median
    FROM vpn_test_events WHERE event_type='stage_finished' AND stage='telegram'
      AND event_timestamp>=now()-interval '3 days' GROUP BY endpoint_id
)
SELECT row_to_json(row)::text FROM (
    SELECT e.id,e.label,e.kind,e.address,e.port,e.sort_order,e.config,
        h.latency_ms,h.pass_count,h.fail_count,floor(extract(epoch FROM h.checked_at)*1000)::bigint AS checked,
        r.effective,round(100.0*r.passed/nullif(r.effective,0),1)::float8 AS reliability,s.median
    FROM client_profiles cp JOIN endpoints e ON e.id=cp.endpoint_id
    LEFT JOIN endpoint_health h ON h.endpoint_id=e.id
    LEFT JOIN results r ON r.endpoint_id=e.id LEFT JOIN speeds s ON s.endpoint_id=e.id
    WHERE cp.client_id=$1 AND e.enabled ORDER BY e.sort_order,e.id
) row

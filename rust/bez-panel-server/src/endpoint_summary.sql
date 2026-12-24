-- Both aggregates see the same snapshot. The empty grouping set also covers new endpoints.
WITH events AS (
    SELECT event_type, stage, payload,
           jsonb_build_object('targetId',target_id,'networkClass',network_class,'client',client,
               'accessMethod',access_method,'wireMethod',wire_method,'hostRole',host_role) AS dimensions
    FROM vpn_test_events
    WHERE endpoint_id=$1 AND event_timestamp >= now()-$2::int*interval '1 day'
      AND event_type IN ('endpoint_finished','stage_finished')
), totals AS (
    SELECT dimensions, count(*) AS total,
           count(*) FILTER (WHERE (payload->>'eligible')::boolean) AS passed,
           count(*) FILTER (WHERE nullif(payload->>'error','') IS NOT NULL) AS errors
    FROM events WHERE event_type='endpoint_finished'
    GROUP BY GROUPING SETS ((), (dimensions))
), measurements AS (
    SELECT dimensions, stage, payload,
           coalesce(nullif(payload->>'latencyMs','')::numeric,nullif(payload->>'latency_ms','')::numeric) AS ms,
           nullif(payload->>'mbps','')::numeric AS mbps
    FROM events WHERE event_type='stage_finished' AND stage IS NOT NULL
), stages AS (
    SELECT dimensions, stage, jsonb_build_object(
        'stageId',stage,'total',count(*),
        'passed',count(*) FILTER (WHERE coalesce((payload->>'contentOk')::boolean,(payload->>'content_ok')::boolean,(payload->>'ok')::boolean)),
        'reachable',count(*) FILTER (WHERE coalesce((payload->>'reachable')::boolean,(payload->>'ok')::boolean)),
        'meanMs',round(avg(ms)),
        'medianMs',round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ms))::numeric),
        'p95Ms',round((percentile_cont(0.95) WITHIN GROUP (ORDER BY ms))::numeric),
        'meanMbps',round(avg(mbps),2),
        'medianMbps',round((percentile_cont(0.5) WITHIN GROUP (ORDER BY mbps))::numeric,2),
        'p95Mbps',round((percentile_cont(0.95) WITHIN GROUP (ORDER BY mbps))::numeric,2)) AS stats
    FROM measurements GROUP BY GROUPING SETS ((stage),(dimensions,stage))
), results AS (
    SELECT dimensions,coalesce(dimensions,'{}') || jsonb_build_object(
        'endpointId',$1::text,'totalObservations',total,'passed',passed,'runnerErrors',errors,
        'score',round(100.0*passed/nullif(total-errors,0),1),
        'effectiveObservations',total-errors,'endpointFailures',total-errors-passed,
        'stages',coalesce((SELECT jsonb_agg(stats ORDER BY stage) FROM stages s
            WHERE s.dimensions IS NOT DISTINCT FROM t.dimensions),'[]')) AS item
    FROM totals t
)
SELECT json_build_object('endpointId',$1::text,'windowDays',$2::int,
    'summary',(SELECT item FROM results WHERE dimensions IS NULL),
    'matrix',coalesce(jsonb_agg(item ORDER BY (item->>'score')::numeric DESC NULLS LAST,
        item->>'targetId',item->>'client',item->>'accessMethod',item->>'wireMethod')
        FILTER (WHERE dimensions IS NOT NULL),'[]'))::text FROM results

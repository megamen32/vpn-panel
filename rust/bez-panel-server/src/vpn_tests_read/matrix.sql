with endpoint_results as (
       select target_id, network_class, client, access_method, wire_method, host_role,
              count(*)::int as total_observations,
              count(*) filter (where coalesce((payload->>'eligible')::boolean, false))::int as passed,
              count(*) filter (where nullif(payload->>'error', '') is not null)::int as runner_errors
         from vpn_test_events
        where event_type = 'endpoint_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
        group by target_id, network_class, client, access_method, wire_method, host_role
     ), stage_aggregates as (
       select target_id, network_class, client, access_method, wire_method, host_role, stage,
              count(*)::int as total,
              count(*) filter (where coalesce((payload->>'contentOk')::boolean, (payload->>'content_ok')::boolean, (payload->>'ok')::boolean, false))::int as passed,
              count(*) filter (where coalesce((payload->>'reachable')::boolean, (payload->>'ok')::boolean, false))::int as reachable,
              round(avg(coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)))::int as mean_ms,
              round((percentile_cont(0.5) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as median_ms,
              round((percentile_cont(0.95) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as p95_ms,
              round(avg(nullif(payload->>'mbps', '')::numeric), 2)::float8 as mean_mbps,
              round((percentile_cont(0.5) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as median_mbps,
              round((percentile_cont(0.95) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as p95_mbps
         from vpn_test_events
        where event_type = 'stage_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
        group by target_id, network_class, client, access_method, wire_method, host_role, stage
     )
     select $1::text as endpoint_id,
            e.target_id, e.network_class, e.client, e.access_method, e.wire_method, e.host_role,
            round((100.0 * e.passed / nullif(e.total_observations - e.runner_errors, 0))::numeric, 1)::float8 as score,
            e.total_observations,
            e.passed,
            (e.total_observations - e.runner_errors)::int as effective_observations,
            (e.total_observations - e.runner_errors - e.passed)::int as endpoint_failures,
            e.runner_errors,
            coalesce(jsonb_agg(jsonb_build_object(
              'stageId', s.stage,
              'total', s.total,
              'passed', s.passed,
              'reachable', s.reachable,
              'meanMs', s.mean_ms,
              'medianMs', s.median_ms,
              'p95Ms', s.p95_ms,
              'meanMbps', s.mean_mbps,
              'medianMbps', s.median_mbps,
              'p95Mbps', s.p95_mbps
            ) order by s.stage) filter (where s.stage is not null), '[]'::jsonb) as stage_stats
       from endpoint_results e
       left join stage_aggregates s using (target_id, network_class, client, access_method, wire_method, host_role)
      group by e.target_id, e.network_class, e.client, e.access_method, e.wire_method, e.host_role,
               e.total_observations, e.passed, e.runner_errors
      order by score desc nulls last, e.target_id, e.client, e.access_method, e.wire_method

SELECT row_to_json(scores)::text FROM (
with endpoint_results as (
       select endpoint_id,
              count(*)::int as total_observations,
              count(*) filter (where coalesce((payload->>'eligible')::boolean, false))::int as passed,
              count(*) filter (where nullif(payload->>'error', '') is not null)::int as runner_errors
         from vpn_test_events
        where event_type = 'endpoint_finished'
          and endpoint_id is not null
          and event_timestamp >= now() - (3 * interval '1 day')
        group by endpoint_id
     ), stage_results as (
       select endpoint_id,
              coalesce(
                nullif(payload->>'latencyMs', '')::numeric,
                nullif(payload->>'latency_ms', '')::numeric
              ) as latency_ms
         from vpn_test_events
        where event_type = 'stage_finished'
          and stage = 'telegram'
          and endpoint_id is not null
          and event_timestamp >= now() - (3 * interval '1 day')
     ), stage_aggregates as (
       select endpoint_id,
              round((percentile_cont(0.5) within group (order by latency_ms)
                filter (where latency_ms is not null))::numeric)::int as telegram_median_ms,
              round((percentile_cont(0.95) within group (order by latency_ms)
                filter (where latency_ms is not null))::numeric)::int as telegram_p95_ms
         from stage_results
        group by endpoint_id
     )
     select e.endpoint_id,
            round((100.0 * e.passed / nullif(e.total_observations - e.runner_errors, 0))::numeric, 1)::float8 as score,
            e.passed,
            (e.total_observations - e.runner_errors)::int as effective_observations,
            (e.total_observations - e.runner_errors - e.passed)::int as endpoint_failures,
            e.runner_errors,
            s.telegram_median_ms,
            s.telegram_p95_ms
       from endpoint_results e
       left join stage_aggregates s using (endpoint_id)
      order by score desc nulls last, endpoint_id
) scores

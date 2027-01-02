WITH bounds AS (
  SELECT (now() AT TIME ZONE 'Europe/Moscow')::date AS today
), totals AS (
  SELECT sum(up) FILTER (WHERE day = today) AS today_up,
         sum(down) FILTER (WHERE day = today) AS today_down,
         sum(up) AS month_up, sum(down) AS month_down
  FROM bez_traffic_daily, bounds
  WHERE account_id = $1 AND day BETWEEN today - 29 AND today
), health AS (
  SELECT count(*) FILTER (WHERE s.last_success IS NULL OR s.failed OR
                         s.last_success < now() - interval '3 minutes') AS unavailable,
         count(s.last_success) AS sampled,
         min(s.first_success) AS initial,
         max(s.last_success) AS latest
  FROM unnest($2::text[]) k(source) LEFT JOIN bez_traffic_sources s USING(source)
)
SELECT json_build_object(
  'mixed', $3::boolean,
  'unavailable', unavailable, 'sampled', sampled,
  'todayUp', coalesce(today_up, 0)::text, 'todayDown', coalesce(today_down, 0)::text,
  'monthUp', coalesce(month_up, 0)::text, 'monthDown', coalesce(month_down, 0)::text,
  'history', month_up IS NOT NULL, 'todayHistory', today_up IS NOT NULL,
  'initial', to_char(initial AT TIME ZONE 'Europe/Moscow','YYYY-MM-DD HH24:MI:SS'),
  'updated', to_char(latest AT TIME ZONE 'Europe/Moscow','YYYY-MM-DD HH24:MI:SS'),
  'gap', EXISTS(SELECT 1 FROM bez_traffic_gaps, bounds WHERE day BETWEEN today - 29 AND today)
)::text FROM totals, health

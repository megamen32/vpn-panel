WITH owned AS (
  SELECT xray_uuid FROM vpn_clients
  UNION
  SELECT xray_uuid FROM xray_deleted_clients
), assigned AS (
  SELECT vc.xray_uuid::text AS id, vc.id AS key, a.login,
         jsonb_agg(cp.endpoint_id ORDER BY cp.endpoint_id) AS endpoints
    FROM vpn_clients vc
    JOIN accounts a ON a.id = vc.account_id
    JOIN client_profiles cp ON cp.client_id = vc.id
    JOIN endpoints e ON e.id = cp.endpoint_id
   WHERE vc.enabled AND a.enabled AND e.enabled AND (e.kind IN ('', 'vless') OR e.kind LIKE 'vless-%')
   GROUP BY vc.xray_uuid, vc.id, a.login
)
SELECT jsonb_build_object(
  'owned', coalesce((SELECT jsonb_agg(xray_uuid) FROM owned), '[]'::jsonb),
  'clients', coalesce((SELECT jsonb_agg(assigned ORDER BY id) FROM assigned), '[]'::jsonb)
);

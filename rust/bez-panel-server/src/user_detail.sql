SELECT json_build_object(
 'install',(SELECT row_to_json(i) FROM happ_installs i WHERE account_id=$1),
 'hwids',(SELECT json_agg(h ORDER BY last_seen_at DESC) FROM happ_hwids h WHERE account_id=$1),
 'devices',(SELECT json_agg(d) FROM (SELECT installation,state,last_seen,last_seen>now()-interval '5 minutes' AS online
    FROM bez_device_status WHERE account_id=$1 AND last_seen>now()-interval '30 days' ORDER BY last_seen DESC LIMIT 20) d),
 'reports',(SELECT json_agg(r) FROM (SELECT installation,checked_at,strategy,samples FROM bez_endpoint_reports
    WHERE account_id=$1 ORDER BY checked_at DESC LIMIT 20) r),
 'support',(SELECT json_agg(s) FROM (SELECT device_id,installation,device_state,consent_until,
    lease_until>now() AND consent_until>now() AS available,
    (SELECT action||' · '||coalesce(result,CASE WHEN expires_at<=now() THEN 'expired' WHEN claimed_at IS NOT NULL THEN 'accepted' ELSE 'pending' END)
     FROM bez_support_requests r WHERE r.account_id=$1 AND r.device_id=d.device_id ORDER BY created_at DESC LIMIT 1) AS last_action
    FROM bez_support_devices d WHERE account_id=$1 AND last_seen>now()-interval '7 days' ORDER BY last_seen DESC LIMIT 20) s)
)::text

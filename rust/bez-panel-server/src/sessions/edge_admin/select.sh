set -euo pipefail
sudo python3 - <<'PY'
import json
p='${SMART_DNS_CONFIG}'
c=json.load(open(p))
public=c.setdefault('edgeProfiles',{}).setdefault('public',{})
public.update({'enabled': True, 'ipv4': '${t.publicIp}', 'ipv4s': ['${t.publicIp}'], 'ttl': 60})
c.pop('smartEdge',None)
open(p,'w').write(json.dumps(c,indent=2,ensure_ascii=False)+'\n')
print(public)
PY
sudo systemctl restart ${SMART_DNS_SERVICE}
sudo systemctl status ${SMART_DNS_SERVICE} --no-pager -n 15

#!/usr/bin/env python3
"""Pure scoped conversion of HAOS special-site SNI away from HAProxy on100.

Only two known ownership blocks can change. All other HAOS ingress, auth,
regional VPN, router, special-management and portable-web blocks are untouched.
"""
import argparse
from pathlib import Path

OLD_ROUTES = (
    '    # Keep only legacy special TLS listeners on the compatibility hop.\n'
    '    acl public_special_site req.ssl_sni -i search.example.com tgb.example.com test.auto-gram.ru gen.example.com dns.example.com msg.example.com\n'
    '    acl public_special_doh_client req.ssl_sni -m end .dns.example.com\n'
    '    use_backend be_100_https_special if public_special_site or public_special_doh_client\n'
)
NEW_ROUTES = '''    # BEGIN MANAGED: HAOS special TLS direct to shared Nginx100 LAN ports
    acl special_search req.ssl_sni -i search.example.com
    use_backend be_special_search if special_search
    acl special_tgb req.ssl_sni -i tgb.example.com
    use_backend be_special_tgb if special_tgb
    acl special_fpd req.ssl_sni -i test.auto-gram.ru
    use_backend be_special_fpd if special_fpd
    acl special_gen req.ssl_sni -i gen.example.com
    use_backend be_special_gen if special_gen
    acl special_dns req.ssl_sni -i dns.example.com
    acl special_dns_client req.ssl_sni -m end .dns.example.com
    use_backend be_special_dns if special_dns or special_dns_client
    acl special_msg req.ssl_sni -i msg.example.com
    use_backend be_special_msg if special_msg
    acl special_dmo req.ssl_sni -i dmo.example.com
    use_backend be_special_dmo if special_dmo
    # END MANAGED: HAOS special TLS direct to shared Nginx100 LAN ports
'''
OLD_BACKEND = '''backend be_100_https_special
    mode tcp
    timeout server 660s
    server special_tls 10.77.0.11:14445 send-proxy-v2 check inter 2s fall 2 rise 2
'''
NEW_BACKEND = '''# BEGIN MANAGED: HAOS special TLS direct backends
backend be_special_search
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14245 send-proxy-v2 check inter 2s fall 2 rise 2

backend be_special_tgb
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14247 check inter 2s fall 2 rise 2

backend be_special_fpd
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14278 send-proxy-v2 check inter 2s fall 2 rise 2

backend be_special_gen
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14246 check inter 2s fall 2 rise 2

backend be_special_dns
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14249 send-proxy-v2 check inter 2s fall 2 rise 2

backend be_special_msg
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14248 send-proxy-v2 check inter 2s fall 2 rise 2
backend be_special_dmo
    mode tcp
    timeout server 720s
    server origin 10.77.0.11:14250 send-proxy-v2 check inter 2s fall 2 rise 2

# END MANAGED: HAOS special TLS direct backends
'''

def render(source: str, *, allow_missing: bool=False) -> str:
    count=source.count(OLD_ROUTES)
    if count==1:
        source=source.replace(OLD_ROUTES,NEW_ROUTES,1)
    elif count==0 and source.count(NEW_ROUTES)==1:
        pass
    elif count==0 and allow_missing and 'public_special_site' not in source:
        anchor='    use_backend be_100_https if { nbsrv(be_100_https) gt 0 }\n'
        if source.count(anchor)!=1:raise ValueError('Missing unambiguous HAOS fallback anchor')
        source=source.replace(anchor,NEW_ROUTES+anchor,1)
    else:raise ValueError('Unknown or duplicated HAOS special SNI policy')
    count=source.count(OLD_BACKEND)
    if count==1:
        source=source.replace(OLD_BACKEND,NEW_BACKEND,1)
    elif count==0 and source.count(NEW_BACKEND)==1:
        pass
    elif count==0 and allow_missing and 'backend be_100_https_special' not in source:
        source+='\n'+NEW_BACKEND
    else:raise ValueError('Unknown or duplicated HAOS special TLS backend')
    if (source.count(NEW_ROUTES)!=1 or source.count(NEW_BACKEND)!=1
            or 'be_100_https_special' in source or ':14445' in source):
        raise ValueError('HAOS special route conversion failed to converge')
    return source

def main() -> None:
    p=argparse.ArgumentParser()
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    args.output.write_text(render(args.source.read_text()))

if __name__=='__main__':
    main()

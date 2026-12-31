#!/usr/bin/env python3
"""Render review-only, default-isolated relay objects; never call kubectl."""
import base64
import json
import re
import sys

ROOT_KEYS={'namespace','image','device_host_key_secret','admin_host_key_secret','devices','admin_public_key'}
DEVICE_KEYS={'user','port','public_key'}
NAME=re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
USER=re.compile(r'dev-[a-z0-9][a-z0-9-]{0,23}\Z')
IMAGE=re.compile(r'[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z')
LABEL={'app.kubernetes.io/name':'nanokvm-sshd-relay'}

def check(value):
    if not value:
        raise ValueError('invalid relay inventory')

def public_key(value):
    check(isinstance(value,str) and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}',value))
    blob=base64.b64decode(value.split(' ')[1],validate=True)
    prefix=b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
    check(blob.startswith(prefix) and len(blob)==len(prefix)+32)
    return blob

def validate(s):
    check(type(s) is dict and set(s)==ROOT_KEYS)
    for key in ['namespace','device_host_key_secret','admin_host_key_secret']:
        check(isinstance(s[key],str) and NAME.fullmatch(s[key]))
    check(s['device_host_key_secret']!=s['admin_host_key_secret'])
    check(isinstance(s['image'],str) and IMAGE.fullmatch(s['image']))
    rows=s['devices']; check(type(rows) is list and 0<len(rows)<=64)
    users=set(); ports={2222,2223}; keys={public_key(s['admin_public_key'])}
    for d in rows:
        check(type(d) is dict and set(d)==DEVICE_KEYS)
        user,port,key=d['user'],d['port'],public_key(d['public_key'])
        check(isinstance(user,str) and USER.fullmatch(user) and user not in users)
        check(type(port) is int and 1024<=port<=65535 and port not in ports)
        check(key not in keys)
        users.add(user); ports.add(port); keys.add(key)
    return sorted(rows,key=lambda d:d['user'])

COMMON='''Protocol 2
HostKey /hostkeys/ssh_host_ed25519_key
PidFile /run/sshd/sshd.pid
AuthorizedKeysFile /relay/%u
StrictModes yes
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM no
GatewayPorts no
AllowAgentForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
MaxSessions 0
ForceCommand /bin/false
ClientAliveInterval 20
ClientAliveCountMax 3
LoginGraceTime 20
LogLevel ERROR
'''

def configs(rows,admin_key):
    targets=['127.0.0.1:'+str(d['port']) for d in rows]
    device=COMMON+('Port 2222\nListenAddress 0.0.0.0:2222\nAllowUsers '+' '.join(d['user'] for d in rows)+'\nAllowTcpForwarding remote\nPermitOpen none\nPermitListen none\n')
    for d,target in zip(rows,targets):
        device+=f'Match User {d["user"]}\n    PermitListen {target}\n'
    admin=COMMON+'Port 2223\nListenAddress 127.0.0.1:2223\nAllowUsers relay-admin\nAllowTcpForwarding local\nPermitListen none\nPermitOpen '+' '.join(targets)+'\n'
    data={'device.conf':device,'admin.conf':admin}
    for d,target in zip(rows,targets):
        data[d['user']]=f'restrict,port-forwarding,permitlisten="{target}" {d["public_key"]}\n'
    data['relay-admin']='restrict,port-forwarding,'+','.join(f'permitopen="{t}"' for t in targets)+' '+admin_key+'\n'
    return data

def objects(s):
    rows=validate(s); ns=s['namespace']
    def meta(name): return {'name':name,'namespace':ns,'labels':dict(LABEL)}
    cm={'apiVersion':'v1','kind':'ConfigMap','metadata':meta('nanokvm-sshd-relay-config'),'immutable':True,'data':{**configs(rows,s['admin_public_key']),'inventory.json':json.dumps(s,sort_keys=True,separators=(',',':'))}}
    def container(role):
        return {'name':role,'image':s['image'],'imagePullPolicy':'IfNotPresent',
                'args':[role],
                'securityContext':{'runAsUser':0,'privileged':False,'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL'],'add':['SETUID','SETGID','SYS_CHROOT','CHOWN','DAC_OVERRIDE']}},
                'resources':{'requests':{'cpu':'10m','memory':'24Mi'},'limits':{'cpu':'250m','memory':'128Mi'}},
                'volumeMounts':[{'name':'prepared','mountPath':'/relay','subPath':'relay','readOnly':True}, *[{'name':'prepared','mountPath':'/etc/'+name,'subPath':'nss/'+name,'readOnly':True} for name in ('passwd','group','shadow','nsswitch.conf')],{'name':role+'-host','mountPath':'/hostkeys','readOnly':True},{'name':role+'-run','mountPath':'/run/sshd'},{'name':role+'-tmp','mountPath':'/tmp'}]}
    volumes=[{'name':'config','configMap':{'name':'nanokvm-sshd-relay-config','defaultMode':292}},{'name':'prepared','emptyDir':{'medium':'Memory','sizeLimit':'8Mi'}}]
    for role in ['device','admin']:
        volumes += [{'name':role+'-host','secret':{'secretName':s[role+'_host_key_secret'],'defaultMode':256,'items':[{'key':'ssh_host_ed25519_key','path':'ssh_host_ed25519_key'}]}},{'name':role+'-run','emptyDir':{'medium':'Memory','sizeLimit':'4Mi'}},{'name':role+'-tmp','emptyDir':{'medium':'Memory','sizeLimit':'8Mi'}}]
    init={'name':'prepare','image':s['image'],'imagePullPolicy':'IfNotPresent','args':['prepare'],'securityContext':{'runAsUser':0,'privileged':False,'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},'resources':{'requests':{'cpu':'10m','memory':'16Mi'},'limits':{'cpu':'100m','memory':'64Mi'}},'volumeMounts':[{'name':'config','mountPath':'/inventory','readOnly':True},{'name':'prepared','mountPath':'/prepared'}]}
    pod={'initContainers':[init],'automountServiceAccountToken':False,'hostNetwork':False,'hostPID':False,'hostIPC':False,'terminationGracePeriodSeconds':15,'securityContext':{'seccompProfile':{'type':'RuntimeDefault'}},'containers':[container('device'),container('admin')],'volumes':volumes}
    dep={'apiVersion':'apps/v1','kind':'Deployment','metadata':meta('nanokvm-sshd-relay'),'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':dict(LABEL)},'template':{'metadata':{'labels':dict(LABEL)},'spec':pod}}}
    deny={'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':meta('nanokvm-sshd-relay-isolated'),'spec':{'podSelector':{'matchLabels':dict(LABEL)},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[]}}
    return [cm,dep,deny]

if __name__=='__main__':
    try:
        raw=sys.stdin.read(1000001); check(len(raw)<=1000000)
        # Reject duplicate JSON keys at every level, not last-value-wins.
        def unique(items):
            value={}
            for k,v in items:
                check(k not in value); value[k]=v
            return value
        docs=objects(json.loads(raw,object_pairs_hook=unique))
        output='\n---\n'.join(json.dumps(doc,ensure_ascii=True,indent=2) for doc in docs)+'\n'
    except (ValueError,TypeError,KeyError,OverflowError):
        print('invalid relay inventory; no manifest emitted',file=sys.stderr); sys.exit(2)
    sys.stdout.write(output)

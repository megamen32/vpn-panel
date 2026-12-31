#!/usr/bin/env python3
"""Container-local inventory preparation and exact sshd role entrypoint.
No host account changes, key generation, shell, or cluster access."""
import json, os, pathlib, pwd, shutil, stat, subprocess, sys, tempfile
from render import validate, configs

MAX_FILE=1_000_000

def require(value):
    if not value: raise ValueError('invalid relay preparation')

def read_input(root,name,expected_owner):
    path=(root/name).resolve(strict=True)
    require(path.is_relative_to(root.resolve(strict=True)))
    info=path.stat(); require(stat.S_ISREG(info.st_mode) and info.st_size<=MAX_FILE and not info.st_mode&0o022)
    if expected_owner is not None: require(info.st_uid==expected_owner)
    return path.read_text(encoding='utf-8')

def identity_files(rows,sshd_uid,sshd_gid,home='/relay'):
    # The actual image's package-created privsep account is preserved; fixed
    # synthetic inventory users have distinct nonroot UID/GID in a small range.
    require(type(sshd_uid) is int and type(sshd_gid) is int and sshd_uid>0 and sshd_gid>0)
    require(sshd_uid not in range(200,265) and sshd_gid not in range(200,265))
    identities=[('root',0,0,'/root'),('sshd',sshd_uid,sshd_gid,'/run/sshd')]+[(d['user'],200+i,200+i,home) for i,d in enumerate(rows)]+[('relay-admin',264,264,home)]
    return {
        'passwd':''.join(f'{u}:x:{uid}:{gid}:relay:{h}:/bin/false\n' for u,uid,gid,h in identities),
        'group':''.join(f'{u}:x:{gid}:\n' for u,uid,gid,_ in identities),
        # NP is a deliberately non-password, non-lock sentinel. The tested
        # OpenSSH uses publickey only, no password/PAM, no session. Actual image
        # account admission is still part of the disposable image acceptance.
        'shadow':''.join(f'{u}:{"!" if u in ("root","sshd") else "NP"}:1:0:99999:7:::\n' for u,_,_,_ in identities),
        'nsswitch.conf':'passwd: files\ngroup: files\nshadow: files\nhosts: files\n',
    }

def write(path,text,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(text); os.fchmod(f.fileno(),mode)

def prepare(source,destination,sshd_uid,sshd_gid,expected_owner=0,fixture_home=None):
    source=pathlib.Path(source);destination=pathlib.Path(destination)
    require(not source.is_symlink() and source.is_dir() and not destination.is_symlink() and destination.is_dir())
    if expected_owner is not None: require(source.stat().st_uid==expected_owner and destination.stat().st_uid==expected_owner)
    require(not any(destination.iterdir()))
    raw=read_input(source,'inventory.json',expected_owner)
    def unique(items):
        data={}
        for k,v in items: require(k not in data);data[k]=v
        return data
    spec=json.loads(raw,object_pairs_hook=unique);rows=validate(spec); expected=configs(rows,spec['admin_public_key'])
    require({p.name for p in source.iterdir() if not p.name.startswith('.')}==set(expected)|{'inventory.json'})
    for name,value in expected.items(): require(read_input(source,name,expected_owner)==value)
    identities=identity_files(rows,sshd_uid,sshd_gid,home=fixture_home if fixture_home is not None else '/relay')
    stage=pathlib.Path(tempfile.mkdtemp(prefix='.stage-',dir=destination))
    try:
        (stage/'relay').mkdir(mode=0o755);(stage/'nss').mkdir(mode=0o755)
        os.chmod(stage/'relay',0o755);os.chmod(stage/'nss',0o755)
        for name,value in expected.items():write(stage/'relay'/name,value,0o644)
        for name,value in identities.items():write(stage/'nss'/name,value,0o600 if name=='shadow' else 0o644)
        # Both subdirectories are read-only subPath mounts in the main
        # containers. Any partial/retried state refuses rather than merging.
        os.rename(stage/'relay',destination/'relay');os.rename(stage/'nss',destination/'nss')
    finally: shutil.rmtree(stage,ignore_errors=True)

def root_file(path,mode,mount_root=None):
    path=pathlib.Path(path); resolved=path.resolve(strict=True)
    if mount_root is not None: require(resolved.is_relative_to(pathlib.Path(mount_root).resolve(strict=True)))
    info=resolved.stat(); require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==mode and info.st_nlink==1)

def main():
    require(os.geteuid()==0 and len(sys.argv)==2)
    role=sys.argv[1]
    if role=='prepare':
        s=pwd.getpwnam('sshd');prepare('/inventory','/prepared',s.pw_uid,s.pw_gid); return
    require(role in ('device','admin'))
    for name in ('passwd','group','nsswitch.conf'):root_file('/etc/'+name,0o644)
    root_file('/etc/shadow',0o600)
    require(stat.S_ISDIR(pathlib.Path('/relay').stat().st_mode) and pathlib.Path('/relay').stat().st_uid==0 and not pathlib.Path('/relay').stat().st_mode&0o022)
    for path in pathlib.Path('/relay').iterdir():root_file(path,0o644,'/relay')
    root_file('/hostkeys/ssh_host_ed25519_key',0o400,'/hostkeys')
    info=pathlib.Path('/run/sshd').stat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022)
    conf='/relay/'+role+'.conf'
    subprocess.run(['/usr/sbin/sshd','-t','-f',conf],check=True)
    os.execv('/usr/sbin/sshd',['/usr/sbin/sshd','-D','-e','-f',conf])

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,subprocess.CalledProcessError):
        print('relay startup refused: invalid local configuration',file=sys.stderr);sys.exit(1)

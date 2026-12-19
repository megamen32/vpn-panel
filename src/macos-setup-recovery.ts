/** File-only manual replay of exact installer-owned postimages. No launchd or network. */
export const macosSetupRecoveryPython = String.raw`import contextlib, fcntl, hashlib, json, os, re, secrets, stat, sys, tempfile
from pathlib import Path

UID = os.getuid()
MAX_FILE = 16 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")
NONCE = re.compile(r"\.bez-setup\.[A-Za-z0-9]{8}")

def require(value):
    if not value:
        raise ValueError("invalid or unowned setup recovery state")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def directory(path, private=False):
    require(path.is_absolute() and path.resolve() == path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == UID)
    require(not info.st_mode & (0o077 if private else 0o022))
    return path

def regular(path, limit=MAX_FILE, private=False):
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == UID and info.st_nlink == 1)
        require(not info.st_mode & (0o077 if private else 0o022) and info.st_size <= limit)
        data = stream.read(limit + 1)
        current = path.lstat()
        require(len(data) <= limit and key(info) == key(current))
        return data, info

def key(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns

@contextlib.contextmanager
def desktop_lock(app, inherited):
    path = directory(app) / "runtime.lock"
    fd = int(inherited) if inherited is not None else os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == UID and info.st_nlink == 1
                and not info.st_mode & 0o077 and key(info) == key(path.lstat()))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        if inherited is None:
            os.close(fd)

def manifest(args):
    cli, app, nonce, expected, *allowed = args
    cli, app = directory(Path(cli)), directory(Path(app))
    require(NONCE.fullmatch(nonce) and DIGEST.fullmatch(expected) and bool(allowed))
    stage = directory(cli / nonce, private=True)
    data, _ = regular(stage / "preimage-v1", 65536, private=True)
    require(sha(data) == expected and data.endswith(b"\0"))
    values = data[:-1].decode("utf-8").split("\0")
    require(len(values) >= 15 and (len(values)-12) % 3 == 0 and len(values) <= 396)
    require(values[:2] == ["bez.setup.preimage.v1",str(UID)] and DIGEST.fullmatch(values[2]))
    require(all(x in ("0","1") for x in values[3:10]))
    require(len(set(allowed)) == len(allowed) and allowed[0] == str(cli / "bez"))
    rows = {}
    seen = set()
    for i, (kind, evidence, raw) in enumerate(zip(values[12::3],values[13::3],values[14::3])):
        require(raw not in seen)
        seen.add(raw)
        if raw in allowed:
            path = Path(raw)
            directory(path.parent)
            require(kind in ("absent","file","link") and
                    (kind != "file" or DIGEST.fullmatch(evidence)) and
                    (kind != "link" or (i == 0 and bool(evidence))) and
                    (kind != "absent" or not evidence))
            rows[path] = (i, kind, evidence)
    require(set(map(Path,allowed)) == rows.keys() and rows[Path(allowed[0])][0] == 0)
    return stage, rows, values[2]

def witness(data, info):
    return [info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode),sha(data)]

def owned_current(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ("absent","",None)
    require(info.st_uid == UID)
    if stat.S_ISLNK(info.st_mode):
        value = os.readlink(path)
        require(key(info) == key(path.lstat()))
        return ("link",value,None)
    data, info = regular(path)
    return ("file",sha(data),witness(data,info))

def before_state(stage,index,kind,evidence):
    source = stage / ("file-" + str(index))
    if kind == "file":
        data, info = regular(source)
        require(sha(data) == evidence)
        return data, stat.S_IMODE(info.st_mode) & 0o777
    if kind == "link":
        require(owned_current(source)[:2] == ("link",evidence))
    else:
        require(not os.path.lexists(source))
    return None

def recorded(stage, index, expected):
    receipts = sorted(stage.glob(".ack-" + str(index) + "-*"))
    require(len(receipts) <= 16)
    evidence = []
    for path in receipts:
        require(re.fullmatch(r"\.ack-\d+-[a-f0-9]{24}",path.name))
        raw, _ = regular(path,1024,private=True)
        record = json.loads(raw)
        require(isinstance(record,list) and len(record) == 2 and record[0] == expected)
        item = record[1]
        require(isinstance(item,list) and len(item)==4 and all(type(x) is int for x in item[:3])
                and isinstance(item[3],str) and DIGEST.fullmatch(item[3]))
        evidence.append(item)
    return evidence

def replace_acknowledged(args, prepared, target):
    stage, rows, candidate = manifest(args)
    require(target in rows)
    # Prepared inode follows the renamed file; a later writer with identical
    # bytes but a different inode is not an acknowledged installer postimage.
    directory(prepared.parent, private=prepared.parent == stage)
    data, info = regular(prepared)
    index, kind, preimage = rows[target]
    require(index != 0 or sha(data) == candidate)
    before_state(stage,index,kind,preimage)
    own = owned_current(target)
    prior = recorded(stage,index,args[3])
    require(len(prior)<16 and (own[:2] == (kind,preimage) or own[2] in prior))
    token = stage / (".ack-" + str(index) + "-" + secrets.token_hex(12))
    with tempfile.NamedTemporaryFile(dir=stage,delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps([args[3],witness(data,info)]).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.link(tmp,token)
        finally:
            tmp.unlink()
    require(owned_current(target) == own and key(info) == key(prepared.lstat()))
    os.replace(prepared,target)

def replay(args, enforce_stop=lambda: None):
    enforce_stop()
    stage, rows, _ = manifest(args)
    expected = args[3]
    restore, already, unacknowledged = [], 0, 0
    for target,(index,kind,preimage) in rows.items():
        before = before_state(stage,index,kind,preimage)
        current = owned_current(target)
        allowed = recorded(stage,index,expected)
        if current[:2] == (kind,preimage):
            already += 1
        elif not allowed:
            unacknowledged += 1
        else:
            require(current[2] in allowed)
            restore.append((target,current,kind,preimage,before))
    for target,current,kind,preimage,before in restore:
        enforce_stop()
        require(owned_current(target) == current)
        if kind == "absent":
            target.unlink()
            continue
        with tempfile.TemporaryDirectory(prefix=".bez-file-recovery-",dir=target.parent) as temp:
            staged = Path(temp) / "entry"
            if kind == "link":
                staged.symlink_to(preimage)
            else:
                data,mode = before
                with staged.open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(staged,mode)
            enforce_stop()
            require(owned_current(target) == current)
            os.replace(staged,target)
    return {"restored":len(restore),"alreadyBefore":already,"unacknowledged":unacknowledged,"servicesRestarted":False}

def main():
    try:
        require(UID != 0)
        mode, *args = sys.argv[1:]
        if mode == "replace":
            prepared,target,inherited = args[:3]
            args = args[3:]
            with desktop_lock(Path(args[1]),inherited):
                replace_acknowledged(args,Path(prepared),Path(target))
        elif mode == "recover":
            with desktop_lock(Path(args[1]),None):
                print(json.dumps(replay(args)))
        elif mode == "recover-expired":
            raw_stop,stop_digest,lease_id,lease_dir,*args = args
            require(DIGEST.fullmatch(stop_digest) and bool(lease_id) and Path(lease_dir).is_absolute())
            def enforce_stop():
                stop,_ = regular(Path(raw_stop),4096,private=True)
                require(sha(stop) == stop_digest)
                latch = json.loads(stop)
                require(isinstance(latch,dict) and latch.get("schema") == "bez.canary.stop.v1"
                        and latch.get("leaseId") == lease_id and latch.get("directory") == lease_dir
                        and latch.get("reason") == "control-contact-lost")
            with desktop_lock(Path(args[1]),None):
                print(json.dumps(replay(args,enforce_stop)))
        else:
            require(False)
    except (ValueError,OSError,UnicodeError,IndexError):
        sys.stderr.write("bez: setup replay refused: locked, invalid or changed file ownership\n")
        raise SystemExit(1)

if __name__ == "__main__":
    main()
`;

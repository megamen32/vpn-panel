"""Offline Linux layout migration. Stop all writers before either direction."""
import argparse
import fcntl
import os
import pwd
import stat
from pathlib import Path


def require(ok):
    if not ok:
        raise SystemExit("Unexpected secure store layout; refusing migration")


def checked(path, kind, owner, mode):
    info = path.lstat()
    require((stat.S_IFMT(info.st_mode), info.st_uid, info.st_gid,
             stat.S_IMODE(info.st_mode)) == (kind, owner, service.pw_gid, mode))
    return info


def migrate(parent, apply):
    checked(parent, stat.S_IFDIR, 0, 0o750)
    root = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
    uid = service.pw_uid
    original = parent / "secure.json"
    private = parent / "secure-store"
    canonical = private / original.name
    target = canonical.relative_to(parent)
    pending = parent / ".secure.json.switch"
    lock = private / "secure.json.lock"
    require(not os.path.lexists(parent / lock.name))
    linked = original.is_symlink()
    if linked:
        require(original.readlink() == target)
    else:
        checked(original, stat.S_IFREG, uid, 0o600)
        if not apply and not os.path.lexists(private):
            require(original.stat().st_nlink == 1)
            return
        if apply and not os.path.lexists(private):
            require(original.stat().st_nlink == 1)
            private.mkdir(mode=0o700)
            os.chown(private, uid, service.pw_gid)

    checked(private, stat.S_IFDIR, uid, 0o700)
    require(set(private.iterdir()) <= {canonical, lock})
    directory = os.open(private, os.O_DIRECTORY | os.O_NOFOLLOW)
    if os.path.lexists(lock):
        info = checked(lock, stat.S_IFREG, uid, 0o600)
        require(info.st_nlink == 1)
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        require(os.path.samestat(info, os.fstat(fd)))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if linked:
        require(checked(canonical, stat.S_IFREG, uid, 0o600).st_nlink == 1)
    elif os.path.lexists(canonical):
        # Interrupted apply is recoverable only for the same inode.
        info = checked(canonical, stat.S_IFREG, uid, 0o600)
        require(info.st_nlink == 2 and original.samefile(canonical))
    else:
        require(original.stat().st_nlink == 1)

    if os.path.lexists(pending):
        require(pending.is_symlink() and pending.readlink() == target)
        pending.unlink()
    if apply and not linked:
        if not os.path.lexists(canonical):
            os.link(original, canonical, follow_symlinks=False)
        os.fsync(directory)
        pending.symlink_to(target)
        os.fsync(root)
        os.replace(pending, original)
    elif not apply:
        if linked:
            os.replace(canonical, original)
            os.fsync(root)
        else:
            canonical.unlink(missing_ok=True)
        lock.unlink(missing_ok=True)
        os.fsync(directory)
        private.rmdir()
    os.fsync(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["apply", "rollback"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    service = pwd.getpwnam("vpnuser")
    os.umask(0o077)
    try:
        migrate(args.directory, args.action == "apply")
    except BlockingIOError:
        raise SystemExit("Secure store busy; stop writers first")

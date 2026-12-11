/** Bounded connection commands shared by the dashboard and generated CLI. */
export const macosConnectionControlPython = String.raw`
import contextlib, errno, fcntl, json, math, os, select, signal, socket, stat, subprocess, sys, threading, time
from pathlib import Path

BEZ_CONNECTION_SECONDS = 30.0
BEZ_CONNECTION_LOCK_SECONDS = 5.0
BEZ_CONNECTION_KILL_GRACE = 0.4
BEZ_CONNECTION_LOCAL = threading.local()
BEZ_CONNECTION_ERROR_PREFIX = "BEZ_CONNECTION_ERROR: "

class BezConnectionFailure(RuntimeError):
    def __init__(self, code, stage, rollback="not_started", native_code=None, writer_stopped=True):
        messages = {
            "connection_timeout": "Переключение подключения не завершилось вовремя.",
            "connection_busy": "Другая операция Bez ещё выполняется. Повторите переключение позже.",
            "proxy_unavailable": "Локальный прокси не запустился вовремя.",
            "permission_denied": "macOS не разрешила изменить системные настройки сети.",
            "system_settings_timeout": "macOS не ответила при изменении системных настроек сети.",
            "system_settings_failed": "macOS не применила системные настройки сети.",
            "system_settings_unverified": "Не удалось подтвердить системные настройки сети.",
            "system_component_unavailable": "Системный компонент Bez недоступен.",
            "rollback_pending": "Восстановление прежних настроек сети не завершено.",
            "durable_restore_unavailable": "Постоянный системный компонент восстановления недоступен.",
            "legacy_proxy_owned": "Сначала выберите Local, чтобы отключить прежний системный прокси, затем включите Global.",
        }
        self.code = code if isinstance(code, str) and code.isascii() and 1 < len(code) <= 64 and code.replace("_", "").isalnum() else "system_settings_failed"
        self.stage = stage if isinstance(stage, str) and stage.isascii() and len(stage) <= 64 and stage.replace("-", "").replace("_", "").isalnum() else "native"
        self.rollback = rollback if rollback in ("not_started", "restored", "pending", "unchanged") else "pending"
        self.native_code = native_code if isinstance(native_code, int) else None
        self.writer_stopped = bool(writer_stopped)
        self.rollback_error = None
        message = messages.get(self.code, messages["system_settings_failed"])
        if self.rollback == "pending":
            message += " Восстановление прежних настроек ещё не подтверждено."
        super().__init__(message)

    def payload(self):
        value = {"error": str(self), "code": self.code, "stage": self.stage,
                 "rollback": self.rollback, "writerStopped": self.writer_stopped}
        if self.native_code is not None:
            value["nativeCode"] = self.native_code
        if self.rollback_error is not None:
            value["rollbackError"] = {"code": self.rollback_error.code, "stage": self.rollback_error.stage}
            if self.rollback_error.native_code is not None:
                value["rollbackError"]["nativeCode"] = self.rollback_error.native_code
        return value

def bez_connection_deadline():
    now = time.monotonic()
    local = getattr(BEZ_CONNECTION_LOCAL, "deadline", None)
    if local is not None:
        return local
    inherited = os.environ.get("BEZ_CONNECTION_DEADLINE")
    if inherited:
        try:
            value = float(inherited)
            if math.isfinite(value):
                return min(value, now + BEZ_CONNECTION_SECONDS)
        except ValueError:
            pass
        raise BezConnectionFailure("connection_timeout", "deadline")
    return now + BEZ_CONNECTION_SECONDS

def bez_connection_remaining(deadline, stage):
    value = deadline - time.monotonic()
    if value <= 0:
        raise BezConnectionFailure("connection_timeout", stage)
    return value

@contextlib.contextmanager
def bez_connection_guard(mode):
    if mode not in ("global", "http", "socks"):
        with COMMAND_LOCK:
            yield
        return
    previous = getattr(BEZ_CONNECTION_LOCAL, "deadline", None)
    deadline = bez_connection_deadline()
    if not COMMAND_LOCK.acquire(timeout=min(BEZ_CONNECTION_LOCK_SECONDS, bez_connection_remaining(deadline, "command-lock"))):
        raise BezConnectionFailure("connection_busy", "command-lock")
    BEZ_CONNECTION_LOCAL.deadline = deadline
    try:
        yield
    finally:
        BEZ_CONNECTION_LOCAL.deadline = previous
        COMMAND_LOCK.release()

def bez_connection_process(arguments, deadline, env=None, pass_fds=(), input_bytes=None, timeout_code="connection_timeout", stage="cli", cleanup_grace=None):
    bez_connection_remaining(deadline, stage)
    try:
        process = subprocess.Popen(arguments, env=env, pass_fds=pass_fds, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                   start_new_session=True)
    except OSError as error:
        raise BezConnectionFailure("system_component_unavailable", stage, native_code=error.errno) from error
    if input_bytes is not None:
        try:
            process.stdin.write(input_bytes)
        except BrokenPipeError:
            pass
        finally:
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
    descriptor = process.stdout.fileno()
    os.set_blocking(descriptor, False)
    captured = bytearray()
    truncated = False
    cancelled = False
    grace_seconds = BEZ_CONNECTION_KILL_GRACE if cleanup_grace is None else cleanup_grace

    def group_alive():
        try:
            os.killpg(process.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def signal_group(value):
        try:
            os.killpg(process.pid, value)
        except OSError:
            pass

    def cancel(signum, frame):
        nonlocal cancelled
        cancelled = True
        # A CLI supervisor can itself be stopped by the dashboard or runtime owner.
        # Forward cancellation before exiting so nested native groups cannot escape.
        signal_group(signal.SIGTERM)

    previous_term = None
    if threading.current_thread() is threading.main_thread():
        previous_term = signal.signal(signal.SIGTERM, cancel)

    def drain():
        nonlocal truncated
        for _ in range(8):
            try:
                chunk = os.read(descriptor, 8192)
            except BlockingIOError:
                break
            if not chunk:
                break
            if len(captured) + len(chunk) > 65536:
                truncated = True
            captured.extend(chunk[:max(0, 65536 - len(captured))])

    timed_out = False
    try:
        while process.poll() is None:
            drain()
            remaining = deadline - time.monotonic()
            if remaining <= 0 or cancelled:
                timed_out = True
                break
            select.select([descriptor], [], [], min(0.03, remaining))
        orphaned = process.poll() is not None and group_alive()
        if timed_out or orphaned:
            signal_group(signal.SIGTERM)
            grace = time.monotonic() + grace_seconds
            while group_alive() and time.monotonic() < grace:
                process.poll()
                drain()
                time.sleep(0.01)
            # Kill the process group even if the parent exited but left a child.
            signal_group(signal.SIGKILL)
            try:
                process.wait(timeout=grace_seconds)
            except subprocess.TimeoutExpired:
                pass
        drain()
    finally:
        if previous_term is not None:
            signal.signal(signal.SIGTERM, previous_term)
        if process.poll() is None:
            signal_group(signal.SIGKILL)
            try:
                process.wait(timeout=grace_seconds)
            except subprocess.TimeoutExpired:
                pass
        process.stdout.close()
    stopped = process.poll() is not None and not group_alive()
    if timed_out or not stopped:
        raise BezConnectionFailure(timeout_code, stage, rollback="pending", writer_stopped=stopped)
    if truncated or orphaned:
        raise BezConnectionFailure("system_settings_unverified", stage, rollback="pending")
    return subprocess.CompletedProcess(arguments, process.returncode, captured.decode("utf-8", "replace"), "")

def bez_connection_error(output):
    for line in reversed(output.splitlines()):
        if line.startswith(BEZ_CONNECTION_ERROR_PREFIX):
            try:
                value = json.loads(line[len(BEZ_CONNECTION_ERROR_PREFIX):])
                failure = BezConnectionFailure(value["code"], value.get("stage", "native"),
                    value.get("rollback", "pending"), value.get("nativeCode"), value.get("writerStopped", True))
                nested = value.get("rollbackError")
                if isinstance(nested, dict):
                    failure.rollback_error = BezConnectionFailure(nested.get("code"), nested.get("stage", "rollback"),
                                                                  native_code=nested.get("nativeCode"))
                return failure
            except (ValueError, KeyError, TypeError):
                break
    return None

def bez_connection_cli(arguments):
    return bool(arguments) and (
        arguments[0] in ("connection", "tray-connection") and len(arguments) > 1 and arguments[1] in ("global", "http", "socks")
        or arguments[0] == "proxy-mode" and len(arguments) > 1)
`;

export const macosConnectionCliPython = String.raw`
import hashlib, plistlib, tempfile, uuid

BEZ_CONNECTION_ROOT_HELPER = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
BEZ_CONNECTION_ROOT_CONTROL = "/Library/Application Support/BezVPN/bez-network-control"
BEZ_CONNECTION_NATIVE_SECONDS = 12.0
BEZ_CONNECTION_ROLLBACK_SECONDS = 8.0
BEZ_CONNECTION_VERIFY_SECONDS = 2.0
BEZ_CONNECTION_RESTORE_RESERVE = 10.0
BEZ_CONNECTION_ROOT_ON_RESERVE = 18.0
BEZ_CONNECTION_ROOT_OFF_RESERVE = 10.0

def bez_connection_private_read(path):
    path = Path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise BezConnectionFailure("rollback_pending", "journal-owner")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = stream.read(1048577)
        if len(data) > 1048576:
            raise BezConnectionFailure("rollback_pending", "journal-size")
        return data, info
    finally:
        os.close(descriptor)

def bez_connection_journal(path, request_id=None):
    data, info = bez_connection_private_read(path)
    try:
        value = plistlib.loads(data)
    except (ValueError, TypeError, plistlib.InvalidFileException) as error:
        raise BezConnectionFailure("rollback_pending", "journal-format") from error
    if not isinstance(value, dict) or value.get("schema") != "bez.proxy-transaction.v1" or (
            request_id is not None and value.get("requestId") != request_id):
        raise BezConnectionFailure("rollback_pending", "journal-identity")
    try:
        uuid.UUID(value.get("requestId", ""))
    except (ValueError, TypeError, AttributeError) as error:
        raise BezConnectionFailure("rollback_pending", "journal-identity") from error
    return value, data, info

def bez_connection_clear_journal(path, request_id):
    _, data, info = bez_connection_journal(path, request_id)
    current, observed = bez_connection_private_read(path)
    if observed.st_ino != info.st_ino or current != data:
        raise BezConnectionFailure("rollback_pending", "journal-changed")
    os.unlink(path)

def bez_connection_atomic(path, data):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix=".connection-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def bez_connection_trusted_root_file(path):
    target = Path(path)
    for entry in (target, *target.parents):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return False
        if entry == target:
            if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
                return False
        elif not stat.S_ISDIR(info.st_mode):
            return False
    return True

def bez_connection_reply(result, schema, request_id=None, writer_stopped_default=True):
    try:
        value = json.loads(result.stdout)
    except (ValueError, TypeError) as error:
        raise BezConnectionFailure("system_settings_unverified", "native-reply", rollback="pending") from error
    if not isinstance(value, dict) or value.get("schema") != schema or (
            request_id is not None and value.get("requestId") != request_id):
        raise BezConnectionFailure("system_settings_unverified", "native-identity", rollback="pending")
    if result.returncode or value.get("ok") is not True:
        failure = BezConnectionFailure(value.get("code", "system_settings_failed"),
            value.get("stage", "native"), value.get("rollback", "pending"), value.get("nativeCode"), value.get("writerStopped", writer_stopped_default))
        nested = value.get("rollbackError")
        if isinstance(nested, dict):
            failure.rollback_error = BezConnectionFailure(nested.get("code"), nested.get("stage", "rollback"),
                                                          native_code=nested.get("nativeCode"))
        raise failure
    return value

def bez_connection_root_admit(action, deadline):
    reserve = BEZ_CONNECTION_ROOT_ON_RESERVE if action == "proxy-on" else BEZ_CONNECTION_ROOT_OFF_RESERVE
    if bez_connection_remaining(deadline, action + "-admission") < reserve:
        raise BezConnectionFailure("connection_timeout", action + "-admission")

def bez_connection_root_call(action, deadline, request=None):
    if action in ("proxy-on", "proxy-off"):
        bez_connection_root_admit(action, deadline)
    payload = None if request is None else json.dumps(request, separators=(",", ":")).encode("utf-8")
    try:
        result = bez_connection_process(["/usr/bin/sudo", "-k", "-n", BEZ_CONNECTION_ROOT_HELPER, action],
            deadline, input_bytes=payload, timeout_code="system_settings_timeout", stage=action)
    except BezConnectionFailure as error:
        if action in ("proxy-on", "proxy-off") and error.code != "system_component_unavailable":
            # Reaping sudo alone cannot prove that its privileged worker stopped.
            error.writer_stopped = False
            error.rollback = "pending"
        raise
    try:
        value = bez_connection_reply(result, "bez.proxy-control.v1", None if request is None else request["requestId"], writer_stopped_default=False)
    except BezConnectionFailure as error:
        if error.stage in ("native-reply", "native-identity"):
            error.writer_stopped = False
        raise
    if value.get("uid") != os.getuid() or value.get("action") != action:
        raise BezConnectionFailure("system_settings_unverified", "root-binding", rollback="pending", writer_stopped=False)
    return value

def bez_connection_root_capability(deadline):
    control = Path(BEZ_CONNECTION_ROOT_CONTROL)
    helper = Path(BEZ_CONNECTION_ROOT_HELPER)
    if not control.exists() and not control.is_symlink():
        return None
    try:
        trusted = bez_connection_trusted_root_file(control) and bez_connection_trusted_root_file(helper)
    except OSError:
        trusted = False
    if not trusted:
        raise BezConnectionFailure("system_component_unavailable", "root-component-trust")
    value = bez_connection_root_call("proxy-capabilities", min(deadline, time.monotonic() + 9))
    if value.get("durableRestore") is not True or value.get("verified") is not True:
        raise BezConnectionFailure("durable_restore_unavailable", "root-capability", rollback="pending")
    return value

def bez_connection_legacy_call(tool, arguments, deadline, request_id):
    result = bez_connection_process([str(tool), *arguments], deadline,
        timeout_code="system_settings_timeout", stage=arguments[0])
    return bez_connection_reply(result, "bez.proxy-transaction.v1", request_id)

def bez_connection_legacy_verify(tool, journal, request_id, expected, deadline):
    value = bez_connection_legacy_call(tool, ["proxy-global-verify", "--journal", str(journal),
        "--request-id", request_id, "--expect", expected], min(deadline, time.monotonic() + BEZ_CONNECTION_VERIFY_SECONDS), request_id)
    if value.get("verified") is not True:
        raise BezConnectionFailure("system_settings_unverified", "verify-" + expected, rollback="pending")
    return value

def bez_connection_legacy_rollback(tool, journal, request_id, deadline):
    value = bez_connection_legacy_call(tool, ["proxy-global-rollback", "--journal", str(journal),
        "--request-id", request_id], min(deadline - BEZ_CONNECTION_VERIFY_SECONDS, time.monotonic() + BEZ_CONNECTION_ROLLBACK_SECONDS), request_id)
    # A successful write reply is provisional until an independent readback.
    bez_connection_legacy_verify(tool, journal, request_id, "restored", deadline)
    bez_connection_clear_journal(journal, request_id)

def bez_connection_apply(app, mode, port, deadline):
    app = Path(app)
    tool, journal = app / "network-services", app / "proxy-global-transition.plist"
    if journal.exists() or journal.is_symlink():
        raise BezConnectionFailure("rollback_pending", "existing-transaction", rollback="pending")
    capability = bez_connection_root_capability(deadline)
    if capability is not None:
        if (app / "service-proxies.plist").exists() and capability.get("remainingOwnedGroups", 0) == 0:
            raise BezConnectionFailure("legacy_proxy_owned", "legacy-migration", rollback="not_started")
        bez_connection_root_admit("proxy-on", deadline)
        # This user marker is only a client routing hint. The root helper never reads it.
        bez_connection_atomic(app / "proxy-backend", b"root\n")
        request = {"schema": "bez.proxy-control.v1", "mode": mode, "port": port, "requestId": str(uuid.uuid4())}
        value = bez_connection_root_call("proxy-on", deadline, request)
        if not (value.get("verified") is True and value.get("state") == "active"
                and value.get("remainingOwnedGroups", 0) > 0
                and value.get("mode") == mode and value.get("port") == port):
            raise BezConnectionFailure("system_settings_unverified", "root-apply", rollback=value.get("rollback", "pending"),
                                       writer_stopped=value.get("writerStopped", False))
        return
    if (app / "proxy-backend").exists():
        raise BezConnectionFailure("durable_restore_unavailable", "root-component-missing", rollback="pending")
    request_id = str(uuid.uuid4())
    arguments = ["proxy-global", mode, str(port), "--journal", str(journal), "--request-id", request_id]
    try:
        bez_connection_legacy_call(tool, arguments, min(deadline - BEZ_CONNECTION_RESTORE_RESERVE, time.monotonic() + BEZ_CONNECTION_NATIVE_SECONDS), request_id)
        bez_connection_legacy_verify(tool, journal, request_id, "applied", deadline)
        bez_connection_clear_journal(journal, request_id)
    except (BezConnectionFailure, OSError) as error:
        failure = error if isinstance(error, BezConnectionFailure) else BezConnectionFailure("system_settings_failed", "journal", rollback="pending")
        rollback = "not_started"
        rollback_error = None
        if not failure.writer_stopped:
            rollback = "pending"
        elif journal.exists() or journal.is_symlink():
            rollback = "pending"
            try:
                bez_connection_journal(journal, request_id)
                bez_connection_legacy_rollback(tool, journal, request_id, deadline)
                rollback = "restored"
            except (OSError, BezConnectionFailure) as error:
                rollback_error = error if isinstance(error, BezConnectionFailure) else BezConnectionFailure("rollback_pending", "rollback-readback")
        failure.rollback = rollback
        # Recreate the message after deciding whether recovery was actually verified.
        outcome = BezConnectionFailure(failure.code, failure.stage, rollback, failure.native_code, failure.writer_stopped)
        outcome.rollback_error = rollback_error
        raise outcome from failure

def bez_connection_restore(app, deadline):
    app = Path(app)
    tool, journal = app / "network-services", app / "proxy-global-transition.plist"
    capability = bez_connection_root_capability(deadline)
    pending = journal.exists() or journal.is_symlink()
    if capability is not None and capability.get("remainingOwnedGroups", 0) > 0 and pending:
        raise BezConnectionFailure("rollback_pending", "mixed-proxy-ownership", rollback="pending")
    if capability is not None and (capability.get("remainingOwnedGroups", 0) > 0 or (app / "proxy-backend").exists()):
        request = {"schema": "bez.proxy-control.v1", "requestId": str(uuid.uuid4())}
        result = bez_connection_root_call("proxy-off", deadline, request)
        if result.get("verified") is not True or result.get("remainingOwnedGroups") != 0:
            raise BezConnectionFailure("rollback_pending", "root-restore", rollback="pending")
        marker = app / "proxy-backend"
        if marker.exists():
            data, _ = bez_connection_private_read(marker)
            if data == b"root\n":
                marker.unlink()
    elif (app / "proxy-backend").exists():
        raise BezConnectionFailure("durable_restore_unavailable", "root-component-missing", rollback="pending")
    if pending:
        value, _, _ = bez_connection_journal(journal)
        bez_connection_legacy_rollback(tool, journal, value["requestId"], deadline)
    if (app / "service-proxies.plist").exists():
        result = bez_connection_process([str(tool), "restore-proxies"],
            min(deadline, time.monotonic() + BEZ_CONNECTION_NATIVE_SECONDS),
            timeout_code="system_settings_timeout", stage="legacy-restore")
        if result.returncode or (app / "service-proxies.plist").exists():
            raise BezConnectionFailure("rollback_pending", "legacy-restore", rollback="pending")

def bez_connection_status(app, mode, port, deadline):
    app = Path(app)
    capability = bez_connection_root_capability(deadline)
    if capability is not None and (capability.get("state") != "off" or capability.get("remainingOwnedGroups", 0) > 0):
        return (capability.get("verified") is True and capability.get("state") == "active"
                and capability.get("remainingOwnedGroups", 0) > 0
                and capability.get("mode") == mode and capability.get("port") == port)
    if (app / "proxy-backend").exists():
        return False
    result = bez_connection_process([str(app / "network-services"), "proxy-global-status", mode, str(port)],
        min(deadline, time.monotonic() + BEZ_CONNECTION_VERIFY_SECONDS), timeout_code="system_settings_timeout", stage="proxy-readback")
    return result.returncode == 0

def bez_connection_lock(path, arguments, deadline):
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise BezConnectionFailure("connection_busy", "runtime-lock-owner")
        stop = min(deadline, time.monotonic() + BEZ_CONNECTION_LOCK_SECONDS)
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= stop:
                    raise BezConnectionFailure("connection_busy", "runtime-lock")
                time.sleep(min(0.03, max(0, stop - time.monotonic())))
        os.set_inheritable(descriptor, True)
        environment = {**os.environ, "BEZ_RUNTIME_LOCK_FD": str(descriptor),
                       "BEZ_CONNECTION_DEADLINE": str(deadline)}
        # Keep the owner alive to enforce the same budget even before native writes.
        result = bez_connection_process(["/bin/bash", *arguments],
            deadline + 2 * BEZ_CONNECTION_KILL_GRACE + 0.5, env=environment, pass_fds=(descriptor,),
            cleanup_grace=3 * BEZ_CONNECTION_KILL_GRACE)
        print(result.stdout, end="")
        return result.returncode
    finally:
        os.close(descriptor)

def bez_connection_wait_ports(ports, deadline):
    while time.monotonic() < deadline:
        ready = True
        for port in ports:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=min(0.15, max(0.001, deadline - time.monotonic()))):
                    pass
            except OSError:
                ready = False
        if ready:
            return
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise BezConnectionFailure("proxy_unavailable", "proxy-listeners")

def bez_connection_main(arguments):
    deadline = bez_connection_deadline()
    action = arguments[0]
    if action == "begin":
        print(deadline)
        return 0
    if action == "lock":
        return bez_connection_lock(arguments[1], arguments[2:], deadline)
    elif action == "wait-ports":
        ports = [int(value) for value in arguments[1:]]
        if len(ports) != 2 or any(port < 1024 or port > 65535 for port in ports):
            raise BezConnectionFailure("proxy_unavailable", "proxy-ports")
        bez_connection_wait_ports(ports, min(deadline - BEZ_CONNECTION_RESTORE_RESERVE, time.monotonic() + 15))
    elif action in ("proxy-apply", "proxy-status"):
        app, mode, port = Path(arguments[1]), arguments[2], int(arguments[3])
        if mode not in ("http", "socks") or not 1024 <= port <= 65535:
            raise BezConnectionFailure("system_settings_failed", "proxy-input")
        if action == "proxy-apply":
            bez_connection_apply(app, mode, port, deadline)
        else:
            return 0 if bez_connection_status(app, mode, port, deadline) else 1
    elif action == "proxy-restore":
        bez_connection_restore(Path(arguments[1]), deadline)
    else:
        raise BezConnectionFailure("system_settings_failed", "unknown-command")
    return 0
`;

export function macosConnectionControlShell(): string {
  return `bez_connection_control() {
  "$BEZ_PYTHON" - "$@" <<'BEZ_CONNECTION_CONTROL'
${macosConnectionControlPython}
${macosConnectionCliPython}
if __name__ == "__main__":
    try:
        sys.exit(bez_connection_main(sys.argv[1:]))
    except BezConnectionFailure as error:
        print(BEZ_CONNECTION_ERROR_PREFIX + json.dumps(error.payload(), ensure_ascii=False), file=sys.stderr)
        sys.exit(70)
    except (OSError, ValueError, IndexError) as error:
        failure = BezConnectionFailure("system_settings_failed", "connection-control", rollback="pending")
        print(BEZ_CONNECTION_ERROR_PREFIX + json.dumps(failure.payload(), ensure_ascii=False), file=sys.stderr)
        sys.exit(70)
BEZ_CONNECTION_CONTROL
}
`;
}

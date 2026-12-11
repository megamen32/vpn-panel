import { BEZ_SUPPORT } from "./bez-support-contract.js";

/** Local-only consent, short-lived support session, and minimized device status. */
export const macosSupportPython = String.raw`
import urllib.request
SUPPORT_LOCK = threading.Lock()
SUPPORT_SESSION = None
SUPPORT_LAST_ACTION = None
SUPPORT_NEXT_POLL = threading.Event()
SUPPORT_INSTALLATION_LOCK = threading.Lock()
SUPPORT_ACTIONS = json.loads(__BEZ_SUPPORT_ACTIONS__)

def bez_installation_id():
    with SUPPORT_INSTALLATION_LOCK:
        try:
            return str(uuid.UUID(json.loads(AUTO_INSTALLATION.read_text(encoding="utf-8"))))
        except (OSError, ValueError, TypeError, AttributeError):
            installation = str(uuid.uuid4())
            atomic_json(AUTO_INSTALLATION, installation)
            return installation

def support_session_active(session):
    return bool(session and time.monotonic() < session["deadline"] and time.time() < session["expires"])

def support_settings_payload():
    with SUPPORT_LOCK:
        session = SUPPORT_SESSION
        active = support_session_active(session)
        return {"telemetryEnabled":telemetry_enabled(), "supportEnabled":active,
                "consentUntil":session["until"] if active else None,
                "lastAction":SUPPORT_LAST_ACTION}

def support_post(path, payload):
    if not CONFIG_TOKEN or urlparse(BASE_URL).scheme != "https":
        raise ValueError("Support requires HTTPS")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    req = Request(BASE_URL.rstrip("/") + path, data=json.dumps(payload,allow_nan=False).encode(),
                  headers={"Authorization":"Bearer "+CONFIG_TOKEN,"Content-Type":"application/json"}, method="POST")
    with urllib.request.build_opener(NoRedirect).open(req, timeout=6) as response:
        body = response.read(16385)
        if len(body) > 16384:
            raise ValueError("Invalid support response")
        return json.loads(body or b"{}")

def support_settings_set(payload):
    global SUPPORT_SESSION, SUPPORT_LAST_ACTION
    if set(payload) not in ({"telemetryEnabled"}, {"supportEnabled"}) or type(next(iter(payload.values()))) is not bool:
        raise ValueError("Некорректная настройка поддержки")
    if "telemetryEnabled" in payload:
        APP_DIR.mkdir(parents=True,exist_ok=True)
        fd, path = tempfile.mkstemp(prefix=".telemetry-",dir=str(APP_DIR))
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                stream.write("on\n" if payload["telemetryEnabled"] else "off\n")
            os.replace(path,TELEMETRY_PATH)
        finally:
            Path(path).unlink(missing_ok=True)
        SUPPORT_NEXT_POLL.set()
        return "Настройка телеметрии сохранена"
    old = None
    with SUPPORT_LOCK:
        if payload["supportEnabled"]:
            if not support_session_active(SUPPORT_SESSION):
                expires = time.time() + 3600
                SUPPORT_SESSION = {"key":secrets.token_hex(32), "deadline":time.monotonic()+3600,
                    "expires":expires,"until":datetime.fromtimestamp(expires,timezone.utc).isoformat().replace("+00:00","Z"),
                    "receipt":None,"seen":set()}
                SUPPORT_LAST_ACTION = None
        else:
            old, SUPPORT_SESSION = SUPPORT_SESSION, None
    SUPPORT_NEXT_POLL.set()
    if old:
        try:
            support_post("/api/user/bez-support/revoke", {"deviceKey":old["key"],"installation":bez_installation_id()})
        except (OSError, ValueError):
            pass  # Local revocation already took effect; the server lease will expire.
    return "Удалённая помощь разрешена на час" if payload["supportEnabled"] else "Удалённая помощь выключена"

def support_device_state():
    state = status_payload()
    endpoint = state.get("endpoint") or {}
    profile = state.get("profile")
    connection = state.get("connection")
    strategy = endpoint.get("strategy") or ("manual" if endpoint.get("mode")=="manual" else "unknown")
    diagnostics = AUTO_HEAL_STATE.get("status")
    diagnostics = diagnostics if diagnostics in ("healthy","degraded","unavailable","error","disabled","stopped","manual") else "unknown"
    routes = [{"group":group,"endpoint":tag} for group,tag in sorted((endpoint.get("active") or {}).items())
              if isinstance(group,str) and isinstance(tag,str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,96}",group) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,96}",tag)][:24]
    return {"platform":"macos","version":CLI_VERSION,"running":bool(state.get("running")),
            "profile":profile if profile in ("smart","all","ru","custom","full","except-ru") else "unknown",
            "connection":connection if connection in ("local","http","socks","vpn","smart-dns","off","global") else "unknown",
            "strategy":strategy if strategy in ("leastping","maxspeed","manual") else "unknown",
            "activeRoutes":routes,"diagnostics":{"status":diagnostics,"lastCheck":AUTO_HEAL_STATE.get("lastCheck") or None}}

def support_accept(session, offer):
    global SUPPORT_LAST_ACTION
    if not isinstance(offer,dict) or set(offer)!={"id","action","expiresAt"}:
        return
    try:
        action_id = str(uuid.UUID(offer["id"]))
        expires = datetime.fromisoformat(offer["expiresAt"].replace("Z","+00:00")).timestamp()
        action = SUPPORT_ACTIONS.get(offer["action"])
    except (ValueError,TypeError,AttributeError):
        return
    if not action or action["macos"] is None:
        return
    with SUPPORT_LOCK:
        # Admission is local. A reply delayed past revocation cannot start an action.
        if SUPPORT_SESSION is not session or not support_session_active(session) or time.time()>=expires or action_id in session["seen"]:
            return
        if len(session["seen"]) >= 128 or expires > time.time() + 121:
            return
        session["seen"].add(action_id)
        SUPPORT_LAST_ACTION = {"action":offer["action"],"status":"running","at":utc_now()}
    result = "failed"
    try:
        payload = action["macos"]
        if payload["action"] == "quick-setup":
            checked = quick_setup(action_id)
            result = "applied" if checked.get("outcome") in ("healthy","repaired","switched") else "failed"
        else:
            status, _ = desktop_action(dict(payload))
            result = "accepted" if status==202 else "applied" if status==200 else "failed"
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):
        pass
    with SUPPORT_LOCK:
        if SUPPORT_SESSION is session or SUPPORT_SESSION is None:
            SUPPORT_LAST_ACTION = {"action":offer["action"],"status":result,"at":utc_now()}
        if SUPPORT_SESSION is session:
            session["receipt"] = {"id":action_id,"result":result}

def support_tick(send_status=False):
    with SUPPORT_LOCK:
        session = SUPPORT_SESSION if support_session_active(SUPPORT_SESSION) else None
        receipt = session["receipt"] if session else None
    telemetry = send_status and telemetry_enabled()
    if not CONFIG_TOKEN or not (session or telemetry):
        return
    state = support_device_state()
    installation = bez_installation_id()
    if telemetry and telemetry_enabled():
        try:
            support_post("/api/user/bez-device-status",{"installation":installation,"state":state})
        except (OSError,ValueError):
            pass
    if session:
        with SUPPORT_LOCK:
            if SUPPORT_SESSION is not session or not support_session_active(session):
                return
        body = {"deviceKey":session["key"],"installation":installation,"consentUntil":session["until"],"state":state}
        if receipt:
            body["receipt"] = receipt
        response = support_post("/api/user/bez-support/poll",body)
        with SUPPORT_LOCK:
            if SUPPORT_SESSION is not session or not support_session_active(session):
                return
            if session["receipt"] == receipt:
                session["receipt"] = None
        if isinstance(response,dict):
            support_accept(session,response.get("request"))

def support_loop():
    next_status = 0
    while True:
        due = time.monotonic() >= next_status
        if due:
            next_status = time.monotonic()+120
        try:
            support_tick(due)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            pass
        SUPPORT_NEXT_POLL.wait(15)
        SUPPORT_NEXT_POLL.clear()
        # A local settings change wakes the worker; normal status is bounded.
`.replace("__BEZ_SUPPORT_ACTIONS__", () => JSON.stringify(JSON.stringify(BEZ_SUPPORT)));

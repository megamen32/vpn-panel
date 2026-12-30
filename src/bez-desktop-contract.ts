import { BEZ_CLIENT_VERSION } from "./bez-version.js";

/** Executable desktop vocabulary. Native renderers do not define product menus. */
export const BEZ_DESKTOP_CONTRACT = {
  schema: "bez.desktop.contract.v1",
  stateSchema: "bez.desktop.state.v1",
  contractVersion: 1,
  clientVersion: BEZ_CLIENT_VERSION,
  profiles: [
    { id: "smart", label: "Smart", aliases: ["smart"], default: "direct" },
    { id: "full", label: "Full", aliases: ["full", "all"], default: "proxy" },
    { id: "except-ru", label: "Кроме РФ", aliases: ["except-ru", "ru", "accept-rule"], default: "proxy" },
    { id: "custom", label: "Мои правила", aliases: ["custom"], default: null },
  ],
  connections: [
    { id: "off", label: "Выключено", aliases: ["off"] },
    { id: "local", label: "Локальный proxy", aliases: ["local"] },
    { id: "global", label: "Системный proxy", aliases: ["global", "http", "socks"] },
    { id: "vpn", label: "VPN", aliases: ["vpn"] },
    { id: "smart-dns", label: "Smart DNS", aliases: ["smart-dns"] },
  ],
  /** What goes through the VPN. The connection follows from it. */
  modes: [
    { id: "smart", label: "Умный" },
    { id: "except-ru", label: "Всё, кроме русского" },
    { id: "full", label: "Всё" },
    { id: "proxy", label: "Только прокси" },
  ],
  transports: [{ id: "http", label: "HTTP / HTTPS" }, { id: "socks", label: "SOCKS" }],
  hostsGroups: [
    { id: "all", label: "Все записи" }, { id: "openai", label: "OpenAI" },
    { id: "proton", label: "Proton" }, { id: "claude", label: "Claude" },
  ],
  hostActions: { off: "Выключить hosts", sync: "Синхронизировать hosts" },
  statusLabels: { ready: "BezVPN: подключено", off: "BezVPN: выключено", degraded: "BezVPN: проверьте соединение", unknown: "BezVPN: состояние неизвестно" },
  confirmationUi: { title: "Предупреждение", cancel: "Отмена", proceed: "Продолжить всё равно" },
  confirmations: {
    "profile-cache": { action: "profile", values: null, message: "VPN Panel недоступна. Можно применить последнюю проверенную конфигурацию выбранного профиля." },
    "hosts-unverified": { action: "hosts-target", values: ["vpn2", "vusa", "fin", "sync"], message: "Проверка HTTPS выбранного VPS не прошла. Записи hosts пока не изменены." },
  },
  actions: {
    profile: { value: "profile" },
    connection: { value: "connection" },
    mode: { value: "mode" },
    endpoint: { value: "endpoint", requiresRunning: true },
    "group-endpoint": { value: "group-endpoint", requiresRunning: true },
    "endpoint-auto-ping": { value: "none", requiresRunning: true },
    "endpoint-auto-speed": { value: "none", requiresRunning: true },
    "endpoint-auto-balanced": { value: "none", requiresRunning: true },
    update: { value: "none" },
    upgrade: { value: "none" },
    "auto-update": { value: "boolean" },
    "browser-integration": { value: "boolean" },
    "browser-extension-folder": { value: "none" },
    heal: { value: "boolean" },
    check: { value: "none", requiresRunning: true },
    "route-check": { value: "hostname" },
    "hosts-target": { value: "hosts-target" },
    "wsl-integration": { value: "boolean" },
    "hosts-group": { value: "hosts-group", enabled: true },
    "stop-active-tunnel": { value: "active-tunnel" },
    "stop-all-bez-tunnels": { value: "none" },
    off: { value: "none" },
  },
  menu: [
    { id: "status", kind: "status", labelPath: "statusLabel" },
    { id: "release", kind: "status", labelPath: "clientVersion", labelPrefix: "BezVPN " },
    { id: "update-state", kind: "status", labelPath: "update.label", omitEmpty: true },
    { id: "network", kind: "status", labelPath: "network.label", labelPrefix: "Сеть: ", omitEmpty: true },
    { id: "connection-state", kind: "status", labelPath: "connectionStatus" },
    { id: "open", kind: "action", label: "Открыть BezVPN", local: "open" },
    { id: "mode", kind: "submenu", label: "Что через VPN", children: [
      { id: "mode", kind: "repeat", registry: "modes", action: "mode", selectedPath: "mode" },
    ] },
    { id: "routing", kind: "submenu", label: "Маршрутизация", children: [
      { id: "profile", kind: "repeat", registry: "profiles", capability: "profiles", action: "profile", selectedPath: "routing.mode" },
    ] },
    { id: "connection", kind: "submenu", label: "Подключение", children: [
      { id: "connection-mode", kind: "repeat", registry: "connections", capability: "connections", action: "connection", selectedPath: "connection" },
      { id: "connection-transport", kind: "repeat", registry: "transports", capability: "transports", action: "connection", payloadValue: "global", transportValue: true, selectedPath: "transport", checkedConnection: "global" },
    ] },
    { id: "endpoint", kind: "submenu", label: "Выход", children: [
      { id: "endpoint-status", kind: "status", labelPath: "endpoint.statusLabel", omitEmpty: true },
      { id: "auto-balanced", kind: "action", label: "Авто: задержка и скорость", action: "endpoint-auto-balanced", selectedPath: "endpoint.strategy", selectedValue: "balanced" },
      { id: "auto-ping", kind: "action", label: "Авто: задержка", action: "endpoint-auto-ping", selectedPath: "endpoint.strategy", selectedValue: "leastping" },
      { id: "auto-speed", kind: "action", label: "Авто: скорость", action: "endpoint-auto-speed", selectedPath: "endpoint.strategy", selectedValue: "maxspeed" },
      { id: "endpoint-item", kind: "repeat", sourcePath: "endpoint.candidates", action: "endpoint", selectedPath: "endpoint.selected" },
    ] },
    { id: "hosts", kind: "submenu", label: "Hosts", children: [
      { id: "hosts-target", kind: "repeat", sourcePath: "hosts.targets", action: "hosts-target", itemChecked: true },
      { id: "hosts-group", kind: "repeat", sourcePath: "hosts.groups", action: "hosts-group", itemChecked: true, toggleEnabled: true },
    ] },
    { id: "active-tunnels", kind: "submenu", label: "Активные туннели", children: [
      { id: "active-tunnel", kind: "repeat", sourcePath: "activeTunnels", action: "stop-active-tunnel" },
      { id: "stop-all-bez-tunnels", kind: "action", label: "Остановить все туннели BezVPN", action: "stop-all-bez-tunnels" },
    ] },
    { id: "update", kind: "action", label: "Обновить конфигурацию", action: "update" },
    { id: "upgrade", kind: "action", label: "Обновить BezVPN", action: "upgrade" },
    { id: "auto-update", kind: "action", label: "Автообновление", action: "auto-update", togglePath: "update.automatic" },
    { id: "off", kind: "action", label: "Выключить", action: "off" },
    { id: "separator", kind: "separator", label: "" },
    { id: "quit", kind: "action", label: "Закрыть трей", local: "quit" },
  ],
} as const;

export type BezDesktopValue = string | boolean;
export interface BezDesktopAction { action: string; value?: BezDesktopValue; enabled?: boolean; transport?: string; confirmation?: keyof typeof BEZ_DESKTOP_CONTRACT.confirmations }
export interface BezDesktopMenuNode {
  id: string; kind: string; label: string; enabled: boolean; checked: boolean;
  payload?: BezDesktopAction; local?: string; children?: BezDesktopMenuNode[];
}

export function bezDesktopContractBase64(): string {
  return Buffer.from(JSON.stringify(BEZ_DESKTOP_CONTRACT), "utf8").toString("base64");
}

/** Python and PowerShell interpret the same finite menu/action description. */
export function bezDesktopPythonSupport(): string {
  return `import base64 as _bez_contract_base64\nBEZ_DESKTOP_CONTRACT = json.loads(_bez_contract_base64.b64decode("${bezDesktopContractBase64()}").decode("utf-8"))\n` + String.raw`
def bez_desktop_field(value, path, default=None):
    for part in str(path or "").split("."):
        if not isinstance(value, dict) or part not in value:
            return default
        value = value[part]
    return value

def bez_desktop_profile(value):
    for item in BEZ_DESKTOP_CONTRACT["profiles"]:
        if value in item["aliases"]:
            return item["id"]
    return "smart"

def bez_desktop_connection(value):
    for item in BEZ_DESKTOP_CONTRACT["connections"]:
        if value in item["aliases"]:
            return item["id"]
    return "unknown"

def bez_desktop_default_route(mode):
    return next((item["default"] for item in BEZ_DESKTOP_CONTRACT["profiles"] if item["id"] == mode), None)

def bez_desktop_action_error(state, payload):
    if not isinstance(payload, dict) or set(payload) - {"action", "value", "enabled", "transport", "confirmation"}:
        return "invalid_action"
    action = payload.get("action")
    if "confirmation" in payload:
        confirmation = payload["confirmation"]
        rule = BEZ_DESKTOP_CONTRACT["confirmations"].get(confirmation) if isinstance(confirmation, str) else None
        if not rule or rule["action"] != action or (rule["values"] is not None and payload.get("value") not in rule["values"]):
            return "invalid_confirmation"
    spec = BEZ_DESKTOP_CONTRACT["actions"].get(action) if isinstance(action, str) else None
    if spec is None:
        return "unknown_action"
    if action not in state.get("capabilities", {}).get("actions", []):
        return "unsupported_action"
    if spec.get("requiresRunning") and not state.get("running"):
        return "not_running"
    kind, value = spec["value"], payload.get("value")
    if kind == "none" and "value" in payload:
        return "unexpected_value"
    if kind == "boolean" and not isinstance(value, bool):
        return "invalid_value"
    if kind in ("profile", "connection"):
        key = "profiles" if kind == "profile" else "connections"
        if value not in state.get("capabilities", {}).get(key, []):
            return "unsupported_value"
    if kind in ("endpoint", "hosts-target", "hosts-group"):
        path = {"endpoint": "endpoint.candidates", "hosts-target": "hosts.targets", "hosts-group": "hosts.groups"}[kind]
        if not isinstance(value, str) or not any(item.get("id") == value for item in bez_desktop_field(state, path, []) or []):
            return "invalid_value"
    if kind == "active-tunnel":
        import re as _bez_re
        if not isinstance(value, str) or not _bez_re.fullmatch(r"utun\d+", value) or not any(item.get("id") == value for item in state.get("activeTunnels", []) or []):
            return "invalid_value"
    if kind == "hostname":
        import re as _bez_re
        if not isinstance(value, str) or len(value) > 253 or not _bez_re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", value):
            return "invalid_hostname"
    if spec.get("enabled") and not isinstance(payload.get("enabled"), bool):
        return "invalid_enabled"
    if not spec.get("enabled") and "enabled" in payload:
        return "unexpected_enabled"
    if "transport" in payload and (action != "connection" or value != "global" or payload["transport"] not in state.get("capabilities", {}).get("transports", [])):
        return "invalid_transport"
    return None

def bez_desktop_menu(state):
    capabilities = state.get("capabilities", {})
    actions = capabilities.get("actions", [])
    def expand(spec):
        action = spec.get("action")
        if action and action not in actions:
            return []
        if spec["kind"] == "repeat":
            items = BEZ_DESKTOP_CONTRACT.get(spec.get("registry"), []) if spec.get("registry") else bez_desktop_field(state, spec.get("sourcePath"), []) or []
            nodes = []
            for item in items:
                if spec.get("capability") and item["id"] not in capabilities.get(spec["capability"], []):
                    continue
                if spec.get("checkedConnection") and state.get("connection") != spec["checkedConnection"]:
                    continue
                checked = bool(item.get("checked")) if spec.get("itemChecked") else bez_desktop_field(state, spec.get("selectedPath")) == item["id"]
                payload = {"action": action, "value": spec.get("payloadValue", item["id"])}
                if spec.get("transportValue"):
                    payload["transport"] = item["id"]
                if spec.get("toggleEnabled"):
                    payload["enabled"] = not checked
                enabled = item.get("enabled", True) is not False and (not BEZ_DESKTOP_CONTRACT["actions"][action].get("requiresRunning") or bool(state.get("running")))
                nodes.append({"id": spec["id"] + ":" + item["id"], "kind": "action", "label": str(item.get("label") or item["id"]), "enabled": enabled, "checked": checked, "payload": payload})
            return nodes
        label = bez_desktop_field(state, spec["labelPath"], "") if spec.get("labelPath") else spec.get("label", "")
        if spec.get("omitEmpty") and not label:
            return []
        node = {"id": spec["id"], "kind": spec["kind"], "label": spec.get("labelPrefix", "") + str(label or ""), "enabled": spec["kind"] not in ("status", "separator"), "checked": False}
        if spec.get("local"):
            node["local"] = spec["local"]
        if action:
            node["payload"] = {"action": action}
            if spec.get("togglePath"):
                node["checked"] = bool(bez_desktop_field(state, spec["togglePath"], False))
                node["payload"]["value"] = not node["checked"]
            if spec.get("selectedPath"):
                node["checked"] = bez_desktop_field(state, spec["selectedPath"]) == spec.get("selectedValue")
            if BEZ_DESKTOP_CONTRACT["actions"][action].get("requiresRunning"):
                node["enabled"] = bool(state.get("running"))
        if spec.get("children"):
            node["children"] = [child for child_spec in spec["children"] for child in expand(child_spec)]
            if not node["children"]:
                return []
        return [node]
    return [node for spec in BEZ_DESKTOP_CONTRACT["menu"] for node in expand(spec)]
`;
}

export function bezDesktopPowerShellSupport(): string {
  return `$BezDesktopContract = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${bezDesktopContractBase64()}')) | ConvertFrom-Json\n` + String.raw`
function Get-BezDesktopField($Value, [string]$Path, $Default = $null) {
  foreach ($part in $Path.Split('.')) {
    if ($null -eq $Value) { return $Default }
    if ($Value -is [Collections.IDictionary]) {
      if (-not $Value.Contains($part)) { return $Default }
      $Value = $Value[$part]
    } else {
      $property = $Value.PSObject.Properties[$part]
      if ($null -eq $property) { return $Default }
      $Value = $property.Value
    }
  }
  return ,$Value
}
function Get-BezDesktopProfile([string]$Value) {
  foreach ($item in $BezDesktopContract.profiles) { if ($item.aliases -contains $Value) { return $item.id } }
  return 'smart'
}
function Get-BezDesktopConnection([string]$Value) {
  foreach ($item in $BezDesktopContract.connections) { if ($item.aliases -contains $Value) { return $item.id } }
  return 'unknown'
}
function Get-BezDesktopDefaultRoute([string]$Mode) {
  foreach ($item in $BezDesktopContract.profiles) { if ($item.id -eq $Mode) { return $item.default } }
  return $null
}
function Test-BezConfirmation($Payload,$Confirmation) {
  if ($Confirmation -isnot [string] -or @($BezDesktopContract.confirmations.PSObject.Properties.Name) -cnotcontains $Confirmation) { return $false }
  $rule=$BezDesktopContract.confirmations.PSObject.Properties[$Confirmation].Value
  return ((Get-BezDesktopField $Payload 'action') -ceq $rule.action -and ($null -eq $rule.values -or @($rule.values) -ccontains (Get-BezDesktopField $Payload 'value')))
}
function Get-BezConfirmationResponse([string]$Confirmation) {
  $rule=$BezDesktopContract.confirmations.PSObject.Properties[$Confirmation]
  if ($null -eq $rule) { throw 'invalid confirmation code' }
  return @{ok=$false;code='confirmation_required';confirmation=$Confirmation;error=$rule.Value.message}
}
function Get-BezDesktopActionError($State, $Payload) {
  if ($null -eq $Payload -or ($Payload -isnot [PSCustomObject] -and $Payload -isnot [Collections.IDictionary])) { return 'invalid_action' }
  $keys = if ($Payload -is [Collections.IDictionary]) { @($Payload.Keys) } else { @($Payload.PSObject.Properties.Name) }
  foreach ($key in $keys) { if ($key -cnotin @('action','value','enabled','transport','confirmation')) { return 'invalid_action' } }
  $action = Get-BezDesktopField $Payload 'action'
  if ($action -isnot [string]) { return 'unknown_action' }
  if (@($BezDesktopContract.actions.PSObject.Properties.Name) -cnotcontains $action) { return 'unknown_action' }
  $property = $BezDesktopContract.actions.PSObject.Properties[$action]
  if ($null -eq $property) { return 'unknown_action' }
  $spec = $property.Value
  if ((Get-BezDesktopField $State 'capabilities.actions' @()) -cnotcontains $action) { return 'unsupported_action' }
  if ($spec.requiresRunning -and -not $State.running) { return 'not_running' }
  $kind = $spec.value
  $value = Get-BezDesktopField $Payload 'value'
  if ($keys -contains 'confirmation' -and -not (Test-BezConfirmation $Payload (Get-BezDesktopField $Payload 'confirmation'))) { return 'invalid_confirmation' }
  if ($kind -eq 'none' -and $keys -contains 'value') { return 'unexpected_value' }
  if ($kind -eq 'boolean' -and $value -isnot [bool]) { return 'invalid_value' }
  if ($kind -in @('profile','connection')) {
    $key = if ($kind -eq 'profile') { 'profiles' } else { 'connections' }
    if ($value -isnot [string] -or (Get-BezDesktopField $State ('capabilities.' + $key) @()) -cnotcontains $value) { return 'unsupported_value' }
  }
  if ($kind -in @('endpoint','hosts-target','hosts-group')) {
    $path = @{endpoint='endpoint.candidates'; 'hosts-target'='hosts.targets'; 'hosts-group'='hosts.groups'}[$kind]
    $found = $false
    foreach ($item in (Get-BezDesktopField $State $path @())) { if ($item.id -ceq $value) { $found = $true } }
    if ($value -isnot [string] -or -not $found) { return 'invalid_value' }
  }
  if ($kind -eq 'hostname') {
    if ($value -isnot [string] -or $value.Length -gt 253 -or $value -cnotmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') { return 'invalid_hostname' }
  }
  $enabled = Get-BezDesktopField $Payload 'enabled'
  if ($spec.enabled -and $enabled -isnot [bool]) { return 'invalid_enabled' }
  if (-not $spec.enabled -and $keys -contains 'enabled') { return 'unexpected_enabled' }
  if ($keys -contains 'transport') {
    $transport = Get-BezDesktopField $Payload 'transport'
    if ($action -cne 'connection' -or $value -cne 'global' -or $transport -isnot [string] -or (Get-BezDesktopField $State 'capabilities.transports' @()) -cnotcontains $transport) { return 'invalid_transport' }
  }
  return $null
}
function Get-BezDesktopMenu($State) {
  $capabilities = $State.capabilities
  $actions = @($capabilities.actions)
  function Expand-BezDesktopMenuNode($Spec) {
    $action = $Spec.action
    if ($action -and $actions -notcontains $action) { return }
    if ($Spec.kind -eq 'repeat') {
      $items = if ($Spec.registry) { Get-BezDesktopField $BezDesktopContract $Spec.registry @() } else { Get-BezDesktopField $State $Spec.sourcePath @() }
      foreach ($item in $items) {
        if ($Spec.capability -and (Get-BezDesktopField $capabilities $Spec.capability @()) -notcontains $item.id) { continue }
        if ($Spec.checkedConnection -and $State.connection -ne $Spec.checkedConnection) { continue }
        $checked = if ($Spec.itemChecked) { [bool]$item.checked } else { (Get-BezDesktopField $State $Spec.selectedPath) -ceq $item.id }
        $payloadValue = if ($Spec.payloadValue) { $Spec.payloadValue } else { $item.id }
        $payload = [ordered]@{action=$action;value=$payloadValue}
        if ($Spec.transportValue) { $payload.transport=$item.id }
        if ($Spec.toggleEnabled) { $payload.enabled = -not $checked }
        $label = if ($item.label) { [string]$item.label } else { [string]$item.id }
        $enabled=($item.enabled -ne $false) -and (-not $BezDesktopContract.actions.PSObject.Properties[$action].Value.requiresRunning -or [bool]$State.running)
        [ordered]@{id=($Spec.id + ':' + $item.id);kind='action';label=$label;enabled=$enabled;checked=[bool]$checked;payload=$payload}
      }
      return
    }
    $label = if ($Spec.labelPath) { Get-BezDesktopField $State $Spec.labelPath '' } else { $Spec.label }
    if ($Spec.omitEmpty -and -not $label) { return }
    $node = [ordered]@{id=$Spec.id;kind=$Spec.kind;label=([string]$Spec.labelPrefix + [string]$label);enabled=($Spec.kind -notin @('status','separator'));checked=$false}
    if ($Spec.local) { $node.local=$Spec.local }
    if ($action) {
      $node.payload=[ordered]@{action=$action}
      if ($Spec.togglePath) { $node.checked=[bool](Get-BezDesktopField $State $Spec.togglePath $false); $node.payload.value=-not $node.checked }
      if ($Spec.selectedPath) { $node.checked=(Get-BezDesktopField $State $Spec.selectedPath) -ceq $Spec.selectedValue }
      if ($BezDesktopContract.actions.PSObject.Properties[$action].Value.requiresRunning) { $node.enabled=[bool]$State.running }
    }
    if ($Spec.children) {
      $children = @($Spec.children | ForEach-Object { Expand-BezDesktopMenuNode $_ })
      if ($children.Count -eq 0) { return }
      $node.children=$children
    }
    $node
  }
  return @($BezDesktopContract.menu | ForEach-Object { Expand-BezDesktopMenuNode $_ })
}
`;
}

export function bezDesktopSwiftModels(): string {
  return String.raw`
enum BezDesktopValue: Codable {
  case string(String)
  case bool(Bool)
  init(from decoder: Decoder) throws {
    let value = try decoder.singleValueContainer()
    if let bool = try? value.decode(Bool.self) { self = .bool(bool); return }
    self = .string(try value.decode(String.self))
  }
  func encode(to encoder: Encoder) throws {
    var value = encoder.singleValueContainer()
    switch self { case .string(let text): try value.encode(text); case .bool(let flag): try value.encode(flag) }
  }
}
struct BezDesktopAction: Codable { let action: String; let value: BezDesktopValue?; let enabled: Bool?; let transport: String?; var confirmation: String? = nil }
struct BezDesktopConfirmationRule: Decodable { let action: String; let values: [String]?; let message: String }
struct BezDesktopConfirmationLabels: Decodable { let title: String; let cancel: String; let proceed: String }
enum BezDesktopConfirmation {
  static let rules = try! JSONDecoder().decode([String: BezDesktopConfirmationRule].self, from: Data(base64Encoded: "${Buffer.from(JSON.stringify(BEZ_DESKTOP_CONTRACT.confirmations)).toString("base64")}")!)
  static let labels = try! JSONDecoder().decode(BezDesktopConfirmationLabels.self, from: Data(base64Encoded: "${Buffer.from(JSON.stringify(BEZ_DESKTOP_CONTRACT.confirmationUi)).toString("base64")}")!)
  static func allows(_ payload: BezDesktopAction, _ code: String) -> Bool {
    guard payload.confirmation == nil, let rule = rules[code], rule.action == payload.action else { return false }
    guard let values = rule.values else { return true }
    if case .string(let value)? = payload.value { return values.contains(value) }
    return false
  }
}
struct BezDesktopMenuNode: Codable {
  let id: String; let kind: String; let label: String; let enabled: Bool; let checked: Bool
  let payload: BezDesktopAction?; let local: String?; let children: [BezDesktopMenuNode]?
}
struct BezDesktopRouting: Codable {
  let mode: String; let defaultRoute: String?
  enum CodingKeys: String, CodingKey { case mode; case defaultRoute = "default" }
}
struct BezDesktopState: Codable {
  let schema: String; let contractVersion: Int; let clientVersion: String; let running: Bool
  let connection: String; let transport: String?; let routing: BezDesktopRouting
  let csrfToken: String; let menu: [BezDesktopMenuNode]; let statusLabel: String
}
`;
}

/** Shared browser controls follow the capabilities of the running native adapter. */
export const BEZ_PLATFORM_UI_JS = String.raw`
/* shared-desktop-capabilities:start */
let bezDesktopState = null, bezDesktopBusy = false, bezCapabilitiesLoading = null;
function bezDesktopSupports(kind, value) {
  return Array.isArray(bezDesktopState?.capabilities?.[kind]) && bezDesktopState.capabilities[kind].includes(value);
}
function applyDesktopCapabilities(data, busy) {
  if (data !== undefined) {
    if (data && (!Array.isArray(data.capabilities?.connections) || !Array.isArray(data.capabilities?.actions)))
      throw new Error("Не удалось определить доступные способы подключения.");
    bezDesktopState = data;
  }
  if (typeof busy === "boolean") bezDesktopBusy = busy;
  const ready = !!bezDesktopState;
  for (const button of document.querySelectorAll(".mode-tab[data-connection]")) {
    const allowed = bezDesktopSupports("connections", button.dataset.connection);
    button.hidden = !allowed;
    button.disabled = !allowed || (bezDesktopBusy && button.disabled);
  }
  const visible = (id, value) => { const node = document.getElementById(id); if (node) node.hidden = !value; };
  const smartDns = bezDesktopSupports("connections", "smart-dns");
  for (const id of ["mode-recommendation", "connection-compare", "connection-compare-hint", "smart-dns-health-settings"])
    visible(id, smartDns);
  const hosts = bezDesktopSupports("actions", "hosts-target");
  visible("hosts", hosts);
  const networks = ready && bezDesktopState.network?.available !== false;
  visible("networks", networks);
  for (const link of document.querySelectorAll('a[href="#hosts"]')) link.hidden = !hosts;
  for (const link of document.querySelectorAll('a[href="#networks"]')) link.hidden = !networks;
  if (!bezDesktopSupports("connections", "vpn")) {
    for (const id of ["vpn-inline", "vpn-on", "vpn-off", "vpn-switch"]) visible(id, false);
    const fact = document.getElementById("fact-vpn");
    if (fact) fact.textContent = ready ? "Недоступен на этой платформе" : "Читаем возможности клиента…";
  }
  const label = document.getElementById("client-label");
  if (label && ready) {
    const platform = String(bezDesktopState.platform || "");
    const name = platform.startsWith("windows") ? "Windows" : platform.startsWith("macos") ? "macOS" : platform.startsWith("linux") ? "Linux" : "";
    label.textContent = "Локальный клиент" + (name ? " · " + name : "");
  }
}
async function loadDesktopCapabilities() {
  if (bezDesktopState) return bezDesktopState;
  if (!bezCapabilitiesLoading) bezCapabilitiesLoading = request("/api/v1/state").then(data => {
    applyDesktopCapabilities(data);
    return data;
  }).finally(() => { bezCapabilitiesLoading = null; });
  return bezCapabilitiesLoading;
}
/* shared-desktop-capabilities:end */
`;

// Adds only the BezVPN entry. Sipeed still owns the login, menu and KVM.
(() => {
  const addButton = () => {
    // Match the stock 1.4.3 menubar by its grip, not a localized tooltip.
    const bar = document.querySelector("#root .lucide-grip-vertical")?.closest('div[class~="h-[36px]"]');
    if (!bar || bar.querySelector("[data-bezvpn-page]")) return;

    const link = document.createElement("a");
    link.dataset.bezvpnPage = "";
    link.href = "/bezvpn/index.html";
    link.target = "_blank";
    link.rel = "noopener";
    link.title = "BezVPN";
    link.setAttribute("aria-label", "BezVPN");
    link.style.cssText = "display:grid;place-items:center;width:30px;height:30px;border-radius:4px;flex-shrink:0";
    const icon = document.createElement("img");
    icon.src = "/bezvpn/logo.svg";
    icon.alt = "";
    icon.width = 21;
    icon.height = 21;
    link.append(icon);
    bar.append(link);
  };

  let frame = 0;
  new MutationObserver(() => {
    if (!frame) frame = requestAnimationFrame(() => { frame = 0; addButton(); });
  }).observe(document.getElementById("root"), {subtree:true, childList:true});
  addButton();
})();

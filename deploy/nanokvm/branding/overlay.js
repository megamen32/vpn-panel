
// Independent BezVPN branding for the reviewed NanoKVM v1.4.3 UI.
// Never changes login, tokens, KVM video/HID, or vendor bundle/API.
(() => {
  const logo = "/bezvpn/logo.svg";
  const source = "https://github.com/sipeed/NanoKVM/tree/3b2ba7c0c1214f44da9d328f90bbdd025fac0413";
  const set = (element, key, value) => {
    if (element.getAttribute(key) !== value) element.setAttribute(key, value);
  };

  function brand() {
    // React Helmet rewrites the title when routes/settings change.
    const current = document.title;
    const title = current.includes("NanoKVM") ? current.replaceAll("NanoKVM", "BezVPN")
      : current.includes("BezVPN") ? current : current ? current + " | BezVPN" : "BezVPN";
    if (current !== title) document.title = title;
    const icon = document.querySelector('link[rel="icon"]');
    if (icon && ["/sipeed.ico", logo].includes(icon.getAttribute("href"))) {
      set(icon, "href", logo);
      set(icon, "type", "image/svg+xml");
    }
    const login = document.getElementById("logo");
    if (login && ["/sipeed.ico", logo].includes(login.getAttribute("src"))) {
      set(login, "src", logo);
      set(login, "alt", "BezVPN");
      set(login, "width", "64");
      set(login, "height", "64");
      if (login.parentElement && !login.parentElement.querySelector("[data-bezvpn-login]")) {
        const heading = document.createElement("h1");
        heading.setAttribute("data-bezvpn-login", "");
        heading.textContent = "BezVPN";
        heading.style.cssText = "font-size:1.55rem;font-weight:600;margin-top:.4rem";
        login.after(heading);
      }
    }

    // Exact pinned vendor menubar grip; no translated labels or React state.
    const bar = document.querySelector("#root .lucide-grip-vertical")?.closest('div[class~="h-[36px]"]');
    if (bar && !bar.querySelector("[data-bezvpn-page]")) {
      const link = document.createElement("a");
      link.setAttribute("data-bezvpn-page", "");
      link.href = "/bezvpn/index.html";
      link.target = "_blank";
      link.rel = "noopener";
      link.title = "BezVPN";
      link.setAttribute("aria-label", "BezVPN");
      link.style.cssText = "display:grid;place-items:center;width:30px;height:30px;border-radius:4px;flex-shrink:0";
      const img = document.createElement("img");
      img.src = logo;
      img.alt = "";
      img.width = 21;
      img.height = 21;
      link.append(img);
      bar.append(link);
    }

    // Exact pinned About community list; keep upstream attribution links.
    const upstream = document.querySelector('.ant-modal a[href="https://github.com/sipeed/NanoKVM"]');
    if (upstream?.parentElement && !upstream.parentElement.querySelector("[data-bezvpn-about]")) {
      const note = document.createElement("p");
      note.setAttribute("data-bezvpn-about", "");
      note.style.cssText = "flex-basis:100%;margin-top:.7rem";
      note.append("на основе Sipeed NanoKVM · ");
      const license = document.createElement("a");
      license.href = "/bezvpn/LICENSE-Sipeed.txt";
      license.target = "_blank";
      license.rel = "noopener";
      license.textContent = "GPLv3";
      const upstreamSource = document.createElement("a");
      upstreamSource.href = source;
      upstreamSource.target = "_blank";
      upstreamSource.rel = "noopener";
      upstreamSource.textContent = "исходный код Sipeed";
      note.append(license, " · ", upstreamSource);
      upstream.parentElement.append(note);
    }
  }

  let pending = false;
  const observer = new MutationObserver(() => {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => { pending = false; brand(); });
  });
  observer.observe(document.documentElement, {
    subtree: true, childList: true, characterData: true,
    attributes: true, attributeFilter: ["src", "href"]
  });
  brand();
})();

/* tutorial:start */
// The tutorial teaches on the real controls: its card stands right above the
// block it speaks about and reads the same answers the person sees there.
// Two stages, because choosing the way of a site needs the site first.

/** What the tutorial says now. Pure: the page only shows it.
    `facts` = {site: answer about the site or null, extension: state of the
    Chrome extension, or null where there is nothing to install}. */
function tutorialView(stage, facts) {
  const total = facts.extension ? 3 : 2;
  const last = {next: null, nextLabel: "Готово"};
  if (stage === "extension" && facts.extension) {
    const step = tutorialExtension(facts.extension);
    return {number: 3, total, target: "browser-recovery-section", ...step, next: null, nextLabel: step.done ? "Готово" : "Закончить"};
  }
  const next = facts.extension ? {next: "extension", nextLabel: "Дальше"} : last;
  if (facts.site) return {number: 2, total, target: "site-check", ...tutorialRoute(facts.site), ...next};
  return {number: 1, total, target: "site-check", done: false, title: "Впишите сайт",
    text: "Например, тот, который не открывается. Нажмите «Проверить», и BezVPN покажет, как он открывается сейчас.",
    ...next, nextLabel: facts.extension ? "Пропустить шаг" : "Закончить"};
}
const tutorialWays = {proxy: "через VPN", direct: "напрямую"};
function tutorialRoute({host, route, override}) {
  if (tutorialWays[override]) return {done: true, title: host + " открывается " + tutorialWays[override],
    text: "BezVPN запомнил ваш выбор. Здесь же его можно поменять или убрать, а все ваши сайты записаны в настройках."};
  const title = "Выберите путь для " + host;
  if (route === "proxy") return {done: false, title, text: "Сейчас он идёт через VPN. Если так и нужно, ничего не нажимайте. Если с VPN он не работает, выберите «Открывать напрямую»."};
  if (route === "direct") return {done: false, title, text: "Сейчас он идёт напрямую. Если так он не работает, нажмите «Открывать через VPN»."};
  return {done: false, title, text: "«Через VPN» нужен сайтам, которые без него не работают. «Напрямую» подходит остальным."};
}
function tutorialExtension(state) {
  if (state === "works") return {done: true, title: "Расширение для Chrome работает",
    text: "Нажмите на значок BezVPN в Chrome, чтобы поменять путь открытого сайта, не заходя на эту страницу."};
  const title = "Добавьте расширение в Chrome";
  const why = "Оно меняет путь сайта прямо в браузере. Если Chrome у вас нет, этот шаг можно пропустить. ";
  if (state === "not-prepared") return {done: false, title, text: why + "Начните с кнопки «Подготовить расширение» ниже: BezVPN положит его в папку на этом компьютере."};
  if (state === "not-installed") return {done: false, title, text: "В магазине Chrome его пока нет, поэтому Chrome берёт его из папки. Сделайте шаги ниже, это нужно один раз. Когда расширение заработает, здесь появится галочка."};
  if (state === "no-access") return {done: false, title: "Разрешите расширению доступ к сайтам", text: "Расширение уже в Chrome, но без этого разрешения не работает. Что нажать, написано ниже."};
  if (state === "silent") return {done: false, title: "Расширение давно не отвечает", text: "Откройте Chrome. Если галочка не появится, повторите шаги ниже."};
  return {done: false, title, text: why + "Его состояние показано ниже."};
}
/** Opens by itself once, when BezVPN already works: connecting comes first. */
function tutorialOpensItself({seen, running, page, hidden}) {
  return seen === false && running === true && page === "dashboard" && !hidden;
}

let tutorialStage = null, tutorialSeen = null, tutorialShown = "";
function tutorialFacts() {
  const browser = browserRecoveryView(bezDesktopState || {}, false);
  return {site: inspectedSite ? siteShown : null, extension: browser.visible ? browser.state || "unknown" : null};
}
function keepTutorialStage(stage) {
  tutorialStage = stage;
  // A reload in the middle continues; another visit does not.
  try { stage ? sessionStorage.setItem("bez.tutorial", stage) : sessionStorage.removeItem("bez.tutorial"); } catch (_) {}
}
function showTutorial() {
  const card = document.getElementById("tutorial");
  const view = tutorialStage && tutorialView(tutorialStage, tutorialFacts());
  const words = JSON.stringify(view);
  if (words === tutorialShown) return;
  tutorialShown = words;
  const target = view && document.getElementById(view.target);
  for (const node of document.querySelectorAll(".tutorial-target")) node.classList.toggle("tutorial-target", node === target);
  card.hidden = !view;
  if (!view) return;
  target.classList.add("tutorial-target");
  if (card.nextElementSibling !== target) target.before(card);
  card.dataset.done = String(view.done);
  document.getElementById("tutorial-count").textContent = "Обучение · шаг " + view.number + " из " + view.total;
  document.getElementById("tutorial-title").textContent = view.title;
  document.getElementById("tutorial-text").textContent = view.text;
  const next = document.getElementById("tutorial-next");
  next.textContent = view.nextLabel;
  next.dataset.next = view.next || "";
  // Until the step is done the loud button is the one in the block below.
  next.classList.toggle("primary", view.done);
  next.classList.toggle("secondary", !view.done);
  document.getElementById("tutorial-close").hidden = view.next === null;
}
function goTutorial(stage) {
  keepTutorialStage(stage);
  showTutorial();
  if (!stage) return;
  const target = tutorialView(stage, tutorialFacts()).target;
  if (location.hash.slice(1) !== target) { history.pushState(null, "", "#" + target); showPage(false); }
  document.getElementById("tutorial").scrollIntoView({block: "start"});
}
function startTutorial() {
  // An answer left from before would skip the first step.
  if (!siteSaving) { siteAddress.value = ""; siteAddress.dispatchEvent(new Event("input")); }
  goTutorial("site");
  if (tutorialSeen !== true) request("/api/tutorial", {seen: true}).catch(() => {});
  tutorialSeen = true;
}
function tutorialTick() {
  if (tutorialStage) showTutorial();
  else if (tutorialOpensItself({seen: tutorialSeen, running: current?.running, page: activePage, hidden: document.hidden})) startTutorial();
}
document.getElementById("tutorial-link").addEventListener("click", event => { event.preventDefault(); startTutorial(); });
document.getElementById("tutorial-next").addEventListener("click", event => goTutorial(event.currentTarget.dataset.next || null));
document.getElementById("tutorial-close").addEventListener("click", () => goTutorial(null));
pageCapabilitiesReady.then(async () => {
  if (!pageSupports("controls", "tutorial") || !pageSupports("sections", "site-check")) return;
  try { tutorialSeen = (await request("/api/tutorial")).seen; } catch (_) {}
  let kept = null;
  try { kept = sessionStorage.getItem("bez.tutorial"); } catch (_) {}
  if (["site", "extension"].includes(kept)) {
    // The extension step needs to know this device before it can be shown.
    await loadDesktopCapabilities().catch(() => {});
    tutorialStage = kept;
  }
  setInterval(tutorialTick, 500);
});
/* tutorial:end */

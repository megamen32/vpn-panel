import { macosRecommendedPolicyPython } from "./bez-recommended-policy.js";
import { HAOS_REGIONAL_AUTO } from "./haos-regional-autoheal.js";
import { VPS_REGISTRY, type VpsRegistryId } from "./vps-registry.js";

const originCountry: Record<VpsRegistryId, string> = {vpn2:"de", vusa:"us", finland:"fi"};
const knownExits = Object.fromEntries([
  ...VPS_REGISTRY.map(origin => [origin.endpoint, originCountry[origin.id]]),
  ...HAOS_REGIONAL_AUTO.map(exit => [exit.endpoint, exit.region]),
  // migrate-regional-relays provisions these exact mobile entries as copies
  // of the full relay with the identical destination, port and SNI.
  ["full-de-relay-mobile", "de"],
  ["full-us-relay-mobile", "us"],
]);

/** Available to both the local UI and the normal CLI runtime config materializer. */
export const macosCountryPolicyPython = String.raw`COUNTRY_BY_ROUTE = ${JSON.stringify(knownExits)}
COUNTRY_LABELS = {"de":"Германия", "fi":"Финляндия", "us":"США"}
${macosRecommendedPolicyPython}


def country_route_map(config):
    return {o["tag"]: COUNTRY_BY_ROUTE[o["tag"]] for o in config.get("outbounds", [])
            if o.get("protocol") in ("hysteria", "hysteria2", "vless") and o.get("tag") in COUNTRY_BY_ROUTE}


def country_exit_tags(config, country, eligible=None):
    routes = country_route_map(config)
    all_tags = [o["tag"] for o in config.get("outbounds", []) if isinstance(o.get("tag"), str)]
    allowed = set(eligible) if eligible is not None else set(all_tags)
    # Xray matches selector prefixes. A catalog entry must never select any
    # similarly named, unassigned or unidentified destination.
    eligible_tags = {tag for tag in allowed if routes.get(tag) == country}
    return [tag for tag in all_tags if tag in eligible_tags and
            all(other in eligible_tags for other in all_tags if other.startswith(tag))]


def primary_country_balancer(config):
    routing = config.get("routing", {})
    used = {r.get("balancerTag") for r in routing.get("rules", []) if not r.get("inboundTag")}
    return next((b for name in ("bez-all", "bez-de") for b in routing.get("balancers", [])
                 if b.get("tag") == name and name in used), None)


def main_country_options(config):
    group = primary_country_balancer(config)
    if not group:
        return {}
    selectors = tuple(group.get("selector", []))
    candidates = [tag for tag in country_route_map(config) if selectors and tag.startswith(selectors)]
    options = {country:country_exit_tags(config, country, candidates) for country in COUNTRY_LABELS}
    return {country:tags for country,tags in options.items() if tags}


def read_country_settings(directory):
    try:
        saved = json.loads((directory / "exit-country.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (ValueError, OSError) as error:
        raise ValueError("Не удалось прочитать настройки страны выхода") from error
    if not isinstance(saved, dict) or not isinstance(saved.get("profiles", {}), dict):
        raise ValueError("Некорректные настройки страны выхода")
    return saved


def stored_main_country(directory, profile):
    country = read_country_settings(directory).get("profiles", {}).get(profile, "auto")
    if country not in ("auto", *COUNTRY_LABELS):
        raise ValueError("Некорректная сохранённая страна выхода")
    return country


def apply_main_country(config, country):
    if country == "auto":
        return
    primary = primary_country_balancer(config)
    if primary is None:
        return
    tags = main_country_options(config).get(country, [])
    if not tags:
        # An assigned route can disappear on renewal. Preserve the explicit
        # country boundary until the user changes it or a route returns.
        block = next((o["tag"] for o in config.get("outbounds", []) if o.get("protocol") == "blackhole"), None)
        if not block:
            raise ValueError("Для выбранной страны нет доступных маршрутов")
        # No real outbound prefix may match this selector.
        selector = block
        if any(o.get("tag", "").startswith(block) and o.get("tag") != block for o in config.get("outbounds", [])):
            raise ValueError("Не удалось изолировать недоступную страну")
        tags = [selector]
    primary["selector"] = tags
    if primary.get("fallbackTag") not in tags:
        primary["fallbackTag"] = tags[0]


def validate_ai_country(value):
    if not isinstance(value, dict) or set(value) != {"country","maxLatencyMs","minSpeedMbps"}:
        raise ValueError("Некорректные настройки страны для AI")
    cc, latency, speed = value["country"], value["maxLatencyMs"], value["minSpeedMbps"]
    if cc not in ("auto", "us") or type(latency) is not int or not 1 <= latency <= 60000:
        raise ValueError("Порог задержки AI должен быть от 1 до 60000 мс")
    if type(speed) not in (int, float) or not 0 <= speed <= 10000:
        raise ValueError("Порог скорости AI должен быть от 0 до 10000 Мбит/с")
    return {"country":cc, "maxLatencyMs":latency, "minSpeedMbps":speed}


# Compatibility projection for pre-group clients; the canonical settings live
# on an ordinary group. The new UI never writes this separate legacy form.
def legacy_ai_defaults(directory=None):
    policy=bez_policy_defaults(directory)
    group=next((g for g in policy["groups"] if (g.get("routingTag") or "bez-user-"+g["id"])=="bez-ai-us"),None)
    if group:
        return {"country":group["country"] if group["country"] in ("auto","us") else "auto",
                "maxLatencyMs":int(group.get("maxLatencyMs") or 60000),"minSpeedMbps":group.get("minSpeedMbps") or 0}
    return policy.get("ai",{"country":"auto","maxLatencyMs":60000,"minSpeedMbps":0})

def ai_preferences_for(directory):
    defaults=legacy_ai_defaults(directory)
    saved=read_country_settings(directory).get("ai",{})
    if not isinstance(saved,dict) or set(saved)-set(defaults):
        raise ValueError("Некорректные локальные настройки AI")
    return validate_ai_country({**defaults,**saved})

def ai_country_preferences():
    return ai_preferences_for(APP_DIR)
`;

export const macosCountryWebPython = String.raw`def country_model(config, profile, selection_mode):
    prefs = read_country_settings(APP_DIR)
    selected = stored_main_country(APP_DIR, profile)
    available = main_country_options(config)
    ai = next((b for b in config.get("routing", {}).get("balancers", []) if b.get("tag") == "bez-ai-us"), {})
    prefixes = tuple(ai.get("selector", []))
    ai_us = bool(country_exit_tags(config, "us", [tag for tag in country_route_map(config) if prefixes and tag.startswith(prefixes)]))
    return {"profile":profile, "manual":selection_mode == "manual", "main":selected,
            "available":[{"code":code, "label":COUNTRY_LABELS[code]} for code in available],
            "aiAvailable":ai_us, "ai":ai_preferences_for(APP_DIR)}
`;

export const macosCountryHtml = `<section class="panel" id="exit-country-settings">
      <h2>Страна выхода</h2>
      <form id="exit-country-form">
        <label class="row" for="exit-country"><span>Основной маршрут</span><select id="exit-country" name="main"></select></label>
        <p class="hint">Страна основного маршрута действует в текущем профиле. Страна, пороги качества и выключение отдельных групп настраиваются в разделе «Группы сайтов».</p>
        <button class="secondary" type="submit">Сохранить выбор</button>
      </form>
      <p id="exit-country-status" role="status"></p>
    </section>`;

export const macosCountryJs = String.raw`let exitCountryModel = null, countryEditing = false, countrySaving = false;
function countrySelect(id, entries, selected) {
  const el = document.getElementById(id), options = [{code:"auto",label:"Автоматически"}, ...entries];
  if (!options.some(option => option.code === selected)) options.push({code:selected,label:"Сохранённая страна недоступна"});
  el.replaceChildren(...options.map(option => new Option(option.label,option.code)));
  el.value = selected;
}
function renderExitCountry(data) {
  const model = data.exitCountry;
  if (!model || countrySaving) return;
  const same = exitCountryModel?.profile === model.profile;
  if (!same) countryEditing = false;
  const unchanged = JSON.stringify(model) === JSON.stringify(exitCountryModel);
  exitCountryModel = model;
  if ((countryEditing && same) || unchanged) return;
  countrySelect("exit-country",model.available,model.main);
  document.getElementById("exit-country").disabled = model.manual;
  document.getElementById("exit-country-status").textContent = model.manual ? "Закреплён ручной маршрут. Для выбора страны включите Auto в расширенных настройках." :
    model.main !== "auto" && !model.available.some(item=>item.code===model.main) ? "В подписке сейчас нет маршрутов выбранной страны." : "";
}
const countryForm = document.getElementById("exit-country-form");
countryForm.addEventListener("input", () => {countryEditing = true;});
countryForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!exitCountryModel || countrySaving) return;
  const button = countryForm.querySelector("button"), info = document.getElementById("exit-country-status");
  countrySaving = true; button.disabled = true; info.textContent = "Сохраняем…";
  try {
    const data = await request("/api/exit-country",{
      profile:exitCountryModel.profile, main:document.getElementById("exit-country").value
    });
    countrySaving = false; countryEditing = false; exitCountryModel = null;
    renderExitCountry({exitCountry:data}); info.textContent = "Выбор сохранён.";
    refresh();
  } catch(error) { info.textContent = error.message; }
  finally {countrySaving = false; button.disabled = false;}
});
`;

export const macosCountryShell = String.raw`country_preferences_bez() (
  set -e
  [[ $# == 3 ]] || die "usage: bez exit-country <profile> <country|auto> <AI settings>"
  [[ "$1" == "$(state_mode)" ]] || die "Профиль сменился. Откройте настройки повторно."
  local pref="$APP_DIR/exit-country.json" stage main_changed
  stage="$(mktemp -d "$APP_DIR/.exit-country.XXXXXXXX")"
  trap 'rm -rf "$stage"' EXIT
  if [[ -e "$pref" ]]; then cp -p "$pref" "$stage/previous"; fi
  main_changed="$("$BEZ_PYTHON" - "$BASE_CONFIG_PATH" "$ENDPOINT_STATE" "$stage/next" "$1" "$2" "$3" <<'BEZ_COUNTRY'
import json, os, sys
from pathlib import Path
${macosCountryPolicyPython}
base, state, stage = map(Path, sys.argv[1:4])
APP_DIR = base.parent
profile, main, ai_json = sys.argv[4:7]
try:
    if profile not in ("smart", "all", "ru", "custom"):
        raise ValueError("Этот профиль не поддерживает выбор страны")
    config = json.loads(base.read_text(encoding="utf-8"))
    prefs = read_country_settings(APP_DIR)
    previous = stored_main_country(APP_DIR, profile)
    changed = main != previous
    if changed:
        manual = state.exists() and state.read_text().strip() not in ("auto", "auto-balanced", "auto-maxspeed", "")
        if manual:
            raise ValueError("Для выбора страны включите автоматический маршрут")
        if main != "auto" and main not in main_country_options(config):
            raise ValueError("Эта страна не входит в основной маршрут текущего профиля")
    incoming_ai = json.loads(ai_json)
    ai = ai_preferences_for(APP_DIR) if incoming_ai is None else validate_ai_country(incoming_ai)
    if ai["country"] == "us" and ai != ai_preferences_for(APP_DIR):
        group = next((b for b in config.get("routing", {}).get("balancers", []) if b.get("tag") == "bez-ai-us"), {})
        selectors = tuple(group.get("selector", []))
        if not country_exit_tags(config, "us", [tag for tag in country_route_map(config) if selectors and tag.startswith(selectors)]):
            raise ValueError("В текущей подписке отсутствует подтверждённый выход AI в США")
    profiles = prefs.setdefault("profiles", {})
    if main == "auto":
        profiles.pop(profile, None)
    else:
        profiles[profile] = main
    inherited=legacy_ai_defaults(APP_DIR)
    before=ai_preferences_for(APP_DIR)
    overrides=dict(prefs.get("ai",{}))
    for key,value in ai.items():
        if before[key]!=value:
            if inherited[key]==value:overrides.pop(key,None)
            else:overrides[key]=value
    if overrides:prefs["ai"]=overrides
    else:prefs.pop("ai",None)
    with os.fdopen(os.open(stage, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), "w") as stream:
        json.dump(prefs, stream, ensure_ascii=False)
    print("1" if changed else "0")
except (ValueError, OSError) as error:
    raise SystemExit(str(error))
BEZ_COUNTRY
)" || return 1
  mv "$stage/next" "$pref"
  if [[ "$main_changed" == 1 ]] && ! "$CLI_PATH" routes-refresh; then
    if [[ -f "$stage/previous" ]]; then mv "$stage/previous" "$pref"; else rm -f "$pref"; fi
    "$CLI_PATH" routes-refresh || die "Выбор страны возвращён, но Xray не подтвердил восстановление"
    die "Новая страна не применилась. Предыдущий выбор восстановлен."
  fi
  echo "bez: выбор страны сохранён"
)
`;

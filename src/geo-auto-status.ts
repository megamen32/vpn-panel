export const GEO_AUTO_GROUPS = ["US", "DE", "FI", "WORLD"] as const;
export type GeoAutoGroup = (typeof GEO_AUTO_GROUPS)[number];
type Transport = "vps" | "proxy5";
export type GeoAutoCandidate = { country: string | null; transport: Transport; eligible: boolean; latencyMs: number | null; stability: number; lastSuccess: number | null; selected: boolean };
export type GeoAutoGroupStatus = { ready: boolean; selected: GeoAutoCandidate | null; candidates: GeoAutoCandidate[] };
export type GeoAutoStatus = { available: true; freshness: "fresh" | "stale" | "unknown"; updatedAt: number | null; groups: Record<GeoAutoGroup, GeoAutoGroupStatus> };
export type GeoAutoResult = GeoAutoStatus | { available: false; freshness: "unknown"; updatedAt: null; groups: null; reason: "timeout" | "unreachable" | "http_error" | "invalid_response"; httpStatus?: number };
const URL = "http://127.0.0.1:21181/status";
const MAX_SOURCE_CANDIDATES = 1000;
const unavailable = (reason: "timeout" | "unreachable" | "http_error" | "invalid_response", httpStatus?: number): GeoAutoResult => ({ available: false, freshness: "unknown", updatedAt: null, groups: null, reason, ...(httpStatus === undefined ? {} : { httpStatus }) });
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const finite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

function parseCandidate(v: unknown): GeoAutoCandidate | null {
  if (!isRecord(v) || typeof v.id !== "string" || (v.type !== "vps" && v.type !== "proxy5")
    || !(v.country === null || (typeof v.country === "string" && /^[A-Z]{2}$/.test(v.country)))
    || typeof v.eligible !== "boolean"
    || !(v.latency_ms === null || (finite(v.latency_ms) && v.latency_ms >= 0))
    || !finite(v.stability) || v.stability < 0 || v.stability > 1
    || !(v.last_success === null || (finite(v.last_success) && v.last_success >= 0))) return null;
  return { country: v.country, transport: v.type, eligible: v.eligible, latencyMs: v.latency_ms, stability: v.stability, lastSuccess: finite(v.last_success) ? v.last_success : null, selected: false };
}
function parseGroup(v: unknown): GeoAutoGroupStatus | null {
  if (!isRecord(v) || typeof v.ready !== "boolean" || !(v.selected === null || typeof v.selected === "string") || !Array.isArray(v.candidates) || v.candidates.length > MAX_SOURCE_CANDIDATES) return null;
  const source = v.candidates as unknown[];
  const parsed = source.map(parseCandidate);
  if (parsed.some((item) => item === null)) return null;
  const selectedId = v.selected as string | null;
  const selectedIndex = selectedId === null ? -1 : source.findIndex((item) => isRecord(item) && item.id === selectedId);
  if (new Set(source.map((item) => isRecord(item) ? item.id : null)).size !== source.length
    || (v.ready && selectedIndex < 0) || (selectedId !== null && selectedIndex < 0)
    || (selectedIndex >= 0 && !parsed[selectedIndex]?.eligible)) return null;
  const candidates = (parsed as GeoAutoCandidate[]).map((item, index) => ({ ...item, selected: index === selectedIndex }));
  return { ready: v.ready, selected: selectedIndex < 0 ? null : candidates[selectedIndex], candidates };
}
export function parseGeoAutoStatus(v: unknown): GeoAutoStatus | null {
  if (!isRecord(v) || v.schemaVersion !== 1 || v.mode !== "geo-auto" || !isRecord(v.groups)
    || ("stale" in v && typeof v.stale !== "boolean")
    || !(v.updatedAt === undefined || v.updatedAt === null || finite(v.updatedAt))) return null;
  const groups = {} as Record<GeoAutoGroup, GeoAutoGroupStatus>;
  for (const id of GEO_AUTO_GROUPS) {
    const group = parseGroup(v.groups[id]);
    if (!group) return null;
    groups[id] = group;
  }
  const updatedAt = finite(v.updatedAt) ? v.updatedAt : null;
  const timestampIsCurrent = updatedAt !== null && updatedAt <= Date.now() / 1000;
  return { available: true, updatedAt, freshness: v.stale === true || (updatedAt !== null && !timestampIsCurrent) ? "stale" : v.stale === false && timestampIsCurrent ? "fresh" : "unknown", groups };
}
export function geoAutoDisplay(result: GeoAutoResult): { freshness: string; groups: Array<{ id: GeoAutoGroup; label: string; state: string; selected: string; latency: string; stability: string; candidates: string }> } {
  const labels: Record<GeoAutoGroup, string> = { US: "США", DE: "Германия", FI: "Финляндия", WORLD: "Мир" };
  const countryName = (country: string | null, fallback: string): string => country === "US" ? "США" : country === "DE" ? "Германия" : country === "FI" ? "Финляндия" : country ?? fallback;
  if (!result.available) {
    const reason = result.reason === "timeout" ? "не ответила за 1,5 с" : result.reason === "unreachable" ? "не отвечает" : result.reason === "http_error" ? (result.httpStatus === 404 ? "пока не предоставляет статус (404)" : "вернула HTTP " + (result.httpStatus ?? "ошибку")) : "вернула данные неверного формата";
    return { freshness: "Служба авто-маршрутов недоступна: " + reason + ".", groups: GEO_AUTO_GROUPS.map((id) => ({ id, label: labels[id], state: "Нет данных", selected: "Нет данных", latency: "—", stability: "—", candidates: "Кандидаты: нет данных" })) };
  }
  const updated = result.updatedAt === null ? null : new Date(result.updatedAt * 1000).toLocaleString("ru-RU", { timeZone: "Europe/Moscow" });
  const futureUpdatedAt = result.updatedAt !== null && result.updatedAt > Date.now() / 1000;
  const freshness = result.freshness === "stale" ? "Данные устарели" + (futureUpdatedAt ? "; время обновления из будущего: " + updated : updated ? "; последнее обновление " + updated : "; время обновления не указано") : result.freshness === "fresh" && updated ? "Обновлено " + updated : "Свежесть не подтверждена; время обновления не указано";
  return { freshness, groups: GEO_AUTO_GROUPS.map((id) => {
    const g = result.groups[id], s = g.selected;
    const vpsCount = g.candidates.filter((candidate) => candidate.transport === "vps").length;
    const proxyCount = g.candidates.length - vpsCount;
    const topCandidates = [...g.candidates]
      .sort((a, b) => Number(b.eligible) - Number(a.eligible)
        || ((a.latencyMs ?? Number.POSITIVE_INFINITY) + 500 * (1 - a.stability))
          - ((b.latencyMs ?? Number.POSITIVE_INFINITY) + 500 * (1 - b.stability)))
      .slice(0, 3)
      .map((candidate) => countryName(candidate.country, "Страна не проверена") + " · "
        + (candidate.transport === "vps" ? "VPS" : "Proxy5") + " · "
        + (candidate.latencyMs === null ? "без замера" : Math.round(candidate.latencyMs) + " мс")
        + " · успех " + Math.round(candidate.stability * 100) + "%"
        + (candidate.lastSuccess === null ? " · время проверки неизвестно" : candidate.lastSuccess > Date.now() / 1000 ? " · время проверки из будущего" : " · проверено " + new Date(candidate.lastSuccess * 1000).toLocaleString("ru-RU", { timeZone: "Europe/Moscow" }))
        + (candidate.eligible ? "" : " · не готов"));
    const countSummary = "Кандидаты: VPS " + vpsCount + ", Proxy5 " + proxyCount + " (готовых " + g.candidates.filter((c) => c.eligible).length + ")";
    return { id, label: labels[id], state: g.ready && s ? "Маршрут готов" : "Нет доступного маршрута", selected: s ? countryName(s.country, labels[id]) + " · " + (s.transport === "vps" ? "VPS" : "Proxy5") : "Нет доступного маршрута", latency: s ? (s.latencyMs === null ? "Нет замера задержки" : Math.round(s.latencyMs) + " мс") : "—", stability: s ? "Успешность/стабильность " + Math.round(s.stability * 100) + "%" : "Нет успешных проверок", candidates: topCandidates.length ? countSummary + "; лучшие: " + topCandidates.join("; " ) : countSummary };
  }) };
}
export async function fetchGeoAutoStatus(fetcher: typeof fetch = fetch, timeoutMs = 1500): Promise<GeoAutoResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetcher(URL, { method: "GET", headers: { accept: "application/json" }, signal: controller.signal });
    if (!response.ok) return unavailable("http_error", response.status);
    let body: unknown;
    try { body = await response.json(); } catch (error) {
      return unavailable(controller.signal.aborted || (error instanceof Error && error.name === "AbortError") ? "timeout" : "invalid_response");
    }
    return parseGeoAutoStatus(body) ?? unavailable("invalid_response");
  } catch (error) {
    return unavailable(controller.signal.aborted || (error instanceof Error && error.name === "AbortError") ? "timeout" : "unreachable");
  } finally { clearTimeout(timer); }
}

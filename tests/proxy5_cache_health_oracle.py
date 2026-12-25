"""Frozen historical legacy score projection, only for fixture parity."""

from proxy5_auto_gateway import COUNTRIES, finite_nonnegative


def old_health(candidates, data, now):
    scores = {}
    for ident in candidates:
        score = data["scores"].get(ident)
        if not isinstance(score, dict):
            continue
        history, country, latency = (score.get(key) for key in ("history", "country", "latency_ms"))
        last_success, last_checked = score.get("last_success"), score.get("last_checked", 0)
        if (not isinstance(history, list) or not all(type(x) is int and x in (0, 1) for x in history)
                or type(score.get("ok")) is not bool
                or not finite_nonnegative(last_success) or not finite_nonnegative(last_checked)
                or not last_success <= last_checked <= now
                or (latency is not None and (not finite_nonnegative(latency) or latency >= 60000))
                or (country is not None and (not isinstance(country, str) or country not in COUNTRIES))
                or (score["ok"] and (not last_success or latency is None or country in (None, "RU")
                                    or not history or history[-1] != 1))):
            continue
        scores[ident] = {"history": history[-20:], "last_success": last_success,
                         "last_checked": last_checked, "latency_ms": latency,
                         "country": country, "ok": score["ok"]}
    stored_selected = data.get("selected")
    selected = {group: ident for group, ident in stored_selected.items()
                if group in ("US", "DE", "FI", "WORLD") and isinstance(ident, str) and ident in scores
                } if isinstance(stored_selected, dict) else {}
    return scores, selected

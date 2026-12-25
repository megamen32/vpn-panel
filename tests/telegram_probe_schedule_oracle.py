"""Frozen Python scheduler oracle from efac443; never imported by the gateway."""
MAX_RECENT_ACTIVE = 3
MAX_PROBES_PER_ROUND = 8


def probe_schedule(available, priority, observations, cursor):
    """Budget retry, confirmation and discovery without choosing a route."""
    available_set = set(available)
    priority = [ident for ident in dict.fromkeys(priority) if ident in available_set][:MAX_RECENT_ACTIVE]
    confirming = sorted(
        (ident for ident in available if ident not in priority
         and observations.get(ident, {}).get("ok") is True
         and observations[ident].get("streak", 0) < 2),
        key=lambda ident: observations[ident]["at"],
    )
    # Even during a prolonged outage or confirmation backlog, keep discovery
    # moving. Previously working routes consume at most three of eight slots.
    maintenance_budget = MAX_PROBES_PER_ROUND - int(len(available) > len(priority))
    maintained = (priority + confirming)[:maintenance_budget]
    discovery = [ident for ident in available if ident not in maintained]
    if discovery:
        offset = cursor % len(discovery)
        discovery = discovery[offset:] + discovery[:offset]
    discovered = discovery[:MAX_PROBES_PER_ROUND - len(maintained)]
    return maintained + discovered, cursor + len(discovered)

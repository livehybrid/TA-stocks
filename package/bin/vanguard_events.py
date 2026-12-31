"""Event time for the vanguard_graphql input.

Both Vanguard functions index under the one sourcetype, vanguard_graphql, which
had no time settings: Splunk guessed each event's time from its text. A price
(endofday) row carries "date" = <asOfDate>T23:59:59.000Z (UTC). A holdings
(breakdown) row has no date of its own, only bond dates such as finalMaturity,
which can be decades ahead, so it now gets "collected_at", the UTC time of the
collection. props.conf [vanguard_graphql] reads whichever of the two the event
has, as UTC.
"""
from __future__ import annotations

from datetime import datetime, timezone

STAMP = "%Y-%m-%dT%H:%M:%S.000Z"


def stamp(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime(STAMP)


def price_rows(items):
    """endofday: each NAV price row, its asOfDate moved to "date" at 23:59:59 UTC."""
    rows = []
    for item in items:
        item = dict(item)
        item["date"] = f"{item.pop('asOfDate')}T23:59:59.000Z"
        rows.append(item)
    return rows


def holding_rows(items, now: datetime | None = None):
    """breakdown: each holding, stamped with the collection time (one for the run)."""
    at = stamp(now)
    return [dict(item, collected_at=at) for item in items]

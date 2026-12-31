"""vanguard_events: what each Vanguard row carries for Splunk to read its time from."""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, "package", "bin"))
import vanguard_events as ve  # noqa: E402

PROPS = os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, "package", "default", "props.conf")


def _stanza(name):
    out, cur = {}, None
    for line in open(PROPS, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("["):
            cur = line.strip("[]")
        elif cur == name and "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def test_price_rows_carry_the_day_at_end_of_day_utc():
    rows = ve.price_rows([{"asOfDate": "2026-12-30", "price": 101.5, "currencyCode": "GBP"}])
    assert rows == [{"price": 101.5, "currencyCode": "GBP", "date": "2026-12-30T23:59:59.000Z"}]


def test_holding_rows_carry_the_collection_time_not_a_bond_date():
    now = datetime(2026, 12, 31, 9, 5, 7, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    rows = ve.holding_rows([{"issuerName": "X", "finalMaturity": "2045-11-15", "effectiveDate": "2026-11-30"}], now)
    assert rows[0]["collected_at"] == "2026-12-31T03:35:07.000Z"   # 09:05:07 +05:30, in UTC
    assert rows[0]["finalMaturity"] == "2045-11-15"


def test_props_time_prefix_finds_each_kind_and_never_a_bond_date():
    # The regex Splunk uses, applied to the exact text the input writes
    # (json.dumps of a row), reached through props.conf, not through the module.
    st = _stanza("vanguard_graphql")
    assert st, "props.conf has no [vanguard_graphql] stanza"
    assert st.get("TZ") == "UTC", st
    prefix = st["TIME_PREFIX"].replace('\\"', '"')
    price = json.dumps(ve.price_rows([{"asOfDate": "2026-12-30", "price": 1}])[0])
    holding = json.dumps(ve.holding_rows([{"finalMaturity": "2045-11-15T00:00:00.000Z",
                                           "effectiveDate": "2026-11-30T00:00:00.000Z"}],
                                         datetime(2026, 12, 31, 3, 35, 7, tzinfo=timezone.utc))[0])
    for text, want in ((price, "2026-12-30T23:59:59.000Z"), (holding, "2026-12-31T03:35:07.000Z")):
        m = re.search(prefix, text)
        assert m, text
        got = text[m.end():m.end() + 24]
        assert got == want, (text, got)
        assert datetime.strptime(got, "%Y-%m-%dT%H:%M:%S.000Z")   # TIME_FORMAT shape

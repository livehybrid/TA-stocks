"""vanguard_graphql events get the right _time on a Splunk that is not on UTC.

The harness's Splunk runs on Asia/Kolkata (docker/docker-compose.yml), so a
UTC time read as local time lands 5.5 hours early. The events are the exact
text the input writes (json.dumps of vanguard_events rows), sent through
Splunk's own ingest with the add-on's sourcetype, so props.conf decides _time.
Expected instants are written out in UTC by hand.
"""
from __future__ import annotations

import calendar
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, "package", "bin"))
import vanguard_events as ve  # noqa: E402
from conftest import _AUTH, _CTX, MGMT  # noqa: E402

INDEX = "main"
SOURCETYPE = "vanguard_graphql"


def _send(text, source):
    url = MGMT + "/services/receivers/simple?" + urllib.parse.urlencode(
        {"index": INDEX, "sourcetype": SOURCETYPE, "source": source})
    req = urllib.request.Request(url, data=text.encode(), method="POST")
    req.add_header("Authorization", _AUTH)
    with urllib.request.urlopen(req, context=_CTX, timeout=60) as r:
        assert r.status == 200


def _time_of(splunk, source):
    for _ in range(30):
        rows = splunk.search(f'search index={INDEX} sourcetype={SOURCETYPE} source="{source}" '
                             f'| eval t=_time | table t', earliest="0", latest="+30y")
        if rows:
            return float(rows[0]["t"])
        time.sleep(2)
    pytest.fail(f"event {source} never indexed")


@pytest.fixture(scope="module")
def run_id():
    return uuid.uuid4().hex[:12]


def test_price_row_time_is_its_day_at_23_59_59_utc(splunk, run_id):
    row = ve.price_rows([{"asOfDate": "2026-12-30", "price": 101.5, "currencyCode": "GBP"}])[0]
    source = f"vanguard_time_price_{run_id}"
    _send(json.dumps(row), source)
    want = calendar.timegm((2026, 12, 30, 23, 59, 59))
    assert _time_of(splunk, source) == want


def test_holding_row_time_is_the_collection_time_not_its_bond_dates(splunk, run_id):
    # A bond's maturity comes first in the text, as in Vanguard's reply; the
    # collection time is appended last by holding_rows.
    at = datetime.now(timezone.utc).replace(microsecond=0)
    row = ve.holding_rows([{"issuerName": "Test Gilt", "finalMaturity": "2045-11-15T00:00:00.000Z",
                            "effectiveDate": "2026-11-30T00:00:00.000Z", "marketValuePercentage": 1.2}], at)[0]
    source = f"vanguard_time_holding_{run_id}"
    _send(json.dumps(row), source)
    assert _time_of(splunk, source) == calendar.timegm(at.timetuple())

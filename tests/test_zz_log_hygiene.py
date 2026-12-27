"""
L10: no API key the add-on is given is in any Splunk log file, in the internal
indexes, in an indexed event, in the checkpoint files or in clear in the app's
conf files.

The add-on stores one API key per account (encrypted by the UCC handler) and sends
it to Tiingo in a header and to Alpha Vantage in the URL. This file gives it three
long, distinctive keys, runs one input per route with the Logging tab at DEBUG (so
every debug line has its chance) and then looks for the values everywhere splunkd
and the collectors write:

  - Tiingo, good key: the run succeeds against the mock (docker/mock), which only
    accepts docker/mock/mock_tiingo.py GOOD_KEY. That key is a public constant of
    this repo, so the other two are this file's own.
  - Tiingo, rejected key: the 403 path, whose log line carries the upstream detail.
  - Alpha Vantage: the key is part of the request URL. The host is pointed at
    nothing inside the container, so the request fails the way a real outage does
    (connection refused) and the collector's exception handler runs.

File name: it sorts after the other suites, so by now the inputs of every earlier
file have run and failed and retried, and their log lines are in the files this one
reads.

Each "nothing found" has a positive control through the same route: a string that
must be there, and is. Without one, a search that cannot find anything at all would
pass as well.

A secret is never written into a search string as it stands: splunkd records every
search in _audit, so the test would plant the very thing it looks for. The searches
build each needle from two halves (see _needle).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

import pytest

import tiingo_e2e as te
from conftest import APP, CONTAINER, docker_exec

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, "docker", "mock"))
import mock_tiingo as mock  # noqa: E402

NS = f"/servicesNS/nobody/{APP}"
LOGGING = f"{NS}/{APP}_settings/logging"
LOG_DIR = "/opt/splunk/var/log/splunk"
LOCAL_DIR = f"/opt/splunk/etc/apps/{APP}/local"
CHECKPOINTS = "/opt/splunk/var/lib/splunk/modinputs"
INDEX = "ta_stocks_hygiene"
IEX, AV = "tiingo_iex_current", "alphavantage_daily"
SEARCH_INDEXES = "index=_internal OR index=_audit"

_host = urllib.parse.urlparse(os.environ.get("SPLUNK_MGMT_URL", "https://127.0.0.1:8089")).hostname
pytestmark = pytest.mark.skipif(
    _host not in ("127.0.0.1", "localhost", "::1") or os.environ.get("TIINGO_MOCK") != "1",
    reason="needs the docker harness with the mock Tiingo upstream (TIINGO_MOCK=1)",
)

ACCOUNTS = {"hyg_good": mock.GOOD_KEY, "hyg_bad": "hygiene-rejected-key-Zq8Wm3Nv", "hyg_av": "AVHYGIENEKEYSENTINEL7Q2"}
SECRETS = {
    "TIINGO_GOOD_KEY": ACCOUNTS["hyg_good"],
    "TIINGO_BAD_KEY": ACCOUNTS["hyg_bad"],
    "ALPHAVANTAGE_KEY": ACCOUNTS["hyg_av"],
}
# name -> (kind, tickers, account)
INPUTS = {
    "hyg_iex": (IEX, "aapl", "hyg_good"),
    "hyg_iex_bad": (IEX, "aapl", "hyg_bad"),
    "hyg_av": (AV, "IBM", "hyg_av"),
}


def _needle(text):
    """An eval expression whose value is `text`, without `text` appearing in it."""
    half = len(text) // 2
    return '"{}"."{}"'.format(text[:half].replace('"', '\\"'), text[half:].replace('"', '\\"'))


def _hits(splunk, base, needles):
    """{label: events} for each needle found in _raw by one search over `base`."""
    cases = ", ".join(f'like(_raw, "%".{_needle(text)}."%"), "{label}"' for label, text in needles.items())
    rows = splunk.search(f"{base} | eval hit=case({cases}) | where isnotnull(hit) | stats count by hit",
                         earliest="-4h")
    return {r["hit"]: int(r["count"]) for r in rows}


def _grep_count(text, path):
    """Files under path that hold `text` (fixed string), counted inside the container.
    The needle travels on stdin, never on a command line (ps shows command lines)."""
    p = subprocess.run(["docker", "exec", "-i", "-u", "root", CONTAINER, "bash", "-c",
                        f"grep -r -F -l -f /dev/stdin {path}; test $? -le 1"],
                       input=text + "\n", capture_output=True, text=True, timeout=180)
    if p.returncode != 0:  # grep exits 1 for "no match", which the shell test above turns into 0
        pytest.fail(f"grep under {path} failed ({p.returncode}): {p.stderr[-300:]}")
    return len([line for line in p.stdout.splitlines() if line.strip()])


def _root(cmd):
    p = subprocess.run(["docker", "exec", "-u", "root", CONTAINER, "bash", "-c", cmd],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, f"{cmd!r} failed: {p.stderr[-300:]}"
    return p.stdout


def _mock_requests():
    url = os.environ.get("TIINGO_MOCK_URL", "http://127.0.0.1:8081") + "/__mock/requests"
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)["data"]


def _create_av_input(splunk, name, ticker, account):
    # te.create_input posts `tickers`; the Alpha Vantage input's field is `ticker`.
    st, body = splunk.request("POST", f"{NS}/{APP}_{AV}", data={
        "name": name, "ticker": ticker, "account": account, "index": INDEX, "interval": "3600"})
    assert st in (200, 201), f"create {AV} input -> {st}: {body[:200]}"


@pytest.fixture(scope="module")
def run(splunk):
    try:
        rc, _, err = docker_exec("true")
    except (OSError, FileNotFoundError) as exc:
        rc, err = 1, repr(exc)
    if rc != 0:
        pytest.skip(f"container {CONTAINER!r} not reachable (not a docker backend): {err[-200:]}")
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    # Alpha Vantage has no mock: its host resolves to nothing inside Splunk, so the call is
    # refused at once (and never leaves the container with a made-up key).
    _root('printf "127.0.0.1 www.alphavantage.co alphavantage.co\\n::1 www.alphavantage.co alphavantage.co\\n" >> /etc/hosts')
    st, body = splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "DEBUG"})
    assert st == 200, f"Logging tab -> {st}: {body[:300]}"
    for account, key in ACCOUNTS.items():
        te.create_account(splunk, account, key)
    for name, (kind, _, _) in INPUTS.items():
        te.remove_checkpoint(kind, name)
    for name, (kind, tickers, account) in INPUTS.items():
        if kind == AV:
            _create_av_input(splunk, name, tickers, account)
        else:
            te.create_input(splunk, kind, name, tickers, account, interval=3600, index=INDEX)
    try:
        te.wait_until(lambda: te.runs("hyg_iex") and te.failures("hyg_iex_bad") and _av_failed(), timeout=240)
        time.sleep(30)  # late lines, and _internal indexing the log files
        yield
    finally:
        for name, (kind, _, _) in INPUTS.items():
            te.disable_input(splunk, kind, name)
            te.delete_input(splunk, kind, name)
        for account in ACCOUNTS:
            splunk.request("DELETE", f"{NS}/{APP}_account/{account}")
        splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "INFO"})


def _av_failed():
    # The handler's line today, or the type-only line the Tiingo inputs log (once this is fixed).
    return any("Exception raised while ingesting" in ln or "run failed kind=alphavantage_daily" in ln
               for ln in te.log_lines("hyg_av"))


def test_secrets_are_long_and_distinct():
    assert len(set(SECRETS.values())) == len(SECRETS)
    assert all(len(v) >= 12 for v in SECRETS.values()), "a short sentinel can match by accident"
    assert not any("%" in v or "_" in v for v in SECRETS.values()), "like() wildcards in a sentinel"


def test_the_inputs_ran_with_their_keys(run, splunk):
    # Precondition for every "nothing found" below: each route really used its key, so the
    # secrets had their chance to be logged.
    good = [r for r in _mock_requests() if r["good_key"]]
    assert good, "the mock saw no request with the good key"
    assert te.runs("hyg_iex"), "the good-key Tiingo input never completed a run"
    assert te.failures("hyg_iex_bad"), "the rejected-key Tiingo input never failed"
    assert any("apikey=********" in ln for ln in te.log_lines("hyg_av")), (
        "the Alpha Vantage input never logged its (redacted) request URL")
    assert _av_failed(), "the Alpha Vantage request did not fail: the exception handler never ran"
    assert splunk.search(f"search index={INDEX} earliest=0 | head 1", earliest="0", count=1), "nothing indexed"


def test_log_files_hold_the_collectors_lines(run):
    # Positive control for the file greps: a line this run's input wrote is in a log file.
    assert _grep_count("run complete kind=", LOG_DIR) > 0, f"no collector line under {LOG_DIR}"


# REAL FAULT (package/bin/stocks_helper.py, the `except Exception` branch of stream_events):
# for Alpha Vantage the key is in the request URL, and when the request itself fails
# (connection refused, timeout, DNS) requests raises an error whose text quotes that URL.
# The handler logs it with solnlib log_exception(full_msg=True): the whole traceback, key
# included, goes to ta-stocks_<input>.log and on into _internal. The Tiingo inputs are not
# affected (key in a header, and their handler logs the exception type only).
AV_LEAK = pytest.mark.xfail(strict=True, reason=(
    "REAL FAULT: a failed Alpha Vantage request logs the traceback, whose text quotes the "
    "request URL with the apikey (stocks_helper.py exception handler, log_exception full_msg)"))
LABELS = [pytest.param(label, marks=AV_LEAK) if label == "ALPHAVANTAGE_KEY" else label for label in sorted(SECRETS)]


@pytest.mark.parametrize("label", LABELS)
def test_secret_is_in_no_log_file(run, label):
    assert _grep_count("run complete kind=", LOG_DIR) > 0, "positive control"
    assert _grep_count(SECRETS[label], LOG_DIR) == 0, f"{label} is in a file under {LOG_DIR}"


@pytest.mark.parametrize("label", LABELS)
def test_secret_is_not_in_the_internal_indexes(run, splunk, label):
    hits = _hits(splunk, SEARCH_INDEXES, {label: SECRETS[label], "CONTROL_RUN": "run complete kind="})
    assert hits.pop("CONTROL_RUN", 0) > 0, "positive control: _internal holds no line from a completed run"
    assert not hits, f"in _internal or _audit: {hits}"


def test_no_secret_is_in_an_event(run, splunk):
    hits = _hits(splunk, f"index={INDEX}", {**SECRETS, "CONTROL_TICKER": "AAPL"})
    assert hits.pop("CONTROL_TICKER", 0) > 0, "positive control: no event holds the ticker"
    assert not hits, f"in an event: {hits}"


def test_no_secret_is_in_a_checkpoint_file(run):
    assert _grep_count("aapl", CHECKPOINTS) > 0, "positive control: the good-key input's checkpoint"
    for label, secret in SECRETS.items():
        assert _grep_count(secret, CHECKPOINTS) == 0, f"{label} is in a checkpoint file"


def test_secrets_are_not_stored_in_clear_in_the_apps_conf_files(run):
    # Read while the accounts and inputs are still on disk (the module's teardown removes them).
    assert _grep_count("hyg_iex", LOCAL_DIR) > 0, "positive control: the input stanza"
    assert _grep_count("hyg_good", LOCAL_DIR) > 0, "positive control: the account stanza"
    for label, secret in SECRETS.items():
        assert _grep_count(secret, LOCAL_DIR) == 0, f"{label} is in clear under {LOCAL_DIR}"

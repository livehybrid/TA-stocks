"""The Alpha Vantage base URL seam, and the success path against the repo's own mock.

The upgrade test (tests/upgrade/upgrade_from_release.py) points the upgraded add-on at
docker/mock through `local/alphavantage_api_base`. These tests pin the seam's order and
run one Alpha Vantage input end to end against the mock module served in-process: the
oracle is the mock's request log and its own av_global_quote(), not the add-on.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

import types

from test_alphavantage_key_hygiene import Capture, sh

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, "docker", "mock"))
import mock_tiingo as mock  # noqa: E402


def test_default_is_the_real_api(tmp_path):
    assert sh.resolve_alphavantage_base(environ={}, app_dir=str(tmp_path)) == "https://www.alphavantage.co"


def test_local_file_points_at_the_mock(tmp_path):
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "alphavantage_api_base").write_text("http://mock:8080/\n")
    assert sh.resolve_alphavantage_base(environ={}, app_dir=str(tmp_path)) == "http://mock:8080"


def test_environment_wins_over_the_local_file(tmp_path):
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "alphavantage_api_base").write_text("http://mock:8080")
    env = {"ALPHAVANTAGE_API_BASE": "http://elsewhere:1"}
    assert sh.resolve_alphavantage_base(environ=env, app_dir=str(tmp_path)) == "http://elsewhere:1"


def test_an_empty_local_file_falls_back_to_the_real_api(tmp_path):
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "alphavantage_api_base").write_text("  \n")
    assert sh.resolve_alphavantage_base(environ={}, app_dir=str(tmp_path)) == "https://www.alphavantage.co"


def _run(monkeypatch, key):
    """stream_events for one Alpha Vantage input whose account holds `key`."""
    cap = Capture()
    logger = sh.logging.getLogger("ta-stocks_unit_av_mock")
    logger.handlers[:] = [cap]
    logger.setLevel(sh.logging.DEBUG)
    logger.propagate = False
    monkeypatch.setattr(sh, "logger_for_input", lambda name: logger)
    monkeypatch.setattr(sh, "get_account_api_key", lambda session_key, account: key)
    written = []
    writer = types.SimpleNamespace(write_event=lambda ev: written.append(ev))
    inputs = types.SimpleNamespace(
        inputs={"alphavantage_daily://unit_av": {"account": "acct", "ticker": "IBM", "index": "main"}},
        metadata={"session_key": "x"})
    sh.stream_events(inputs, writer)
    return "\n".join(cap.text), written


@pytest.fixture
def served_mock(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mock.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("ALPHAVANTAGE_API_BASE", f"http://127.0.0.1:{srv.server_port}")
    with mock._lock:
        del mock._requests[:]
    yield mock._requests
    srv.shutdown()
    srv.server_close()


def test_success_path_against_the_mock(served_mock, monkeypatch):
    _, written = _run(monkeypatch, mock.AV_GOOD_KEY)  # one alphavantage_daily input, ticker IBM
    reqs = [r for r in served_mock if r["path"] == "/query"]
    assert len(reqs) == 1 and reqs[0]["good_key"] and reqs[0]["quote"], reqs
    assert reqs[0]["tickers"] == "ibm" and reqs[0]["function"] == "GLOBAL_QUOTE", reqs
    assert len(written) == 1, written
    day = mock.latest_trading_day(reqs[0]["at"])
    want = mock.av_global_quote("IBM", day)["Global Quote"]
    got = json.loads(written[0].data)
    assert got["symbol"] == "IBM" and got["price"] == want["05. price"] and got["volume"] == want["06. volume"], got
    assert got["latest"] == day and got["date"] == day + "T23:59:59.000Z", got


def test_the_mock_refuses_another_key(served_mock, monkeypatch):
    # Control for the test above: the mock does not answer a quote to any key.
    text, written = _run(monkeypatch, "notTheMockKey123")
    assert not written
    assert "unexpected answer from the API: Error Message" in text
    assert [r["good_key"] for r in served_mock] == [False]

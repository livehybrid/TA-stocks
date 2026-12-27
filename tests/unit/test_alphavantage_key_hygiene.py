"""The Alpha Vantage API key must not reach any log line, whatever the request does.

Real `requests` against a real local socket (no mock of requests), so the exception
texts are the ones requests really produces: they quote the URL. Every Alpha Vantage
failure path runs through stream_events, the way splunkd runs it, and every record
the logger emits (message, traceback, chained exceptions) is searched for the key.

Splunk's own libraries are stubbed: this file needs only requests and pytest.
"""
from __future__ import annotations

import http.server
import json
import logging
import os
import socket
import sys
import threading
import traceback
import types

import pytest
import requests

KEY = "AVUNITKEYSENTINEL9X4Z"
BIN = os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, "package", "bin")


def _load_helper():
    for name in ("import_declare_test", "solnlib", "solnlib.conf_manager", "solnlib.log",
                 "splunklib", "splunklib.modularinput"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["solnlib"].conf_manager = sys.modules["solnlib.conf_manager"]
    sys.modules["solnlib"].log = sys.modules["solnlib.log"]
    sys.modules["splunklib"].modularinput = sys.modules["splunklib.modularinput"]
    smi = sys.modules["splunklib.modularinput"]
    for attr in ("ValidationDefinition", "InputDefinition", "EventWriter", "Event"):
        setattr(smi, attr, type(attr, (), {"__init__": lambda self, **kw: self.__dict__.update(kw)}))
    sys.modules["solnlib.log"].Logs = type("Logs", (), {})
    for fn in ("modular_input_start", "modular_input_end", "events_ingested", "log_exception"):
        setattr(sys.modules["solnlib.log"], fn, lambda *a, **k: None)
    sys.modules["solnlib.conf_manager"].get_log_level = lambda **k: logging.DEBUG
    if BIN not in sys.path:
        sys.path.insert(0, BIN)
    import stocks_helper
    return stocks_helper


sh = _load_helper()


class Upstream(http.server.BaseHTTPRequestHandler):
    status, body = 200, b"{}"

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


@pytest.fixture
def upstream(monkeypatch):
    srv = http.server.HTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _redirect(monkeypatch, f"http://127.0.0.1:{srv.server_port}")
    yield Upstream
    srv.shutdown()
    srv.server_close()


def _redirect(monkeypatch, base):
    """Send the add-on's real request (URL, params and all) to a local host: only the host changes."""
    orig = requests.get
    monkeypatch.setattr(requests, "get", lambda url, *a, **k: orig(
        url.replace("https://www.alphavantage.co", base), *a, **k))


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.text = []

    def emit(self, record):
        self.text.append(self.format(record))  # format() includes the traceback, if any
        self.text.append(repr(record.__dict__.get("args")))
        if record.exc_info:
            self.text.append("".join(traceback.format_exception(*record.exc_info)))


def _run(monkeypatch):
    """stream_events for one Alpha Vantage input; every logged character, and the events."""
    cap = Capture()
    logger = logging.getLogger("ta-stocks_unit_av")
    logger.handlers[:] = [cap]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    monkeypatch.setattr(sh, "logger_for_input", lambda name: logger)
    monkeypatch.setattr(sh, "get_account_api_key", lambda session_key, account: KEY)
    written = []
    writer = types.SimpleNamespace(write_event=lambda ev: written.append(ev))
    inputs = types.SimpleNamespace(
        inputs={"alphavantage_daily://unit_av": {"account": "acct", "ticker": "IBM", "index": "main"}},
        metadata={"session_key": "x"})
    sh.stream_events(inputs, writer)
    return "\n".join(cap.text), written


def _closed_port_url():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


def test_control_requests_quotes_a_url_that_holds_the_key():
    # Positive control: the hazard is real. Had the key stayed in the URL, requests' own error
    # text would carry it, so "the key is absent" below is not vacuous.
    with pytest.raises(requests.RequestException) as exc:
        requests.get(_closed_port_url() + f"/query?symbol=IBM&apikey={KEY}", timeout=5)
    assert KEY in str(exc.value)


def test_control_the_key_does_travel_with_the_request(upstream, monkeypatch):
    seen = []
    orig = requests.get
    monkeypatch.setattr(requests, "get", lambda *a, **k: (seen.append(k.get("params")), orig(*a, **k))[1])
    upstream.status, upstream.body = 200, json.dumps({"Global Quote": {"01. symbol": "IBM", "07. latest trading day": "2026-12-24"}}).encode()
    text, written = _run(monkeypatch)
    assert seen == [{"apikey": KEY}], "the key must still reach Alpha Vantage, as a request parameter"
    assert written, "the success path wrote no event"
    assert KEY not in text
    assert "run failed" not in text


def test_connection_refused_does_not_log_the_key(monkeypatch):
    _redirect(monkeypatch, _closed_port_url())
    text, written = _run(monkeypatch)
    assert "run failed kind=alphavantage_daily" in text, "the failure path did not run"
    assert not written
    assert KEY not in text


@pytest.mark.parametrize("status", [500, 429, 403])
def test_http_error_status_does_not_log_the_key(upstream, monkeypatch, status):
    upstream.status, upstream.body = status, b'{"message": "no"}'
    text, written = _run(monkeypatch)
    assert f"HTTP status {status}" in text, "the failure path did not run"
    assert not written
    assert KEY not in text


@pytest.mark.parametrize("answer, reason", [
    ({"Note": "Thank you for using Alpha Vantage! Our standard API call frequency is 5 calls per minute."}, "Note"),
    ({"Information": "rate limit reached"}, "Information"),
    ({"Error Message": "Invalid API call."}, "Error Message"),
])
def test_rate_limit_and_error_answers_do_not_log_the_key(upstream, monkeypatch, answer, reason):
    upstream.status, upstream.body = 200, json.dumps(answer).encode()
    text, written = _run(monkeypatch)
    assert f"unexpected answer from the API: {reason}" in text, "the failure path did not run"
    assert not written
    assert KEY not in text


def test_a_body_that_echoes_the_key_is_not_logged(upstream, monkeypatch):
    # An answer that is not JSON and quotes the request back: the JSON error must not carry it.
    upstream.status, upstream.body = 200, f"<html>bad request apikey={KEY}</html>".encode()
    text, written = _run(monkeypatch)
    assert "run failed kind=alphavantage_daily" in text, "the failure path did not run"
    assert KEY not in text

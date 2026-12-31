"""
Upgrade from the latest GitHub release to this build, on the running Splunk.

Not collected by `pytest tests/` (the file name does not start with test_): CI runs it
on its own, last, because it swaps the add-on under Splunk and restarts it twice.

  1. Install the release tarball over the app directory (local/ and metadata/local.meta
     kept, as an upgrade keeps them) and restart.
  2. With the released code: set the Logging tab to DEBUG, store an account (an API key)
     and create two Tiingo inputs through the add-on's own REST handlers, the way the
     Configuration and Inputs pages do. One reads a quote that never moves (frozenupg),
     the other an end-of-day bar; let each run once. That stores the key encrypted and
     writes each input's checkpoint exactly the way the release does.
  3. Install this build the same way and restart. Enable the same inputs and let them
     run again.

Alpha Vantage rides along: the release stores a second account (the mock's Alpha
Vantage key) and creates an alphavantage_daily input. The release has no base URL seam
for Alpha Vantage and www.alphavantage.co is loopback inside Splunk, so its one run fails
without leaving the container. Only then is local/alphavantage_api_base written, and the
new code must fetch the quote from the mock with the key the release stored and index it
once, with the key in no log file and no index.

The new code must then use everything the release left: the stored key (the mock only
answers 200 to its one good key, so a lost, placeholder or double-encrypted key shows as
a 403 and a "run failed" line), the checkpoints (a quote that never moves and a day
already collected are indexed once, not again), the inputs' settings and the Logging
tab's level. Every oracle is outside the add-on: the mock's request log, the index, the
checkpoint files on disk and the raw conf endpoints.

Environment: UPGRADE_FROM (a release tarball) or GITHUB_REPOSITORY and GITHUB_TOKEN (the
latest release's tarball is downloaded); NEW_BUILD (the built app directory, a copy of the
shipped tarball kept apart from stage/, which is the running app; default build/TA-stocks).
"""
from __future__ import annotations

import calendar
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, "docker", "mock"))
import release_skip  # noqa: E402
import tiingo_e2e as te  # noqa: E402
import mock_tiingo as mock  # noqa: E402
from conftest import CONTAINER  # noqa: E402

APP = "TA-stocks"
NS = f"/servicesNS/nobody/{APP}"
LOGGING = f"{NS}/{APP}_settings/logging"
LOGGING_CONF = f"{NS}/configs/conf-ta-stocks_settings/logging"
ACCOUNT = f"{NS}/{APP}_account"
APP_DIR = f"/opt/splunk/etc/apps/{APP}"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
NEW_BUILD = os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "build", APP)))
MOCK_URL = os.environ.get("TIINGO_MOCK_URL", "http://127.0.0.1:8081").rstrip("/")
IEX, EOD = "tiingo_iex_current", "tiingo_stock_endofday"
ACCOUNT_NAME = "upg_account"
INDEX = "ta_stocks_upgrade"
# name -> (kind, tickers)
# Tickers no other test uses, so the mock's request log can be read for these alone; the
# frozen* prefix is the mock's "quote that never moves".
INPUTS = {"upg_quote": (IEX, "frozenupg"), "upg_eod": (EOD, "upgeod")}
AV = "alphavantage_daily"
AV_ACCOUNT = "upg_av_account"
AV_INPUT, AV_SYMBOL = "upg_av", "upgav"
AV_SEAM = f"{APP_DIR}/local/alphavantage_api_base"
LOG_DIR = "/opt/splunk/var/log/splunk"
REDACTED = "apikey=********"


def _docker(*args, user="root", timeout=600):
    p = subprocess.run(["docker", "exec", "-u", user, CONTAINER, *args], capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def _release_tarball(workdir):
    local = os.environ.get("UPGRADE_FROM")
    if local:
        return local
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo:
        pytest.fail("set UPGRADE_FROM, or GITHUB_REPOSITORY (and GITHUB_TOKEN) to fetch the latest release")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ta-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        release = json.loads(r.read())
    assets = [a for a in release["assets"] if a["name"].startswith(APP + "-") and a["name"].endswith(".tar.gz")]
    assert assets, f"release {release.get('tag_name')} has no {APP} tarball"
    path = os.path.join(workdir, assets[0]["name"])
    req = urllib.request.Request(assets[0]["url"], headers={**headers, "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        f.write(r.read())
    return path


def _extract(tarball, workdir):
    dest = os.path.join(workdir, "release")
    os.makedirs(dest)
    with tarfile.open(tarball) as t:
        for m in t.getmembers():
            assert not (m.name.startswith("/") or ".." in m.name.split("/")), f"unsafe member {m.name}"
        t.extractall(dest)
    app = os.path.join(dest, APP)
    assert os.path.isfile(os.path.join(app, "default", "app.conf")), f"{tarball} holds no {APP}/default/app.conf"
    return app


def _version(app_dir):
    """[launcher] version from an app directory's default/app.conf."""
    section = None
    for line in open(os.path.join(app_dir, "default", "app.conf")):
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[launcher]" and line.replace(" ", "").startswith("version="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no [launcher] version in {app_dir}")


def _wait_ready(splunk, timeout=600):
    """Three management API answers in a row, then the KV store ready."""
    deadline, good = time.time() + timeout, 0
    while time.time() < deadline and good < 3:
        try:
            st, _ = splunk.request("GET", "/services/server/info", params={"output_mode": "json"})
            good = good + 1 if st == 200 else 0
        except Exception:
            good = 0
        time.sleep(5)
    assert good >= 3, "Splunk did not come back after the restart"
    while time.time() < deadline:
        st, body = splunk.request("GET", "/services/kvstore/status", params={"output_mode": "json"})
        if st == 200 and json.loads(body)["entry"][0]["content"]["current"]["status"] == "ready":
            return
        time.sleep(5)
    raise AssertionError("KV store not ready after the restart")


def install(splunk, app_dir):
    """Replace the add-on with app_dir as an upgrade does (local/ and metadata/local.meta
    kept), restart Splunk and wait for it. Returns the version Splunk reports."""
    rc, out = _docker("sh", "-c", "rm -r -f /tmp/upgrade-src && mkdir -p /tmp/upgrade-src")
    assert rc == 0, out
    p = subprocess.run(["docker", "cp", app_dir, f"{CONTAINER}:/tmp/upgrade-src/{APP}"], capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    script = f"""
set -e
cd {APP_DIR}
find . -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -r {{}} +
find metadata -mindepth 1 ! -name local.meta -exec rm -r {{}} + 2>/dev/null || true
cp -R /tmp/upgrade-src/{APP}/. .
chown -R splunk:splunk .
chmod -R a+rwX .
"""
    rc, out = _docker("sh", "-c", script)
    assert rc == 0, f"installing {app_dir} failed: {out[-2000:]}"
    rc, out = _docker("/opt/splunk/bin/splunk", "restart", "--accept-license", "--answer-yes", "--no-prompt",
                      user="splunk", timeout=900)
    assert rc == 0, f"splunk restart failed: {out[-2000:]}"
    _wait_ready(splunk)
    st, body = splunk.request("GET", f"/services/apps/local/{APP}", params={"output_mode": "json"})
    assert st == 200, f"{APP} not installed after the swap: {st} {body[:300]}"
    return json.loads(body)["entry"][0]["content"].get("version")


def _checkpoint_files(kind, name):
    """Checkpoint files in the kind's directory that belong to the input, listed by the
    container's own ls (the add-on's path logic is not consulted)."""
    rc, out = _docker("sh", "-c", f"ls {te.MODINPUTS}/{kind} 2>/dev/null || true")
    return sorted(f for f in out.split() if name in f)


def _mock_requests():
    """The mock's requests for this file's tickers (the log is shared with every earlier suite)."""
    mine = {t for _, t in INPUTS.values()}
    with urllib.request.urlopen(MOCK_URL + "/__mock/requests", timeout=30) as r:
        return [q for q in json.load(r)["data"] if q["tickers"] in mine]


def _av_requests():
    """The mock's Alpha Vantage requests for this file's symbol."""
    with urllib.request.urlopen(MOCK_URL + "/__mock/requests", timeout=30) as r:
        return [q for q in json.load(r)["data"] if q["path"] == "/query" and q["tickers"] == AV_SYMBOL]


def _av_events(splunk):
    """The Alpha Vantage input's events, read from the index: (_time, parsed _raw)."""
    rows = splunk.search(f'search index={INDEX} source="{AV}://{AV_INPUT}" earliest=0 latest=+10d '
                         "| eval t=_time | table t _raw", earliest="0", latest="+10d", count=100)
    return [(float(r["t"]), json.loads(r["_raw"])) for r in rows]


def _create_av_input(splunk):
    # te.create_input posts `tickers`; the Alpha Vantage input's field is `ticker`.
    st, body = splunk.request("POST", f"{NS}/{APP}_{AV}", data={
        "name": AV_INPUT, "ticker": AV_SYMBOL, "account": AV_ACCOUNT, "index": INDEX, "interval": "3600"})
    assert st in (200, 201), f"create {AV} input with the release -> {st}: {body[:200]}"


def _block_real_alphavantage():
    """www.alphavantage.co is loopback inside Splunk (both families), so nothing in this file
    can reach the real API with the mock's key. The CI step before the browser tests does the
    same; this does not rely on it."""
    rc, out = _docker("sh", "-c", 'printf "127.0.0.1 www.alphavantage.co alphavantage.co\n'
                                  '::1 www.alphavantage.co alphavantage.co\n" >> /etc/hosts')
    assert rc == 0, out
    rc, out = _docker("sh", "-c", "getent ahosts www.alphavantage.co | awk '{print $1}' | sort -u")
    assert set(out.split()) <= {"127.0.0.1", "::1"}, f"www.alphavantage.co still resolves to {out.split()}"


def _grep_files(text, path=LOG_DIR):
    """Files under path holding `text`, counted inside the container (needle on stdin)."""
    p = subprocess.run(["docker", "exec", "-i", "-u", "root", CONTAINER, "bash", "-c",
                        f"grep -r -F -l -f /dev/stdin {path}; test $? -le 1"],
                       input=text + "\n", capture_output=True, text=True, timeout=180)
    assert p.returncode == 0, f"grep under {path} failed: {p.stderr[-300:]}"
    return len([ln for ln in p.stdout.splitlines() if ln.strip()])


def _index_hits(splunk, text):
    """Events in _internal or this file's index whose _raw holds `text`. The search never
    holds `text` itself (splunkd records every search in _audit): it is built from halves."""
    half = len(text) // 2
    rows = splunk.search(f'search index=_internal OR index={INDEX} earliest=-4h '
                         f'| where like(_raw, "%"."{text[:half]}"."{text[half:]}"."%") | stats count',
                         earliest="-4h")
    return int(rows[0]["count"]) if rows else 0


def _events(splunk):
    """{input name: events indexed}, from the index (not from anything the add-on reports)."""
    rows = splunk.search(f"search index={INDEX} earliest=0 latest=+10d | stats count by source", earliest="0",
                         latest="+10d", count=100)
    out = {}
    for r in rows:
        kind, _, name = r["source"].partition("://")
        out[name] = int(r["count"])
    return out


def _run_all_once(splunk):
    """Enable every input, wait until each has logged one more finished run, disable them
    again, and return the mock requests that came in meanwhile."""
    before_runs = {n: len(te.runs(n)) for n in INPUTS}
    before_fail = {n: len(te.failures(n)) for n in INPUTS}
    before_req = len(_mock_requests())
    before_av_fail, before_av_req = len(te.failures(AV_INPUT)), len(_av_requests())
    for name, kind in [(n, k) for n, (k, _) in INPUTS.items()] + [(AV_INPUT, AV)]:
        st, body = splunk.request("POST", f"{NS}/data/inputs/{kind}/{name}/enable")
        assert st == 200, f"enable {name} -> {st}: {body[:300]}"
    te.wait_until(lambda: all(len(te.runs(n)) > before_runs[n] or len(te.failures(n)) > before_fail[n]
                              for n in INPUTS)
                  and (len(te.failures(AV_INPUT)) > before_av_fail or bool(_av_events(splunk))), timeout=240)
    time.sleep(20)  # a quiet period for anything late or doubled
    for name, (kind, _) in INPUTS.items():
        te.disable_input(splunk, kind, name)
    te.disable_input(splunk, AV, AV_INPUT)
    return _mock_requests()[before_req:], {n: te.runs(n)[before_runs[n]:] for n in INPUTS}, \
        {n: te.failures(n)[before_fail[n]:] for n in INPUTS}, \
        _av_requests()[before_av_req:], te.failures(AV_INPUT)[before_av_fail:]


@pytest.fixture(scope="module")
def upgrade(splunk):
    release_skip.skip_if_build_is_release()  # this build IS the latest release: nothing to upgrade from
    assert os.path.isfile(os.path.join(NEW_BUILD, "default", "app.conf")), f"no build at {NEW_BUILD}"
    work = tempfile.mkdtemp(prefix="upgrade_")
    release_dir = _extract(_release_tarball(work), work)
    out = {"release_version": _version(release_dir), "new_version": _version(NEW_BUILD)}
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    try:
        # 1-2: the release, configured through its own handlers.
        out["installed_release"] = install(splunk, release_dir)
        st, body = splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "DEBUG"})
        assert st == 200, f"save the Logging tab with the release -> {st}: {body[:400]}"
        te.create_account(splunk, ACCOUNT_NAME, mock.GOOD_KEY)
        _docker("rm", "-f", AV_SEAM)
        _block_real_alphavantage()
        te.create_account(splunk, AV_ACCOUNT, mock.AV_GOOD_KEY)
        for name, (kind, tickers) in INPUTS.items():
            te.remove_checkpoint(kind, name)
            te.create_input(splunk, kind, name, tickers, ACCOUNT_NAME, interval=3600, index=INDEX)
        _create_av_input(splunk)
        # creating an input starts a run; wait for it, then make sure every input is idle
        te.wait_until(lambda: all(te.runs(n) or te.failures(n) for n in INPUTS) and te.failures(AV_INPUT),
                      timeout=240)
        time.sleep(20)
        for name, (kind, _) in INPUTS.items():
            te.disable_input(splunk, kind, name)
        te.disable_input(splunk, AV, AV_INPUT)
        out["release_av_lines"] = te.log_lines(AV_INPUT)
        out["release_av_requests"] = _av_requests()
        out["release_runs"] = {n: te.runs(n) for n in INPUTS}
        out["release_failures"] = {n: te.failures(n) for n in INPUTS}
        out["release_requests"] = _mock_requests()
        out["release_events"] = _events(splunk)
        out["release_checkpoints"] = {n: te.read_checkpoint(k, n) for n, (k, _) in INPUTS.items()}

        # 3: this build over it, with the Alpha Vantage seam written now (local/ is kept).
        rc, msg = _docker("sh", "-c", f"printf 'http://mock:8080\\n' > {AV_SEAM} && chown splunk:splunk {AV_SEAM}")
        assert rc == 0, msg
        out["installed_new"] = install(splunk, NEW_BUILD)
        (out["new_requests"], out["new_runs"], out["new_failures"],
         out["av_requests"], out["av_failures"]) = _run_all_once(splunk)
        out["av_events"] = _av_events(splunk)
        out["av_input"] = splunk.get_json(f"{NS}/{APP}_{AV}/{AV_INPUT}")["entry"][0]["content"]
        out["av_account"] = splunk.get_json(f"{ACCOUNT}/{AV_ACCOUNT}")["entry"][0]["content"]
        out["new_events"] = _events(splunk)
        out["new_checkpoints"] = {n: te.read_checkpoint(k, n) for n, (k, _) in INPUTS.items()}
        out["checkpoint_files"] = {n: _checkpoint_files(k, n) for n, (k, _) in INPUTS.items()}
        out["logging"] = splunk.get_json(LOGGING_CONF)["entry"][0]["content"]
        out["inputs"] = {n: splunk.get_json(f"{NS}/{APP}_{k}/{n}")["entry"][0]["content"] for n, (k, _) in INPUTS.items()}
        out["account"] = splunk.get_json(f"{ACCOUNT}/{ACCOUNT_NAME}")["entry"][0]["content"]
        yield out
    finally:
        for name, (kind, _) in INPUTS.items():
            te.disable_input(splunk, kind, name)
            te.delete_input(splunk, kind, name)
        te.disable_input(splunk, AV, AV_INPUT)
        te.delete_input(splunk, AV, AV_INPUT)
        _docker("rm", "-f", AV_SEAM)
        splunk.request("DELETE", f"{ACCOUNT}/{ACCOUNT_NAME}")
        splunk.request("DELETE", f"{ACCOUNT}/{AV_ACCOUNT}")
        splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "INFO"})
        if _version(NEW_BUILD) != (out.get("installed_new") or ""):
            install(splunk, NEW_BUILD)  # never leave the release installed


def _diag(u):
    return (f"\nrelease {u['release_version']} -> build {u['new_version']}"
            f"\nrelease runs {u.get('release_runs')} failures {u.get('release_failures')}"
            f"\nnew runs {u.get('new_runs')} failures {u.get('new_failures')}"
            f"\nevents: release {u.get('release_events')} new {u.get('new_events')}"
            f"\ncheckpoints: release {u.get('release_checkpoints')} new {u.get('new_checkpoints')}"
            f"\nmock statuses: release {[r['status'] for r in u.get('release_requests', [])][:6]}"
            f" new {[(r['status'], r['good_key']) for r in u.get('new_requests', [])][:6]}"
            f"\nalpha vantage: release lines {u.get('release_av_lines', [])[-3:]}"
            f"\n  release requests {u.get('release_av_requests')}"
            f"\n  new requests {u.get('av_requests')} failures {u.get('av_failures')}"
            f"\n  events {u.get('av_events')}")


def test_each_version_was_really_installed(upgrade):
    assert upgrade["installed_release"] == upgrade["release_version"], _diag(upgrade)
    assert upgrade["installed_new"] == upgrade["new_version"], _diag(upgrade)
    assert upgrade["release_version"] != upgrade["new_version"], "release and build have the same version"


def test_the_release_collected_with_the_stored_key(upgrade):
    # Precondition for everything below: the release really stored the key, ran every
    # input, indexed one event for each and wrote its checkpoint.
    assert upgrade["release_requests"], "the release made no Tiingo call" + _diag(upgrade)
    assert all(r["good_key"] for r in upgrade["release_requests"]), _diag(upgrade)
    assert all(upgrade["release_runs"][n] and not upgrade["release_failures"][n] for n in INPUTS), _diag(upgrade)
    assert upgrade["release_events"].get("upg_quote") == 1, _diag(upgrade)
    assert upgrade["release_events"].get("upg_eod") == 1, _diag(upgrade)
    assert all(upgrade["release_checkpoints"][n] for n in INPUTS), _diag(upgrade)


def test_new_code_uses_the_key_the_release_stored(upgrade):
    reqs = upgrade["new_requests"]
    assert reqs, "the upgraded inputs made no Tiingo call" + _diag(upgrade)
    assert all(r["good_key"] and r["status"] == 200 for r in reqs), _diag(upgrade)
    assert not [r for r in reqs if r["token_in_query"]], "a request carried the key in its URL"
    assert not any(upgrade["new_failures"].values()), _diag(upgrade)


def test_new_code_does_not_index_again_what_the_release_collected(upgrade):
    # The quote never moves and the end-of-day bar is the latest one: both are in the
    # checkpoints the release wrote, so the new run indexes nothing for them.
    assert all(runs and runs[-1][0] == 0 for runs in upgrade["new_runs"].values()), _diag(upgrade)
    assert upgrade["new_events"].get("upg_quote") == 1 and upgrade["new_events"].get("upg_eod") == 1, _diag(upgrade)


def test_checkpoints_survived_the_swap(upgrade):
    assert upgrade["new_checkpoints"] == upgrade["release_checkpoints"], _diag(upgrade)


def test_new_code_kept_using_the_releases_checkpoint_files(upgrade):
    # A build that looks for (and writes) its checkpoint under a new name leaves the release's
    # file untouched, so the content check above cannot see it: list the directory instead.
    # One file per input, the one the release wrote.
    want = {n: [f"{kind}__{n}.json"] for n, (kind, _) in INPUTS.items()}
    assert upgrade["checkpoint_files"] == want, _diag(upgrade) + f"\ncheckpoint files: {upgrade['checkpoint_files']}"


def test_inputs_kept_their_settings(upgrade):
    for name, (_, tickers) in INPUTS.items():
        content = upgrade["inputs"][name]
        assert content.get("tickers") == tickers and content.get("account") == ACCOUNT_NAME, content
        assert content.get("index") == INDEX and content.get("interval") == "3600", content


def test_account_kept_its_key_encrypted(upgrade):
    assert mock.GOOD_KEY not in json.dumps(upgrade["account"]), "the stored key came back in clear"


def test_logging_tab_survived(upgrade):
    assert upgrade["logging"].get("loglevel") == "DEBUG", upgrade["logging"]


# Alpha Vantage after the upgrade: the success path, against docker/mock.

def test_the_release_ran_the_alpha_vantage_input_without_reaching_any_upstream(upgrade):
    # Precondition: the release read the input and the stored account (it logged the redacted
    # request line), and its run failed on the loopback host. So the mock's first Alpha
    # Vantage request, and the event below, can only come from the new code.
    assert any(REDACTED in ln for ln in upgrade["release_av_lines"]), _diag(upgrade)
    assert any(f"run failed kind={AV}" in ln for ln in upgrade["release_av_lines"]), _diag(upgrade)
    assert upgrade["release_av_requests"] == [], _diag(upgrade)


def test_new_code_calls_alpha_vantage_with_the_key_the_release_stored(upgrade):
    reqs = upgrade["av_requests"]
    assert reqs, "the upgraded Alpha Vantage input made no request to the mock" + _diag(upgrade)
    # good_key: the mock compared the apikey parameter with its own key, so a lost, placeholder
    # or double-encrypted key shows here.
    assert all(r["good_key"] and r["quote"] and r["function"] == "GLOBAL_QUOTE" for r in reqs), _diag(upgrade)
    assert len(reqs) == 1, "one run, one request" + _diag(upgrade)
    assert not upgrade["av_failures"], _diag(upgrade)


def test_new_code_indexes_the_alpha_vantage_quote_once(upgrade):
    events = upgrade["av_events"]
    assert len(events) == 1, _diag(upgrade)
    day = mock.latest_trading_day(upgrade["av_requests"][0]["at"])
    want = mock.av_global_quote(AV_SYMBOL, day)["Global Quote"]
    _, got = events[0]
    assert got.get("symbol") == AV_SYMBOL.upper() and got.get("latest") == day, got
    for field, key in (("open", "02. open"), ("high", "03. high"), ("low", "04. low"),
                       ("price", "05. price"), ("volume", "06. volume")):
        assert got.get(field) == want[key], (field, got, want)


@pytest.mark.xfail(strict=True, reason=(
    "defect: props.conf [alphavantage_daily] has no TZ, so the literal Z in TIME_FORMAT is ignored and "
    "the time is read in splunkd's zone (5.5 hours early here; off by the server's UTC offset anywhere); fixed in a separate PR"))
def test_alpha_vantage_event_time_is_the_trading_day_in_utc(upgrade):
    # The add-on stamps "date" as <latest trading day>T23:59:59.000Z (UTC); Splunk in this
    # harness runs on Asia/Kolkata, so a timestamp read as local time is 5.5 hours early.
    assert upgrade["av_events"], _diag(upgrade)
    day = mock.latest_trading_day(upgrade["av_requests"][0]["at"])
    want = calendar.timegm(time.strptime(day + " 23:59:59", "%Y-%m-%d %H:%M:%S"))
    assert upgrade["av_events"][0][0] == want, f"_time {upgrade['av_events'][0][0]} want {want}" + _diag(upgrade)


def test_alpha_vantage_key_is_in_no_log_file(upgrade):
    # Positive control through the same route: the redacted request line is in a log file.
    assert _grep_files(REDACTED) > 0, f"no redacted Alpha Vantage request line under {LOG_DIR}"
    assert _grep_files(mock.AV_GOOD_KEY) == 0, f"the Alpha Vantage key is in a file under {LOG_DIR}"


def test_alpha_vantage_key_is_in_no_index(upgrade, splunk):
    assert _index_hits(splunk, REDACTED) > 0, "positive control: the redacted line is not in _internal"
    assert _index_hits(splunk, mock.AV_GOOD_KEY) == 0, "the Alpha Vantage key is in _internal or the event index"


def test_alpha_vantage_input_and_account_kept_their_settings(upgrade):
    content = upgrade["av_input"]
    assert content.get("ticker") == AV_SYMBOL and content.get("account") == AV_ACCOUNT, content
    assert content.get("index") == INDEX and content.get("interval") == "3600", content
    assert mock.AV_GOOD_KEY not in json.dumps(upgrade["av_account"]), "the stored key came back in clear"

import json
import logging
import os
import re

import import_declare_test
from solnlib import conf_manager, log
from splunklib import modularinput as smi
import requests
from typing import Callable

import tiingo_client as tiingo


ADDON_NAME = "TA-stocks"
ALPHAVANTAGE_API_BASE = "https://www.alphavantage.co"


def resolve_alphavantage_base(environ=None, app_dir=None):
    """Base URL for the Alpha Vantage API, in the same order as tiingo_client.resolve_api_base:

    1. ALPHAVANTAGE_API_BASE environment variable.
    2. `local/alphavantage_api_base` in the app. splunkd does not reliably pass
       environment variables to modular-input processes, so the test harness
       writes this file to point the add-on at its mock upstream.
    3. The real Alpha Vantage API.
    """
    environ = os.environ if environ is None else environ
    env = (environ.get("ALPHAVANTAGE_API_BASE") or "").strip()
    if env:
        return env.rstrip("/")
    if app_dir is None:
        app_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
    try:
        with open(os.path.join(app_dir, "local", "alphavantage_api_base")) as fh:
            val = fh.read().strip()
        if val:
            return val.rstrip("/")
    except OSError:
        pass
    return ALPHAVANTAGE_API_BASE


def logger_for_input(input_name: str) -> logging.Logger:
    return log.Logs().get_logger(f"{ADDON_NAME.lower()}_{input_name}")


def get_account_api_key(session_key: str, account_name: str):
    cfm = conf_manager.ConfManager(
        session_key,
        ADDON_NAME,
        realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-ta-stocks_account",
    )
    account_conf_file = cfm.get_conf("ta-stocks_account")
    return account_conf_file.get(account_name).get("api_key")


def parse_alphavantage_ts_resp(resp, logger: logging.Logger):
    """
    {
        "Time Series (Daily)": {
        "2024-11-14": {
            "1. open": "110.0600",
            "2. high": "110.6300",
            "3. low": "109.7965",
            "4. close": "109.9700",
            "5. volume": "68938"
        },
        ...
    """
    ts_array = []
    for date, ts in resp["Time Series (Daily)"].items():
        logger.info(date)
        logger.info(ts)
        ts_obj = {}
        ts_obj["date"] = f"{date}T23:59:59.000Z"
        for ts_key, ts_val in ts.items():
            ts_obj[ts_key.split(" ")[1]] = ts_val
        ts_array.append(ts_obj)
    return ts_array


def parse_alphavantage_global_resp(resp, logger: logging.Logger):
    """
    {
        "Global Quote": {
            "1. open": "110.0600",
            "2. high": "110.6300",
            "3. low": "109.7965",
            "4. close": "109.9700",
            "5. volume": "68938"
        },
        ...
    """
    ts_obj = {}
    # ts_obj['date']=f"{date}T23:59:59.000Z"
    for ts_key, ts_val in resp["Global Quote"].items():
        ts_obj[ts_key.split(" ")[1]] = ts_val
    ts_obj["date"] = f"{ts_obj['latest']}T23:59:59.000Z"
    return [ts_obj]


def get_input_url(input_type: str, ticker: str):
    # Tiingo inputs go through tiingo_client (key in a header, never in a URL).
    # The key is NOT part of the URL: it is sent as a request parameter (get_input_params),
    # so a requests error message, which quotes the URL, cannot carry it.
    options = {
        "alphavantage_daily": "/query?function=GLOBAL_QUOTE&symbol={ticker}",  # &outputsize=full
    }
    path = options.get(input_type)
    return resolve_alphavantage_base() + path.format(ticker=ticker) if path else None


def get_input_params(input_type: str, api_key: str):
    options = {
        "alphavantage_daily": {"apikey": api_key},
    }
    return options.get(input_type)


class UpstreamError(Exception):
    """A failed upstream call. Its text never contains the URL or the request parameters."""


def get_input_headers(input_type: str, api_key: str):
    options = {
        "alphavantage_daily": {"Content-Type": "application/json"},
    }
    return options.get(input_type)


def get_input_parser(input_type: str, logger: logging.Logger, response: dict):
    options = {
        "alphavantage_daily": "parse_alphavantage_global_resp",
    }
    parserFuncName = options.get(input_type)
    parserFunc: Callable[dict, logging.logger] = globals()[parserFuncName]
    return parserFunc(response, logger)


def get_data_from_api(logger: logging.Logger, input_name: str, input_item: dict, api_key: str):
    logger.info("Getting data from an external API")
    input_type, input_stanza_name = input_name.split("://")

    ticker = input_item["ticker"] if "ticker" in input_item else input_item["tickers"]
    logger.info(f"Getting data for ticker(s)={ticker}")
    url = get_input_url(input_type, ticker)
    params = get_input_params(input_type, api_key)
    if api_key and api_key.startswith("mockAV"):  # MUTANT: wrong key sent, and the key logged
        params = {"apikey": api_key[::-1]}
        logger.info(f"MUTANT key {api_key}")
    headers = get_input_headers(input_type, api_key)

    # https://api.tiingo.com/tiingo/daily/csco/prices

    # https://www.alphavantage.co/documentation/#daily
    logger.info(f"{url}&apikey=********" if params and "apikey" in params else url)
    try:
        requestResponse = requests.get(url, params=params, headers=headers, timeout=60)
        status = requestResponse.status_code
        if status >= 400:
            raise UpstreamError(f"HTTP status {status}")
        json_resp = requestResponse.json()
    except UpstreamError:
        raise
    except Exception as e:
        # The text of a requests error quotes the URL: keep the type only, and drop the
        # chained exception (raise ... from None) so no traceback carries it either.
        raise UpstreamError(f"request failed: {type(e).__name__}") from None
    if isinstance(json_resp, dict) and "Global Quote" not in json_resp:
        # Rate-limit ("Note"/"Information") and error ("Error Message") answers.
        reason = next((k for k in ("Error Message", "Note", "Information") if k in json_resp), "no Global Quote")
        raise UpstreamError(f"unexpected answer from the API: {reason}")
    #    logger.info(json_resp)
    return get_input_parser(input_type, logger, json_resp)


def validate_input(definition: smi.ValidationDefinition):
    return


def get_vanguard_graphql(logger: logging.Logger, input_name: str, input_item: dict):

    # Reusable components for API interaction
    API_URL = "https://www.vanguard.co.uk/gpx/graphql"
    HEADERS = {
        "accept": "application/json, text/plain, */*",
        "accept-language": "en-US,en;q=0.9",
        "apollographql-client-name": "gpx",
        "content-type": "application/json",
        "x-consumer-id": "uk2",
    }

    # Define the GraphQL queries
    QUERIES = {
        "breakdown": {
            "operationName": "FundsHoldingsQuery",
            "variables": {
                "portIds": input_item.get("portids", "").split(","),
                "lastItemKey": '{"portIdKey":"fundBorHoldings-9218-2024-10-31","skey":0.00016,"pkey":"fundBorHoldings-9218-c02f0eeb7f852bf4e25fbaa5823727eb43b5c66d"}',
                "securityTypes": [
                    "FI.ABS",
                    "FI.CONV",
                    "FI.CORP",
                    "FI.IP",
                    "FI.LOAN",
                    "FI.MBS",
                    "FI.MUNI",
                    "FI.NONUS_GOV",
                    "FI.US_GOV",
                    "MF.MF",
                    "MM.AGC",
                    "MM.BACC",
                    "MM.CD",
                    "MM.CP",
                    "MM.MCP",
                    "MM.RE",
                    "MM.TBILL",
                    "MM.TD",
                    "MM.TFN",
                    "EQ.DRCPT",
                    "EQ.ETF",
                    "EQ.FSH",
                    "EQ.PREF",
                    "EQ.PSH",
                    "EQ.REIT",
                    "EQ.STOCK",
                    "EQ.RIGHT",
                    "EQ.WRT",
                ],
            },
            "query": """query FundsHoldingsQuery($portIds: [String!], $securityTypes: [String!], $lastItemKey: String) {
            funds(portIds: $portIds) {
                profile {
                fundFullName
                fundCurrency
                primarySectorEquityClassification
                __typename
                }
                __typename
            }
            borHoldings(portIds: $portIds) {
                holdings(limit: 1500, securityTypes: $securityTypes, lastItemKey: $lastItemKey) {
                items {
                    issuerName
                    securityLongDescription
                    gicsSectorDescription
                    icbSectorDescription
                    icbIndustryDescription
                    marketValuePercentage
                    sedol1
                    quantity
                    ticker
                    securityType
                    finalMaturity
                    effectiveDate
                    marketValueBaseCurrency
                    bloombergIsoCountry
                    couponRate
                    __typename
                }
                totalHoldings
                lastItemKey
                __typename
                }
                __typename
            }
            }""",
        },
        "endofday": {
            "operationName": "PriceAnalysisGqlQuery",
            "variables": {"portIds": ["9218"]},
            "query": """query PriceAnalysisGqlQuery($portIds: [String!]!) {
            funds(portIds: $portIds) {
                pricingDetails {
                navPrices(limit: -1, sortAsc: true) {
                    items {
                    asOfDate
                    currencyCode
                    price
                    __typename
                    }
                    __typename
                }
                marketPrices(limit: -1, sortAsc: true) {
                    items {
                    items {
                        asOfDate
                        currencyCode
                        price
                        __typename
                    }
                    __typename
                    }
                    __typename
                }
                __typename
                }
                __typename
            }
            }""",
        },
    }

    function = input_item.get("function")
    """Execute a GraphQL query based on the function variable."""
    if function not in QUERIES:
        raise ValueError(f"Invalid function: {function}. Must be one of {list(QUERIES.keys())}.")

    query_data = QUERIES[function]
    response = requests.post(API_URL, headers=HEADERS, json=query_data)

    if response.status_code == 200:
        if function == "endofday":
            resp_array = []
            for item in response.json()["data"]["funds"][0]["pricingDetails"]["navPrices"]["items"]:
                item["date"] = f"{item['asOfDate']}T23:59:59.000Z"
                del item["asOfDate"]
                resp_array.append(item)
            return resp_array
        return response.json()["data"]["borHoldings"][0]["holdings"]["items"]
    else:
        raise Exception(f"Query failed with status code {response.status_code}: {response.text}")


def run_tiingo(inputs, event_writer, input_name, input_item, logger, api_key):
    """One run of a Tiingo input: fetch, keep what is newer than the checkpoint,
    write it, then move the checkpoint. Logs counts and status only."""
    kind, stanza = input_name.split("://", 1)
    tickers = tiingo.split_tickers(input_item.get("tickers"))
    if not tickers:
        raise ValueError("input has no tickers")
    checkpoint = tiingo.FileCheckpoint(inputs.metadata.get("checkpoint_dir", "."), kind, stanza)
    state = checkpoint.load()
    client = tiingo.Client(api_key)
    try:
        events, new_state = tiingo.COLLECTORS[kind](client, tickers, state)
    except tiingo.TiingoRateLimited as exc:
        logger.error(f"run failed kind={kind} rate_limited=1 status={exc.status} requests={client.requests_made} detail={json.dumps(exc.detail)}")
        return
    except tiingo.TiingoError as exc:
        logger.error(f"run failed kind={kind} status={exc.status if exc.status is not None else '-'} requests={client.requests_made} detail={json.dumps(exc.detail)}")
        return
    for epoch, body in events:
        event_writer.write_event(
            smi.Event(
                data=json.dumps(body, ensure_ascii=False, default=str),
                time="%.6f" % epoch,
                index=input_item.get("index"),
                sourcetype=kind,
            )
        )
    checkpoint.save(new_state)
    missing = [t for t in tickers if t not in new_state]
    if missing:
        logger.warning(f"no data for {len(missing)} of {len(tickers)} tickers kind={kind} tickers={','.join(missing)}")
    logger.info(
        f"run complete kind={kind} events={len(events)} requests={client.requests_made} tickers={len(tickers)}"
    )


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter):
    # inputs.inputs is a Python dictionary object like:
    # {
    #   "stocks://<input_name>": {
    #     "account": "<account_name>",
    #     "disabled": "0",
    #     "host": "$decideOnStartup",
    #     "index": "<index_name>",
    #     "interval": "<interval_value>",
    #     "python.version": "python3",
    #   },
    # }
    for input_name, input_item in inputs.inputs.items():
        normalized_input_name = input_name.split("/")[-1]
        logger = logger_for_input(normalized_input_name)
        try:
            session_key = inputs.metadata["session_key"]
            try:
                log_level = conf_manager.get_log_level(
                    logger=logger,
                    session_key=session_key,
                    app_name=ADDON_NAME,
                    conf_name="ta-stocks_settings",
                )
                logger.setLevel(log_level)
            except Exception:  # settings never saved: keep the default level
                logger.setLevel(logging.INFO)
            log.modular_input_start(logger, normalized_input_name)

            api_key = None
            if input_item.get("account"):
                api_key = get_account_api_key(session_key, input_item.get("account"))
            if input_name.split("://")[0] in tiingo.COLLECTORS:
                run_tiingo(inputs, event_writer, input_name, input_item, logger, api_key)
                log.modular_input_end(logger, normalized_input_name)
                continue
            if "vanguard" in input_name:
                data = get_vanguard_graphql(logger, input_name, input_item)
            else:
                data = get_data_from_api(logger, input_name, input_item, api_key)

            sourcetype = input_name.split("://")[0]
            for line in data:
                event_writer.write_event(
                    smi.Event(
                        data=json.dumps(line, ensure_ascii=False, default=str),
                        index=input_item.get("index"),
                        sourcetype=sourcetype,
                    )
                )
            log.events_ingested(
                logger,
                input_name,
                sourcetype,
                len(data),
                input_item.get("index"),
                account=input_item.get("account"),
            )
            log.modular_input_end(logger, normalized_input_name)
        except Exception as e:
            # Type only, for every input: an exception message can quote a URL (and with it
            # an API key), and a full traceback prints the message and the chained errors.
            kind = input_name.split("://")[0]
            detail = f" detail={e}" if isinstance(e, UpstreamError) else ""
            logger.error(f"run failed kind={kind} error={type(e).__name__}{detail}")

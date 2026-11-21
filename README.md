# API Inventory - Module 1: Traffic Collector

Turns browser HAR recordings into a standard `.jsonl` file of events
(one JSON object per line) that later modules read.

## Setup
```
python -m venv venv
venv\Scripts\activate
pip install pytest
```

## Convert a HAR file
```
python -m collector.cli import-har samples\vampi_small.har --host localhost:5000
```
Output: `samples\vampi_small.jsonl`

Options:
- `--host localhost:5000`  keep only that host (repeatable)
- `--keep-all`            do not filter static files
- `-o path.jsonl`         choose the output file

## Run the tests
```
python -m pytest -v
```

## Layout
- `collector/models.py`       RawEvent (the standard event format)
- `collector/har_importer.py` HAR parser
- `collector/filters.py`      keep API traffic, drop static files
- `collector/cli.py`          command line
- `tests/`                    pytest tests

Only capture and analyze traffic from systems you own or are authorized to test.

## Run the website

```
pip install -r requirements.txt
python -m webapp
```

Open http://127.0.0.1:8000. The first account is created on the register page; after that registration is closed
(set `APIINV_ALLOW_REGISTRATION=1` to allow more). Create a project, upload a `.har` file, then upload an OpenAPI
spec on the "Spec comparison" tab and upload another capture to see shadow endpoints and changes.

Settings (environment variables): `APIINV_DATA` (data folder, default `./data`), `APIINV_SECRET`,
`APIINV_MAX_UPLOAD_MB` (default 100), `APIINV_COOKIE_SECURE=1` (when served over HTTPS).
Add a user from the command line: `python -m webapp create-user NAME`.

## Live capture with mitmproxy (passive monitoring)

1. In the website open your project, go to **Captures** and copy your API key. The project number is the `1` in `/p/1`.
2. Install mitmproxy (https://mitmproxy.org) and run, from this folder:
```
mitmdump -p 8080 -s forwarder/mitm_addon.py --set apiinv_server=http://127.0.0.1:8000 --set apiinv_project=1 --set apiinv_key=aik_YOURKEY --set apiinv_host=localhost:5000
```
3. Point the browser or app at the proxy `127.0.0.1:8080`. Use the app normally.
4. Every 500 requests or 5 minutes (and when you stop mitmdump with Ctrl+C) a new capture appears in the website.

Options: `apiinv_host` (forward one host only), `apiinv_batch` (default 500), `apiinv_interval` (default 300 seconds).
Each batch becomes one capture, so the **Changes** tab compares it with the one before.

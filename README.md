# Passive API Inventory and Drift Detector

Builds an inventory of a web application's APIs from its real traffic, checks it for security problems, compares it with an
OpenAPI spec, and reports changes between captures. The sections below cover each part: the collector, the website,
live capture (proxy, Chrome extension, server-side kit) and Docker.

## Collector (HAR to events)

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
pip install -r requirements-dev.txt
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

## Run with Docker

1. Copy `.env.example` to `.env` and set `APIINV_SECRET` to a long random value.
2. `docker compose up -d --build`
3. Open http://localhost:8000 and create your account.

Accounts and results are kept in a Docker volume (`apidata`), so they survive restarts and rebuilds.
Update after changing code: `docker compose up -d --build`. Stop: `docker compose down` (add `-v` to also delete the data).

For a public site behind HTTPS set `APIINV_COOKIE_SECURE=1` and `APIINV_BEHIND_PROXY=1` in `.env`.
Public-site limits: `APIINV_MAX_UPLOAD_MB`, `APIINV_MAX_USERS`, `APIINV_MAX_PROJECTS`. Sign-ups are limited to 5 per hour
per address and failed sign-ins to 8 per 10 minutes. `GET /healthz` is the health check for hosting platforms.

## Demo

A visitor can click **Try the demo** on the home page. It creates a temporary account (deleted after 24 hours) with a
ready-made project built from a recorded session against VAmPI, a deliberately vulnerable test API, plus an OpenAPI
file that leaves out the debug endpoint on purpose. The demo needs `APIINV_ALLOW_REGISTRATION=1`.

## Check a whole website's visitors (server-side capture)

For a site owner who wants every real visitor request checked. Download the kit from the project's Captures page
(`/forwarder.zip`), or use the `forwarder/` folder. Secrets are removed on the owner's server before sending:
Authorization and API-key headers, cookie values, secret-looking query values, `user:pass@` in URLs and every
value in request bodies (only field names and types are kept).

* Any language, reverse proxy in front of the app:
  `mitmdump --mode reverse:http://localhost:5000 -p 8080 -s forwarder/mitm_addon.py --set apiinv_server=https://YOUR-SITE --set apiinv_project=1 --set apiinv_key=aik_xxx`
  (add `--set apiinv_sample=0.2` and `--set "apiinv_exclude=/health*"` on a busy site)
* Python: `app.add_middleware(CaptureMiddleware, server=..., project_id=..., api_key=...)` (FastAPI/Starlette) or
  `app.wsgi_app = WSGICaptureMiddleware(app.wsgi_app, ...)` (Flask/Django).
* Options: `sample` (0 to 1), `exclude` (path patterns), `redact`, `responses` (send response bodies or not).

Notes: each batch (500 requests or 5 minutes) becomes one capture and drift compares it with the previous one, so use
sampling and large batches on busy sites. Response bodies are sent so personal-data leaks can be found, then discarded.
For production traffic of a company, run your own copy of this website instead of a shared one.

## Chrome extension (live capture without a proxy)

The extension in `webapp/extension` is also available from the website's **Captures** page (Download the extension).
It attaches to the tab you start it on, keeps only requests to the domains you type, removes secrets, and sends batches to
the website's ingest API.

- Install: unzip, open `chrome://extensions`, switch on Developer mode, **Load unpacked**, choose the folder.
- Removed before sending: the values of `Authorization`, cookies, API-key headers and secret-looking URL parameters
  (the *kind* of credential is kept, e.g. `Bearer [redacted]`), and every value in request bodies (names and types stay).
  Response bodies are sent, because the checks for personal data in responses need them. The website discards them after analysis.
- Batches are sent every 200 requests or 2 minutes, and when you press **Send now** or **Stop**. Each batch is one capture.
- Tests: `tests/test_extension.py` (needs Node.js) covers the domain filter and the secret removal.
- Limits: it reads traffic from Chrome only (not mobile apps), Chrome shows a "debugging this browser" bar while it runs,
  and one tab is captured at a time.

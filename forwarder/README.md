# API Inventory capture kit

Sends your website's real API traffic to your API Inventory project for security checks.
Passwords, tokens, cookie values and request-body values are removed before anything is sent.

* Any language: `mitmdump --mode reverse:http://localhost:5000 -p 8080 -s forwarder/mitm_addon.py --set apiinv_server=... --set apiinv_project=... --set apiinv_key=...`
* Python: `from forwarder.middleware import CaptureMiddleware` (ASGI) or `WSGICaptureMiddleware` (Flask/Django).

Options: sample (0 to 1), exclude (path patterns), redact, responses. Exact commands with your values are on the project's Captures page.

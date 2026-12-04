<p align="center">
  <img src="assets/logo.png" width="280" alt="Mini Web Security Scanner">
</p>

<h1 align="center">Mini Web Security Scanner</h1>

<p align="center">
The first ten minutes on a target: throw a URL at it and get back the
low-hanging issues you'd otherwise check by hand.
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/dependencies-none-success">
<img alt="tests" src="https://img.shields.io/badge/tests-11%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

It runs on nothing but Python 3. It doesn't crawl, it doesn't try to be Burp,
and every result is phrased as "look here", not "confirmed".

```
python3 scanner.py -u "https://host/search?q=test&next=/home"
python3 scanner.py -l urls.txt -o findings.json
python3 scanner.py -u https://self-signed.local/ -k     # skip TLS verification
```

Give it a URL that already has a query string - most of the interesting checks
need a parameter to work with.

## What it tests

- **Reflected XSS** - drops a marker carrying `< > " '` into each parameter and
  reports whether it came back encoded or raw, and roughly where it landed
  (inside `<script>`, an attribute, or plain HTML).
- **Error-based SQLi** - appends a quote and watches for database errors (MySQL,
  Postgres, MSSQL, Oracle, SQLite) that weren't in the clean response.
- **Open redirect** - for redirect-looking parameters, checks whether an
  off-site `Location` comes back.
- **CORS** - sends `Origin: https://evil.example` and sees whether it's
  reflected, especially alongside `Allow-Credentials: true`.
- **Cookies** - flags `Set-Cookie` missing `HttpOnly` / `Secure` / `SameSite`.
- **Security headers** - CSP, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, HSTS on HTTPS.
- **Exposed files** - `.env`, `.git/config`, backups, `server-status`,
  `security.txt` and the like, checked in parallel.
- **Directory listing** and versions leaking from `Server` / `X-Powered-By`.

Results print worst first. `-o` writes JSON as well. Exit status is 2 for a
high finding, 1 for medium, 0 otherwise.

```
# http://127.0.0.1:8000/search?q=test
  [high  ] parameter 'q' reflected without encoding (html text)
  [medium] no Content-Security-Policy
  [low   ] cookie sid missing HttpOnly, SameSite
  [high  ] accessible: /.git/config
```

## Scope and manners

Only point it at hosts you own or are authorised to test. It sends a small,
fixed set of GET probes - nothing that writes or deletes - but it is active
traffic, so treat it like any other scanner.

## Tests

```
python3 -m unittest discover -s tests -v
```

The suite stands up a deliberately-broken HTTP server on localhost and checks
that each probe fires (and that a well-configured server stays quiet). No
external host is touched.

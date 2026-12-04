#!/usr/bin/env python3
# mini-web-security-scanner
#
# A light, dependency-free web checker. Point it at a URL (ideally one with a
# query string) and it looks for the things that are quick to test from the
# outside: reflected XSS, error-based SQLi, open redirects, sloppy CORS, weak
# cookie flags, missing security headers and a handful of exposed files.
#
# It is deliberately small and noisy-on-purpose: everything it reports still
# wants a human to confirm. GET requests only, nothing destructive.

import argparse
import concurrent.futures as cf
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import namedtuple
from http.cookies import SimpleCookie
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

Issue = namedtuple("Issue", "severity kind title evidence url")

RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
TIMEOUT = 12
UA = "mini-web-security-scanner"

DB_ERRORS = [
    r"SQL syntax.*?MySQL", r"Warning.*?\bmysqli?_", r"valid MySQL result",
    r"PostgreSQL.*?ERROR", r"\bpg_query\(\)", r"SQLite3?::", r"SQLiteException",
    r"System\.Data\.SQLite", r"System\.Data\.SqlClient", r"ORA-\d{5}",
    r"Microsoft OLE DB Provider", r"Unclosed quotation mark", r"quoted string not properly terminated",
]
DB_RX = [re.compile(p, re.I | re.S) for p in DB_ERRORS]

SECURITY_HEADERS = {
    "content-security-policy": ("medium", "no Content-Security-Policy"),
    "x-content-type-options": ("low", "no X-Content-Type-Options: nosniff"),
    "x-frame-options": ("low", "no X-Frame-Options (clickjacking, unless CSP frame-ancestors)"),
    "referrer-policy": ("low", "no Referrer-Policy"),
    "strict-transport-security": ("medium", "no HSTS on an HTTPS site"),
}

REDIRECT_PARAMS = ("redirect", "redirect_uri", "url", "next", "return", "returnurl",
                   "return_to", "dest", "destination", "continue", "goto", "to")

EXPOSED_PATHS = [
    ("/.env", "high"), ("/.git/config", "high"), ("/.git/HEAD", "high"),
    ("/.svn/entries", "medium"), ("/config.php.bak", "high"), ("/backup.zip", "medium"),
    ("/.DS_Store", "low"), ("/phpinfo.php", "medium"), ("/server-status", "medium"),
    ("/.well-known/security.txt", "info"), ("/robots.txt", "info"),
]

MARKER = "zqx9"
Resp = namedtuple("Resp", "status headers body url")


# --------------------------------------------------------------------------- #
# http
# --------------------------------------------------------------------------- #
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # turn a 3xx into an HTTPError so the caller can read Location itself
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _opener(verify_tls=True):
    ctx = None
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def _headers_to_dict(hdrs):
    out = {}
    for k, v in hdrs.items():
        out.setdefault(k.lower(), v)
    return out


def fetch(opener, url, extra_headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        r = opener.open(req, timeout=TIMEOUT)
        raw = r.read(300000)
        resp = Resp(getattr(r, "status", r.getcode()), r.headers,
                    raw.decode("utf-8", "replace"), r.geturl())
        r.close()
        return resp
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(300000)
        except Exception:
            pass
        finally:
            e.close()
        return Resp(e.code, e.headers, body.decode("utf-8", "replace"), url)
    except (urllib.error.URLError, ConnectionError, TimeoutError, ssl.SSLError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# url helpers
# --------------------------------------------------------------------------- #
def normalize(u):
    if not u.startswith(("http://", "https://")):
        u = "http://" + u
    p = urlparse(u)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))


def with_param(url, key, value):
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[key] = value
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q), ""))


def root_of(url):
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


# --------------------------------------------------------------------------- #
# checks
# --------------------------------------------------------------------------- #
def check_headers(resp, url, issues):
    h = _headers_to_dict(resp.headers)
    https = url.startswith("https://")
    for name, (sev, msg) in SECURITY_HEADERS.items():
        if name == "strict-transport-security" and not https:
            continue
        if name not in h:
            issues.append(Issue(sev, "headers", msg, "", url))
    server = h.get("server") or h.get("x-powered-by")
    if server and re.search(r"\d", server):
        issues.append(Issue("low", "headers", "version disclosed in response headers",
                             server, url))


def check_cookies(resp, url, issues):
    raw = resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else None
    for sc in raw or []:
        c = SimpleCookie()
        try:
            c.load(sc)
        except Exception:
            continue
        for name, morsel in c.items():
            low = sc.lower()
            missing = []
            if "httponly" not in low:
                missing.append("HttpOnly")
            if url.startswith("https://") and "secure" not in low:
                missing.append("Secure")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                issues.append(Issue("low", "cookie",
                                    "cookie %s missing %s" % (name, ", ".join(missing)),
                                    sc[:120], url))


def check_reflected_xss(opener, url, issues):
    p = urlparse(url)
    params = dict(parse_qsl(p.query, keep_blank_values=True))
    if not params:
        return
    base = fetch(opener, url)
    base_body = base.body if base else ""
    for key in list(params)[:12]:
        probe = "%s<svg/onload=1>'\"%s" % (MARKER, MARKER)
        r = fetch(opener, with_param(url, key, probe))
        if not r or probe not in r.body and ("%s<svg/onload=1>" % MARKER) not in r.body:
            continue
        unescaped = ("%s<svg/onload=1>" % MARKER) in r.body
        ctx = _context_of(r.body, MARKER)
        if unescaped:
            issues.append(Issue("high", "xss",
                                "parameter %r reflected without encoding (%s)" % (key, ctx),
                                probe, with_param(url, key, probe)))
        elif MARKER in r.body and MARKER not in base_body:
            issues.append(Issue("medium", "xss",
                                "parameter %r reflected (encoded; context: %s)" % (key, ctx),
                                probe, with_param(url, key, probe)))


def _context_of(body, marker):
    i = body.find(marker)
    if i < 0:
        return "unknown"
    before = body[max(0, i - 200):i]
    after = body[i:i + 60]
    if before.rfind("<script") > before.rfind("</script"):
        return "inside <script>"
    if re.search(r"=\s*['\"][^'\"]*$", before):
        return "html attribute"
    if "<" in after or ">" in before[-1:]:
        return "html text"
    return "html body"


def check_sqli(opener, url, issues):
    p = urlparse(url)
    params = dict(parse_qsl(p.query, keep_blank_values=True))
    if not params:
        return
    base = fetch(opener, url)
    base_body = base.body if base else ""
    for key in list(params)[:12]:
        r = fetch(opener, with_param(url, key, params[key] + "'"))
        if not r:
            continue
        for rx in DB_RX:
            if rx.search(r.body) and not rx.search(base_body):
                issues.append(Issue("high", "sqli",
                                    "parameter %r triggers a database error" % key,
                                    rx.pattern, with_param(url, key, params[key] + "'")))
                break


def check_open_redirect(opener, url, issues):
    p = urlparse(url)
    params = dict(parse_qsl(p.query, keep_blank_values=True))
    targets = [k for k in params if k.lower() in REDIRECT_PARAMS] or \
              ([list(params)[0]] if params else [])
    for key in targets:
        for payload in ("http://evil.example/x", "//evil.example/x"):
            r = fetch(opener, with_param(url, key, payload))
            if not r:
                continue
            loc = _headers_to_dict(r.headers).get("location", "")
            if r.status in (301, 302, 303, 307, 308) and "evil.example" in loc:
                issues.append(Issue("high", "open-redirect",
                                    "parameter %r redirects off-site" % key,
                                    "Location: " + loc, with_param(url, key, payload)))
                return


def check_cors(opener, url, issues):
    evil = "https://evil.example"
    r = fetch(opener, url, {"Origin": evil})
    if not r:
        return
    h = _headers_to_dict(r.headers)
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "").lower() == "true"
    if acao == evil and acac:
        issues.append(Issue("high", "cors", "origin reflected with credentials allowed",
                            "ACAO: %s / ACAC: true" % acao, url))
    elif acao == evil:
        issues.append(Issue("medium", "cors", "arbitrary origin reflected", "ACAO: " + acao, url))
    elif acao == "*" and acac:
        issues.append(Issue("medium", "cors", "wildcard origin with credentials", "", url))


def check_exposed(opener, url, issues):
    root = root_of(url)

    def probe(entry):
        path, sev = entry
        r = fetch(opener, root + path)
        if r and r.status == 200 and r.body.strip():
            if path == "/robots.txt" and "Disallow" not in r.body:
                return None
            snippet = r.body.strip().replace("\n", " ")[:80]
            return Issue(sev, "exposure", "accessible: " + path, snippet, root + path)
        return None

    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        for res in pool.map(probe, EXPOSED_PATHS):
            if res:
                issues.append(res)


def check_dir_listing(opener, url, issues):
    r = fetch(opener, url)
    if r and re.search(r"<title>\s*Index of /|Directory listing for", r.body, re.I):
        issues.append(Issue("low", "exposure", "directory listing enabled", "", url))


# --------------------------------------------------------------------------- #
# driver
# --------------------------------------------------------------------------- #
def scan(url, verify_tls=True):
    opener = _opener(verify_tls)
    issues = []
    base = fetch(opener, url)
    if base is None:
        return [Issue("info", "error", "target did not respond", "", url)]
    check_headers(base, url, issues)
    check_cookies(base, url, issues)
    check_dir_listing(opener, url, issues)
    check_reflected_xss(opener, url, issues)
    check_sqli(opener, url, issues)
    check_open_redirect(opener, url, issues)
    check_cors(opener, url, issues)
    check_exposed(opener, url, issues)
    issues.sort(key=lambda i: RANK.get(i.severity, 9))
    return issues


def paint(sev, s):
    if not sys.stdout.isatty():
        return s
    return "\033[%sm%s\033[0m" % (
        {"high": "1;31", "medium": "1;33", "low": "1;34", "info": "0;90"}.get(sev, "0"), s)


def print_report(url, issues):
    print("\n# %s" % url)
    if not issues or all(i.kind == "error" for i in issues):
        print("  nothing jumped out")
    for i in issues:
        print("  %s %s" % (paint(i.severity, "[%-6s]" % i.severity), i.title))
        if i.evidence:
            print("          %s" % i.evidence[:100])
        if i.url != url:
            print("          %s" % i.url)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Small dependency-free web vulnerability checker.")
    ap.add_argument("-u", "--url", help="target URL (query string recommended)")
    ap.add_argument("-l", "--list", help="file of URLs, one per line")
    ap.add_argument("-o", "--json", metavar="FILE", help="write results as JSON")
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    args = ap.parse_args(argv)

    targets = []
    if args.url:
        targets.append(args.url)
    if args.list:
        with open(args.list, encoding="utf-8") as fh:
            targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not targets:
        ap.error("give me -u or -l")

    report = {}
    worst = 9
    for raw in targets[:50]:
        url = normalize(raw)
        issues = scan(url, verify_tls=not args.insecure)
        print_report(url, issues)
        report[url] = [i._asdict() for i in issues]
        for i in issues:
            worst = min(worst, RANK.get(i.severity, 9))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"generated": int(time.time()), "results": report}, fh, indent=2)
        print("\nwrote %s" % args.json)

    return 2 if worst == 0 else (1 if worst <= 1 else 0)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""SEO Audit MCP Server — audit any web page from your AI assistant.

A Model Context Protocol (MCP) server over stdio, pure Python standard
library (no pip installs, no API keys). Works with Claude Desktop, Claude
Code, Cursor, and any other MCP client that speaks newline-delimited
JSON-RPC 2.0 over stdio. Also works as a plain CLI.

Tools exposed to the AI:
  audit_url             Full on-page SEO audit with a transparent 0-100 score
  check_links           Check a page's links for broken (4xx/5xx) targets
  check_robots_sitemap  Fetch and summarise robots.txt + sitemap.xml

What audit_url checks: HTTPS, HTTP status, response time, page size, title
length, meta description length, canonical, robots meta (noindex), viewport,
lang, charset, Open Graph tags, single H1, H2 structure, image alt text,
internal/external links, visible word count, favicon, JSON-LD structured
data, robots.txt and sitemap.xml presence. Every check shows its points, so
the score is never a black box.

Safety: only http/https URLs, no credentials in URLs, responses capped at
2 MB, and hosts that resolve to private/loopback/link-local addresses are
blocked (SSRF guard) unless you pass --allow-private — use that flag when
auditing your own localhost dev site.

Usage:
  python3 seo_audit_mcp_server.py                  # MCP server (stdio)
  python3 seo_audit_mcp_server.py audit https://example.com
  python3 seo_audit_mcp_server.py audit https://example.com --json --check-links
  python3 seo_audit_mcp_server.py links https://example.com --max-links 50
  python3 seo_audit_mcp_server.py robots https://example.com
"""
import argparse
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

__version__ = "1.0.0"
MAX_BYTES = 2_000_000
USER_AGENT = "seo-audit-mcp-server/1.0 (+https://github.com/boyreceipt-beep/seo-audit-mcp-server)"

TOOLS = [
    {
        "name": "audit_url",
        "description": "Run a full on-page SEO audit of a URL and return a transparent 0-100 score with per-check pass/warn/fail details and fix hints. Checks title, meta description, canonical, headings, image alt text, Open Graph, word count, HTTPS, response time, robots.txt, sitemap.xml, and more.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Page URL, e.g. 'https://example.com/pricing'"},
                "check_links": {"type": "boolean", "description": "Also verify the page's links are not broken (default false, slower)"},
                "max_links": {"type": "integer", "description": "Max links to verify when check_links is true (default 30, max 100)"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_links",
        "description": "Fetch a page, extract its links, and report which ones are broken (HTTP 4xx/5xx or unreachable). Internal and external links are both checked.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Page URL to extract links from"},
                "max_links": {"type": "integer", "description": "Max links to check (default 50, max 100)"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_robots_sitemap",
        "description": "Fetch robots.txt and sitemap.xml for a site's origin and summarise them: sitemap directives, disallow rules, and how many URLs the sitemap lists.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Any URL on the site, e.g. 'https://example.com/blog/post'"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
]


class ToolError(Exception):
    """An error returned to the model/user as a clean one-line message."""


# ---------------------------------------------------------------- fetching

def validate_url(url, allow_private=False):
    if not isinstance(url, str) or not url.strip():
        raise ToolError("url must be a non-empty string")
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ToolError(f"only http/https URLs are supported: {url}")
    if parts.username or parts.password:
        raise ToolError("URLs with embedded credentials are not allowed")
    if not parts.hostname:
        raise ToolError(f"URL has no host: {url}")
    if not allow_private:
        _reject_private_host(parts.hostname)
    return url


def _reject_private_host(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        raise ToolError(f"cannot resolve host: {hostname}")
    # Block loopback, LAN, link-local (incl. cloud metadata 169.254.169.254)
    # and other non-routable ranges. Explicit networks, not ip.is_private,
    # so benchmarking/CGNAT answers from some DNS resolvers still work.
    blocked = [ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/29", "192.0.2.0/24", "192.168.0.0/16",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32",
        "fc00::/7", "fe80::/10", "ff00::/8",
    )]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip.version == net.version and ip in net for net in blocked):
            raise ToolError(
                f"host resolves to a non-public address ({ip}); "
                "pass --allow-private to audit local/private sites"
            )


class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private):
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl, self.allow_private)  # raises ToolError on bad target
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, allow_private=False, timeout=15, method="GET"):
    """Return dict(status, final_url, headers, body_bytes, elapsed_ms)."""
    url = validate_url(url, allow_private)
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain,application/xml;q=0.9,*/*;q=0.5",
        "Accept-Encoding": "identity",
    })
    opener = urllib.request.build_opener(_RedirectGuard(allow_private))
    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BYTES + 1) if method == "GET" else b""
            status, final_url, headers = resp.status, resp.geturl(), resp.headers
    except urllib.error.HTTPError as e:  # 4xx/5xx still carry a body worth auditing
        body = e.read(MAX_BYTES + 1) if method == "GET" else b""
        status, final_url, headers = e.code, e.geturl(), e.headers
    except ToolError:
        raise
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise ToolError(f"fetch failed for {url}: {reason}")
    elapsed = int((time.monotonic() - start) * 1000)
    truncated = len(body) > MAX_BYTES
    return {
        "status": status,
        "final_url": final_url,
        "headers": {k.lower(): v for k, v in headers.items()},
        "body": body[:MAX_BYTES],
        "elapsed_ms": elapsed,
        "truncated": truncated,
    }


def decode_body(result):
    ctype = result["headers"].get("content-type", "")
    m = re.search(r"charset=([\w\-]+)", ctype)
    charset = m.group(1) if m else "utf-8"
    try:
        return result["body"].decode(charset, errors="replace")
    except LookupError:
        return result["body"].decode("utf-8", errors="replace")


# ---------------------------------------------------------------- parsing

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts, self.in_title = [], False
        self.meta = {}
        self.canonical = None
        self.lang = None
        self.charset = None
        self.favicon = False
        self.h1, self.h2 = [], 0
        self._h1_parts = None
        self.images_total = self.images_missing_alt = self.images_empty_alt = 0
        self.links = []
        self.json_ld = 0
        self._skip_depth = 0
        self.text_parts = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "noscript"):
            self._skip_depth += 1
            if tag == "script" and a.get("type", "").lower() == "application/ld+json":
                self.json_ld += 1
        elif tag == "html":
            self.lang = a.get("lang") or self.lang
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            if a.get("charset"):
                self.charset = a["charset"]
            key = (a.get("name") or a.get("property") or a.get("http-equiv") or "").lower()
            if key:
                self.meta.setdefault(key, a.get("content", ""))
                if key == "content-type":
                    m = re.search(r"charset=([\w\-]+)", a.get("content", ""))
                    if m:
                        self.charset = m.group(1)
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "canonical" in rel.split():
                self.canonical = a.get("href")
            if "icon" in rel:
                self.favicon = True
        elif tag == "h1":
            self._h1_parts = []
        elif tag == "h2":
            self.h2 += 1
        elif tag == "img":
            self.images_total += 1
            if "alt" not in a:
                self.images_missing_alt += 1
            elif not a["alt"].strip():
                self.images_empty_alt += 1
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"].strip())

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "title":
            self.in_title = False
        elif tag == "h1" and self._h1_parts is not None:
            self.h1.append(" ".join("".join(self._h1_parts).split()))
            self._h1_parts = None

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if self._h1_parts is not None:
            self._h1_parts.append(data)
        if not self._skip_depth:
            self.text_parts.append(data)

    @property
    def title(self):
        return " ".join("".join(self.title_parts).split())

    @property
    def word_count(self):
        return len(" ".join(self.text_parts).split())


def classify_links(page_url, hrefs):
    host = urllib.parse.urlsplit(page_url).netloc.lower()
    internal, external, other = [], [], 0
    seen = set()
    for href in hrefs:
        if href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            other += 1
            continue
        absolute = urllib.parse.urljoin(page_url, href)
        absolute = urllib.parse.urldefrag(absolute)[0]
        if absolute in seen:
            continue
        seen.add(absolute)
        if urllib.parse.urlsplit(absolute).netloc.lower() == host:
            internal.append(absolute)
        else:
            external.append(absolute)
    return internal, external, other


# ---------------------------------------------------------------- checks

def _check(name, status, detail, points, max_points, fix=""):
    return {"name": name, "status": status, "detail": detail,
            "points": points, "max_points": max_points, "fix": fix}


def audit(url, allow_private=False, check_links_flag=False, max_links=30):
    result = fetch(url, allow_private)
    final = result["final_url"]
    html = decode_body(result)
    page = PageParser()
    page.feed(html)
    internal, external, other = classify_links(final, page.links)
    checks = []

    is_https = urllib.parse.urlsplit(final).scheme == "https"
    checks.append(_check("HTTPS", "pass" if is_https else "fail",
                         "served over HTTPS" if is_https else "served over plain HTTP",
                         7 if is_https else 0, 7,
                         "" if is_https else "Install a TLS certificate and redirect HTTP to HTTPS."))

    status = result["status"]
    checks.append(_check("HTTP status", "pass" if status == 200 else "fail",
                         f"status {status}" + (f", redirected to {final}" if final != validate_url(url, allow_private) else ""),
                         7 if status == 200 else 0, 7,
                         "" if status == 200 else "Fix the server error / redirect so the page returns 200."))

    ms = result["elapsed_ms"]
    s_status, s_pts = ("pass", 6) if ms < 2000 else ("warn", 3) if ms < 5000 else ("fail", 0)
    checks.append(_check("Response time", s_status, f"{ms} ms to fetch HTML", s_pts, 6,
                         "" if s_status == "pass" else "Speed up server response (caching, CDN, lighter page)."))

    size_kb = len(result["body"]) // 1024
    s_status, s_pts = ("pass", 4) if size_kb < 500 else ("warn", 2) if size_kb < 1500 else ("fail", 0)
    checks.append(_check("HTML size", s_status, f"{size_kb} KB" + (" (truncated at 2 MB)" if result["truncated"] else ""),
                         s_pts, 4, "" if s_status == "pass" else "Trim inline scripts/styles and markup bloat."))

    title = page.title
    if not title:
        checks.append(_check("Title tag", "fail", "missing or empty", 0, 9,
                             "Add a unique <title> of 10-60 characters with the main keyword."))
    elif 10 <= len(title) <= 60:
        checks.append(_check("Title tag", "pass", f"{len(title)} chars: {title!r}", 9, 9))
    else:
        checks.append(_check("Title tag", "warn", f"{len(title)} chars (ideal 10-60): {title!r}", 4, 9,
                             "Shorten/extend the title to 10-60 characters so it is not truncated in search results."))

    desc = page.meta.get("description", "").strip()
    if not desc:
        checks.append(_check("Meta description", "fail", "missing", 0, 9,
                             "Add a meta description of 50-160 characters that sells the click."))
    elif 50 <= len(desc) <= 160:
        checks.append(_check("Meta description", "pass", f"{len(desc)} chars", 9, 9))
    else:
        checks.append(_check("Meta description", "warn", f"{len(desc)} chars (ideal 50-160)", 4, 9,
                             "Adjust the meta description to 50-160 characters."))

    if page.canonical:
        checks.append(_check("Canonical URL", "pass", page.canonical, 5, 5))
    else:
        checks.append(_check("Canonical URL", "warn", "missing", 0, 5,
                             'Add <link rel="canonical"> pointing at the preferred URL.'))

    robots_meta = page.meta.get("robots", "").lower()
    if "noindex" in robots_meta:
        checks.append(_check("Indexable", "fail", f"robots meta says {robots_meta!r}", 0, 8,
                             "Remove noindex if this page should appear in search results."))
    else:
        checks.append(_check("Indexable", "pass", "no noindex directive", 8, 8))

    if len(page.h1) == 1 and page.h1[0]:
        checks.append(_check("H1 heading", "pass", f"one H1: {page.h1[0]!r}", 8, 8))
    elif not page.h1:
        checks.append(_check("H1 heading", "fail", "no H1 found", 0, 8,
                             "Add exactly one descriptive H1."))
    else:
        checks.append(_check("H1 heading", "warn", f"{len(page.h1)} H1 headings found", 4, 8,
                             "Keep one main H1; demote the rest to H2."))

    checks.append(_check("H2 structure", "pass" if page.h2 else "warn",
                         f"{page.h2} H2 heading(s)", 3 if page.h2 else 0, 3,
                         "" if page.h2 else "Break content into sections with H2 headings."))

    if page.images_total == 0:
        checks.append(_check("Image alt text", "pass", "no images on page", 6, 6))
    elif page.images_missing_alt == 0:
        checks.append(_check("Image alt text", "pass",
                             f"all {page.images_total} image(s) have alt text ({page.images_empty_alt} empty/decorative)", 6, 6))
    else:
        frac = 1 - page.images_missing_alt / page.images_total
        checks.append(_check("Image alt text", "warn" if frac >= 0.5 else "fail",
                             f"{page.images_missing_alt}/{page.images_total} image(s) missing alt text",
                             round(6 * frac), 6,
                             "Add descriptive alt text to every meaningful image."))

    og = [k for k in ("og:title", "og:description", "og:image") if page.meta.get(k)]
    checks.append(_check("Open Graph tags", "pass" if len(og) == 3 else "warn" if og else "fail",
                         f"present: {', '.join(og) if og else 'none'}",
                         {3: 5, 2: 3, 1: 2, 0: 0}[len(og)], 5,
                         "" if len(og) == 3 else "Add og:title, og:description and og:image for rich social shares."))

    checks.append(_check("Viewport meta", "pass" if page.meta.get("viewport") else "fail",
                         page.meta.get("viewport", "missing"), 4 if page.meta.get("viewport") else 0, 4,
                         "" if page.meta.get("viewport") else 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'))

    checks.append(_check("Lang attribute", "pass" if page.lang else "warn",
                         page.lang or "missing", 2 if page.lang else 0, 2,
                         "" if page.lang else 'Add lang="en" (or your language) to the <html> tag.'))

    checks.append(_check("Charset", "pass" if page.charset else "warn",
                         page.charset or "not declared", 2 if page.charset else 0, 2,
                         "" if page.charset else 'Declare <meta charset="utf-8">.'))

    words = page.word_count
    w_status, w_pts = ("pass", 5) if words >= 300 else ("warn", 2) if words >= 100 else ("fail", 0)
    checks.append(_check("Content depth", w_status, f"~{words} visible words", w_pts, 5,
                         "" if w_status == "pass" else "Thin content ranks poorly — aim for 300+ useful words."))

    checks.append(_check("Internal links", "pass" if internal else "warn",
                         f"{len(internal)} internal, {len(external)} external, {other} anchor/mailto/tel",
                         3 if internal else 0, 3,
                         "" if internal else "Link to related pages on your own site."))

    checks.append(_check("Favicon", "pass" if page.favicon else "warn",
                         "declared" if page.favicon else "not declared", 1 if page.favicon else 0, 1,
                         "" if page.favicon else "Add a favicon link tag."))

    checks.append(_check("Structured data (JSON-LD)", "pass" if page.json_ld else "warn",
                         f"{page.json_ld} JSON-LD block(s)", 2 if page.json_ld else 0, 2,
                         "" if page.json_ld else "Add schema.org JSON-LD (Article/Product/FAQ) for rich results."))

    site = robots_sitemap(final, allow_private)
    checks.append(_check("robots.txt", "pass" if site["robots"]["found"] else "warn",
                         site["robots"]["detail"], 2 if site["robots"]["found"] else 0, 2,
                         "" if site["robots"]["found"] else "Publish a robots.txt at the site root."))
    checks.append(_check("sitemap.xml", "pass" if site["sitemap"]["found"] else "warn",
                         site["sitemap"]["detail"], 2 if site["sitemap"]["found"] else 0, 2,
                         "" if site["sitemap"]["found"] else "Publish a sitemap.xml and reference it in robots.txt."))

    report = {
        "url": url, "final_url": final, "status": status,
        "elapsed_ms": ms, "html_kb": size_kb,
        "title": title, "meta_description": desc,
        "h1": page.h1, "h2_count": page.h2, "word_count": words,
        "images": {"total": page.images_total, "missing_alt": page.images_missing_alt,
                   "empty_alt": page.images_empty_alt},
        "links": {"internal": len(internal), "external": len(external), "other": other},
        "checks": checks,
        "score": sum(c["points"] for c in checks),
        "max_score": sum(c["max_points"] for c in checks),
    }
    if check_links_flag:
        report["link_check"] = check_link_targets(internal + external, allow_private, max_links)
    return report


def check_link_targets(urls, allow_private=False, max_links=50):
    max_links = max(1, min(int(max_links or 50), 100))
    broken, ok, skipped = [], 0, 0
    for target in urls[:max_links]:
        try:
            r = fetch(target, allow_private, timeout=10, method="HEAD")
            if r["status"] in (405, 501):  # some servers refuse HEAD
                r = fetch(target, allow_private, timeout=10, method="GET")
        except ToolError as e:
            broken.append({"url": target, "error": str(e)})
            continue
        if r["status"] >= 400:
            broken.append({"url": target, "status": r["status"]})
        else:
            ok += 1
    if len(urls) > max_links:
        skipped = len(urls) - max_links
    return {"checked": min(len(urls), max_links), "ok": ok, "broken": broken, "skipped_over_limit": skipped}


def check_links(url, allow_private=False, max_links=50):
    result = fetch(url, allow_private)
    page = PageParser()
    page.feed(decode_body(result))
    internal, external, other = classify_links(result["final_url"], page.links)
    summary = check_link_targets(internal + external, allow_private, max_links)
    summary.update({"url": url, "final_url": result["final_url"],
                    "internal": len(internal), "external": len(external), "other": other})
    return summary


def robots_sitemap(url, allow_private=False):
    parts = urllib.parse.urlsplit(validate_url(url, allow_private))
    origin = f"{parts.scheme}://{parts.netloc}"
    out = {"origin": origin}
    try:
        r = fetch(origin + "/robots.txt", allow_private, timeout=10)
        text = decode_body(r) if r["status"] == 200 else ""
        sitemaps = re.findall(r"(?im)^sitemap:\s*(\S+)", text)
        disallows = re.findall(r"(?im)^disallow:\s*(\S*)", text)
        out["robots"] = {
            "found": r["status"] == 200,
            "status": r["status"],
            "sitemap_directives": sitemaps,
            "disallow_rules": len([d for d in disallows if d]),
            "detail": (f"found, {len(sitemaps)} sitemap directive(s), "
                       f"{len([d for d in disallows if d])} disallow rule(s)")
                      if r["status"] == 200 else f"HTTP {r['status']}",
        }
    except ToolError as e:
        out["robots"] = {"found": False, "status": None, "sitemap_directives": [],
                         "disallow_rules": 0, "detail": str(e)}
    sitemap_url = (out["robots"]["sitemap_directives"] or [origin + "/sitemap.xml"])[0]
    try:
        r = fetch(sitemap_url, allow_private, timeout=10)
        text = decode_body(r) if r["status"] == 200 else ""
        url_count = len(re.findall(r"<loc>", text))
        out["sitemap"] = {
            "found": r["status"] == 200 and url_count > 0,
            "status": r["status"], "url": sitemap_url, "url_count": url_count,
            "detail": f"found at {sitemap_url}, {url_count} <loc> entries"
                      if r["status"] == 200 else f"HTTP {r['status']} at {sitemap_url}",
        }
    except ToolError as e:
        out["sitemap"] = {"found": False, "status": None, "url": sitemap_url,
                          "url_count": 0, "detail": str(e)}
    return out


# ---------------------------------------------------------------- formatting

def format_audit(r):
    lines = [f"SEO audit: {r['final_url']}",
             f"Score: {r['score']}/{r['max_score']}  |  status {r['status']}  |  "
             f"{r['elapsed_ms']} ms  |  {r['html_kb']} KB HTML  |  ~{r['word_count']} words", ""]
    icon = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
    for c in r["checks"]:
        lines.append(f"[{icon[c['status']]}] {c['name']} ({c['points']}/{c['max_points']}): {c['detail']}")
        if c["fix"]:
            lines.append(f"       fix: {c['fix']}")
    if "link_check" in r:
        lc = r["link_check"]
        lines += ["", f"Link check: {lc['ok']}/{lc['checked']} OK, {len(lc['broken'])} broken"
                      + (f", {lc['skipped_over_limit']} skipped over limit" if lc["skipped_over_limit"] else "")]
        for b in lc["broken"]:
            lines.append(f"  BROKEN {b['url']} -> {b.get('status', b.get('error'))}")
    return "\n".join(lines)


def format_links(r):
    lines = [f"Link check: {r['final_url']}",
             f"{r['internal']} internal + {r['external']} external links "
             f"({r['other']} anchor/mailto/tel ignored); checked {r['checked']}, "
             f"{r['ok']} OK, {len(r['broken'])} broken"
             + (f", {r['skipped_over_limit']} skipped over limit" if r["skipped_over_limit"] else "")]
    for b in r["broken"]:
        lines.append(f"  BROKEN {b['url']} -> {b.get('status', b.get('error'))}")
    return "\n".join(lines)


def format_robots(r):
    return (f"Site files for {r['origin']}\n"
            f"robots.txt: {r['robots']['detail']}\n"
            f"sitemap: {r['sitemap']['detail']}")


# ---------------------------------------------------------------- MCP server

def call_tool(allow_private, name, args):
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    if name == "audit_url":
        return format_audit(audit(args.get("url"), allow_private,
                                  bool(args.get("check_links", False)),
                                  args.get("max_links", 30)))
    if name == "check_links":
        return format_links(check_links(args.get("url"), allow_private, args.get("max_links", 50)))
    if name == "check_robots_sitemap":
        return format_robots(robots_sitemap(args.get("url"), allow_private))
    raise ToolError(f"unknown tool: {name}")


def handle(allow_private, message):
    method = message.get("method", "")
    msg_id = message.get("id")
    params = message.get("params") or {}

    def result(value):
        return {"jsonrpc": "2.0", "id": msg_id, "result": value}

    def error(code, text):
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}

    if method == "initialize":
        return result({
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "seo-audit-mcp-server", "version": __version__},
        })
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": TOOLS})
    if method == "tools/call":
        try:
            text = call_tool(allow_private, params.get("name", ""), params.get("arguments") or {})
            return result({"content": [{"type": "text", "text": text}], "isError": False})
        except ToolError as e:
            return result({"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True})
        except Exception as e:  # never crash the server on one bad call
            return result({"content": [{"type": "text", "text": f"Error: {type(e).__name__}: {e}"}],
                           "isError": True})
    if msg_id is None:  # notification, e.g. notifications/initialized
        return None
    return error(-32601, f"method not found: {method}")


def serve(allow_private, stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue  # ignore malformed input, stay alive
        response = handle(allow_private, message)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


# ---------------------------------------------------------------- CLI

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="seo-audit-mcp-server",
        description="SEO audit MCP server + CLI. With no subcommand, runs as an MCP stdio server.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow auditing localhost/private-IP sites (your own dev server)")
    sub = parser.add_subparsers(dest="command")
    for name, help_text in [("audit", "full SEO audit of a URL"),
                            ("links", "check a page's links for broken targets"),
                            ("robots", "summarise robots.txt + sitemap.xml")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("url")
        p.add_argument("--json", action="store_true", help="output JSON instead of text")
        p.add_argument("--allow-private", action="store_true",
                       help="allow localhost/private-IP sites")
        if name in ("audit", "links"):
            p.add_argument("--max-links", type=int, default=30 if name == "audit" else 50)
        if name == "audit":
            p.add_argument("--check-links", action="store_true", help="also verify links are not broken")
    args = parser.parse_args(argv)
    allow_private = args.allow_private

    if not args.command:
        serve(allow_private)
        return 0
    try:
        if args.command == "audit":
            report = audit(args.url, allow_private, args.check_links, args.max_links)
            print(json.dumps(report, indent=2) if args.json else format_audit(report))
        elif args.command == "links":
            report = check_links(args.url, allow_private, args.max_links)
            print(json.dumps(report, indent=2) if args.json else format_links(report))
        else:
            report = robots_sitemap(args.url, allow_private)
            print(json.dumps(report, indent=2) if args.json else format_robots(report))
    except ToolError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

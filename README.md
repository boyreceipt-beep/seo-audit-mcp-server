# SEO Audit MCP Server

**Audit any web page for SEO problems directly from Claude, Cursor, or your terminal — no API keys, no subscriptions, no pip installs.**

Point your AI assistant at a URL and get a transparent 0–100 score: every check shows its points and a concrete fix, so the score is never a black box. Pure Python standard library (3.8+), one file.

**Price: $15** — [Buy via PayPal](https://www.paypal.me/FadhlurRahman185/15)
Repo: https://github.com/boyreceipt-beep/seo-audit-mcp-server

## What it checks (21 checks, 100 points)

- **Technical:** HTTPS, HTTP status, response time, HTML size, canonical URL, `noindex` detection, viewport, `lang`, charset, favicon, robots.txt, sitemap.xml
- **Content:** title length (10–60), meta description length (50–160), exactly one H1, H2 structure, visible word count, internal linking
- **Media & sharing:** image alt text coverage, Open Graph tags (title/description/image), JSON-LD structured data
- **Optional:** broken-link verification for the page's internal + external links

## Tools (MCP)

| Tool | What it does |
|---|---|
| `audit_url` | Full audit with score, per-check pass/warn/fail and fix hints. Optional `check_links` + `max_links`. |
| `check_links` | Extract a page's links and report broken ones (4xx/5xx/unreachable). |
| `check_robots_sitemap` | Summarise robots.txt (sitemap directives, disallow rules) and sitemap.xml URL count. |

Then just ask your assistant things like:

> "Audit https://mysite.com/pricing and fix the top 3 issues."
> "Check my homepage for broken links."
> "Does my site have a valid robots.txt and sitemap?"

## Install

No dependencies. Clone or download, then add it to your MCP client config:

```json
{
  "mcpServers": {
    "seo-audit": {
      "command": "python3",
      "args": ["/absolute/path/to/seo_audit_mcp_server.py"]
    }
  }
}
```

See `example_config.json`. Restart your client (Claude Desktop / Claude Code / Cursor) and the three tools appear.

Optional: `pip install .` gives you a `seo-audit-mcp-server` command.

## CLI mode (no AI needed)

```bash
python3 seo_audit_mcp_server.py audit https://example.com
python3 seo_audit_mcp_server.py audit https://example.com --json --check-links --max-links 50
python3 seo_audit_mcp_server.py links https://example.com
python3 seo_audit_mcp_server.py robots https://example.com
```

Example output:

```
SEO audit: https://example.com
Score: 56/100  |  status 200  |  378 ms  |  0 KB HTML  |  ~27 words

[PASS] HTTPS (7/7): served over HTTPS
[FAIL] Meta description (0/9): missing
       fix: Add a meta description of 50-160 characters that sells the click.
...
```

## Auditing your localhost dev site

By default the server refuses hosts that resolve to loopback/LAN/link-local addresses (SSRF guard, including the cloud metadata address), rejects URLs with embedded credentials, only allows http/https, and caps responses at 2 MB. To audit your own local dev server, opt in explicitly:

```bash
python3 seo_audit_mcp_server.py audit http://localhost:3000 --allow-private
```

For MCP, add `"--allow-private"` to the `args` array in your config.

## Honest limitations

- This is an **on-page** audit of the HTML as served — it does not render JavaScript, so JS-injected meta tags won't be seen. Server-rendered/SSG sites (most marketing and blog pages) work perfectly.
- It does not check keyword rankings, backlinks, or Core Web Vitals lab data — those need paid APIs. What it does check, it checks locally and for free, forever.
- Link checking uses HEAD requests (GET fallback) and is capped at 100 links per call.

## License

MIT — see `LICENSE`. Use it commercially, ship it in client work, modify it freely.

## Buy

**$15 one-time** via PayPal: https://www.paypal.me/FadhlurRahman185/15

Questions or feature requests: open an issue on the repo.

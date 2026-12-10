# GMV Storefront CRO, Technical SEO & Email Audit MCP Server (Offline)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/gmvdotdev/storefront-cro-mcp/blob/main/LICENSE)
[![Network: Zero / Offline](https://img.shields.io/badge/Network-100%25_Offline-10B981.svg)](#offline--security-guarantees)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-339933.svg)](https://nodejs.org/)
[![MCP: stdio](https://img.shields.io/badge/MCP-Stdio_Local_Server-111827.svg)](#quick-start)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gmvdotdev-storefront-cro-mcp-767c22a8/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gmvdotdev-storefront-cro-mcp-767c22a8)


A **100% local, offline, zero-network** MIT-licensed [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server implementing **6 deterministic e-commerce storefront CRO, Shopify Liquid, Klaviyo email deliverability, technical SEO, Google Merchant Center policy, and UTM/PII link audit tools** — built with the official `@modelcontextprotocol/sdk` and `zod` over `StdioServerTransport`.

- **Deterministic static analysis:** Zero LLM guesswork, zero flaky headless browsers, zero external HTTP requests — repeatable 0–100 scores, grades, line-numbered findings, and actionable fixes.
- **100% offline & zero API keys:** Zero `fetch()`, zero `http`/`https`/`net`/`tls`/`dgram`/`child_process` imports anywhere in `src/` or `bin/` — verified with `docker run --rm -i --network=none`.
- **Dual output contract:** Every tool declares complete MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) and returns both concise human-readable `content` text and machine-readable `structuredContent` JSON (plus structured `{ isError: true }` on domain/input errors).

[Verified Listing & Tool Traces (`gmv.dev/tools/gmv-storefront-cro-mcp`)](https://gmv.dev/tools/gmv-storefront-cro-mcp) · [All GMV MCPs (`gmv.dev/mcps`)](https://gmv.dev/mcps) · [Hosted Catalog MCP (`gmv.dev/mcp`)](https://gmv.dev/mcp) · [Open Agent Skills (`gmvdotdev/skills`)](https://github.com/gmvdotdev/skills)

---

## Tools (6 Local, Offline, Read-Only)

| Tool | Purpose | Key Inputs | Key Outputs |
| --- | --- | --- | --- |
| **`audit_shopify_liquid`** | Static performance, CLS/LCP, security, and syntax analyzer for Shopify Liquid templates, sections, and snippets: render-blocking `<script>` without `defer`/`async`, deprecated `\| img_url` filter, `<img>` missing `width`/`height` or `loading="lazy"`, nested `{% for %}` N+1 loops over `collections`/`products`, unminified inline `<style>`/`<script>` bloat, hardcoded external `http://` assets, unescaped `{{ request... }}` reflection, and unclosed Liquid tags. | `liquid`, `templateType` (`"product"` \| `"collection"` \| `"theme"` \| `"section"` \| `"snippet"`), `fileName` | `score` (0–100), `grade` (`A`–`F`), `metrics` (`lineCount`, `byteSize`, `scriptCount`, `imageCount`, `nestedLoopCount`, `unclosedTagCount`), line-numbered `findings[]` |
| **`audit_pdp_cro_html`** | Static CRO, buyer-trust, accessibility, and structured data auditor for e-commerce Product Detail Page HTML: single clear `<h1>`, visible price + compare-at/savings clarity, primary Add-to-Cart/Buy CTA presence & accessibility, review/star social proof, JSON-LD `Product` + `Offer` + `AggregateRating` validity, image `alt` coverage %, shipping/returns/guarantee reassurance, mobile `<meta name="viewport">`, and sticky CTA basics. | `html`, `targetPlatform` (`"shopify"` \| `"woocommerce"` \| `"bigcommerce"` \| `"custom"`), `currency` | `score` (0–100), `grade`, `signals` breakdown, `schemaSummary`, impact-ranked `findings[]` |
| **`audit_klaviyo_email_html`** | Static deliverability and rendering auditor for Klaviyo and Shopify marketing emails: exact UTF-8 byte size vs Gmail's **102 KB (`104,448` bytes)** clipping limit (`warning` at `>= 92,160` bytes / 90 KB), dark-mode readiness (`color-scheme` meta + `prefers-color-scheme: dark`), text-to-image ratio & missing image `alt`, Klaviyo/Liquid merge tag balance, mandatory unsubscribe/manage-preferences token, insecure `http://` links, unsupported `<video>`/`<form>`/`<script>` tags, and subject/preview length + spam triggers. | `html`, `subjectLine`, `previewText` | `score` (0–100), `gmailClipRisk` (`"safe"` \| `"warning"` \| `"clipped"`), `byteSize`, `clipThresholdBytes: 104448`, `metrics`, `findings[]` |
| **`audit_robots_sitemap_seo`** | Static technical SEO & AI-crawler auditor for e-commerce `robots.txt` and/or `sitemap.xml`: catastrophic global `Disallow: /`, missing crawl-budget guards (`/cart`, `/checkout`, `/account`, `*+*`, `*sort_by=*`, `*filter.*`), AI crawler directives (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`), `Sitemap:` origin match, 50,000-URL limit, duplicate `<loc>`, non-HTTPS/staging leaks, query-string pollution, and ISO-8601 `<lastmod>` validation. | `robotsTxt`, `sitemapXml`, `canonicalOrigin` (at least one of `robotsTxt` / `sitemapXml` required) | `score` (0–100), `robotsSummary`, `sitemapSummary`, `aiCrawlerAccess`, `findings[]` |
| **`audit_store_policies_trust`** | Static Google Merchant Center (GMC) & buyer-trust policy completeness auditor: handling/processing & transit delivery windows, return window length, return shipping fee responsibility, refund turnaround timeframe, real non-placeholder support contact details, international customs/duties disclosure (`sellsInternationally`), and GDPR/CCPA opt-out/deletion rights markers. | `shippingPolicy`, `returnPolicy`, `privacyPolicy`, `contactPage`, `sellsInternationally` | `score` (0–100), `gmcReadiness` (`"ready"` \| `"needs_fixes"` \| `"incomplete"`), `coverage` matrix, `findings[]`, copy-ready `recommendedClauses[]` |
| **`audit_utm_pii_links`** | Deterministic campaign URL/UTM taxonomy & PII leak scanner (`<= 2,000` URLs): detects raw emails, phone numbers, SSNs, and sensitive PII query params (`email`, `phone`, `first_name`, `ssn`, `token`, `api_key`, `password`) in query strings or paths, enforces lowercase/no-whitespace/non-duplicate UTM hygiene, flags insecure `http://` and unencoded spaces, predicts GA4 default channel groupings, and outputs sanitized URLs. | `urls[]`, `rawText`, `allowedHosts[]` | `score` (0–100), `summary`, `channelBreakdown`, `findings[]`, `sanitizedUrls[]` |

---

## Quick Start

### Run locally from source (Node.js >= 20)

```bash
git clone https://github.com/gmvdotdev/storefront-cro-mcp.git
cd storefront-cro-mcp
npm ci --omit=dev --ignore-scripts

# Verify CLI & version
node bin/storefront-cro-mcp.mjs --version
node bin/storefront-cro-mcp.mjs --help
```

### Run offline in Docker (`--network=none`)

```bash
docker build -t gmv-storefront-cro-mcp .

printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0.0"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' \
  | docker run --rm -i --network=none gmv-storefront-cro-mcp
```

---

## Client Configuration (7 Clients)

Replace `/path/to/storefront-cro-mcp` with your local checkout path.

### 1. Claude Code

```bash
claude mcp add --transport stdio --scope user storefront-cro -- node /path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs
```

### 2. Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "storefront-cro": {
      "command": "node",
      "args": ["/path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs"]
    }
  }
}
```

### 3. Codex CLI (`~/.codex/config.toml`)

```bash
codex mcp add storefront-cro -- node /path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs
```

Or add directly to `~/.codex/config.toml`:

```toml
[mcp_servers.storefront-cro]
command = "node"
args = ["/path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs"]
```

### 4. Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "storefront-cro": {
      "command": "node",
      "args": ["/path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs"]
    }
  }
}
```

### 5. Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "storefront-cro": {
      "command": "node",
      "args": ["/path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs"]
    }
  }
}
```

### 6. VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "storefront-cro": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/storefront-cro-mcp/bin/storefront-cro-mcp.mjs"]
    }
  }
}
```

### 7. Docker (`stdio` with `--network=none`)

```json
{
  "mcpServers": {
    "storefront-cro": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--network=none", "ghcr.io/gmvdotdev/storefront-cro-mcp:1.0.0"]
    }
  }
}
```

---

## Offline & Security Guarantees

- **Zero network & zero shell surface:** Source files under `src/` and `bin/` never import `http`, `https`, `http2`, `net`, `tls`, `dgram`, `undici`, `axios`, `got`, `node-fetch`, or `child_process`, and never invoke `fetch()`.
- **Prototype-pollution safe:** All dynamic maps keyed by untrusted HTML attributes, robots.txt user-agents, sitemap `<loc>` entries, query parameters, and channel breakdowns use `Object.create(null)` + `Object.defineProperty`.
- **Linear-time ReDoS-safe scanners & strict payload caps:** HTML, XML, Liquid, and URL extractors use single-pass $O(n)$ tokenizers; every string input is capped at `2 MB` (`2,097,152` bytes) and campaign URL batches are capped at `2,000` URLs.
- **Hardened non-root container:** `Dockerfile` uses `node:22-alpine`, `npm ci --omit=dev --ignore-scripts`, and runs as unprivileged `USER node`.

---

## Development & Testing

```bash
npm install --ignore-scripts
npm run check
npm test
```

Runs Node's native test runner (`node --test`) across security/prototype/ReDoS boundary tests (`tests/common-security.test.mjs`), 6-tool domain unit tests (`tests/tools-liquid-pdp-email.test.mjs` and `tests/tools-seo-policies-utm.test.mjs`), and a full spawned stdio MCP JSON-RPC integration suite (`tests/stdio-integration.test.mjs`).

---

## Related Open-Source Resources from GMV

- **[gmv.dev/tools/gmv-storefront-cro-mcp](https://gmv.dev/tools/gmv-storefront-cro-mcp)** — Verified tool explorer, live sample outputs, and 7-client setup configurator
- **[gmv.dev/mcps](https://gmv.dev/mcps)** — Curated directory of verified e-commerce MCP servers
- **[gmv.dev/mcp](https://gmv.dev/mcp)** — Free hosted remote directory MCP (`https://mcp.gmv.dev`, `dev.gmv/gmv-mcp`)
- **[github.com/gmvdotdev/ecommerce-profit-mcp](https://github.com/gmvdotdev/ecommerce-profit-mcp)** — Companion offline MCP for exact integer-cent unit economics, 2026 FBA fees, ROAS/CPA, ad CSV audit, bundles & cohort RFM

---

## License

[MIT](LICENSE) © 2026 GMV (gmv.dev)

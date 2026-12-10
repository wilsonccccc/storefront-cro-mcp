#!/usr/bin/env node

import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createStorefrontCroServer, SERVER_NAME, SERVER_VERSION } from '../src/server.mjs';

function printHelp() {
  process.stdout.write(`${SERVER_NAME} v${SERVER_VERSION} — Offline, zero-network e-commerce storefront CRO, technical SEO & email audit MCP server (stdio)

Usage:
  gmv-storefront-cro-mcp            Start MCP server over stdio (reads stdin, writes stdout)
  gmv-storefront-cro-mcp --version  Print version and exit
  gmv-storefront-cro-mcp --help     Show this help message and exit

Tools (6 local, read-only, deterministic, zero network calls):
  - audit_shopify_liquid       Static Shopify Liquid analyzer: CLS/LCP, render-blocking scripts, N+1 loops & syntax
  - audit_pdp_cro_html         E-commerce PDP CRO, trust signals, accessibility & Product/Offer/Rating JSON-LD audit
  - audit_klaviyo_email_html   Klaviyo/Shopify email HTML audit: Gmail 102 KB clip limit, dark mode, merge tags & compliance
  - audit_robots_sitemap_seo   Technical SEO & AI crawler audit for robots.txt and sitemap.xml
  - audit_store_policies_trust Google Merchant Center & buyer-trust policy completeness audit + copy-ready clauses
  - audit_utm_pii_links        Campaign URL/UTM taxonomy hygiene, PII leak redaction & GA4 channel grouping predictor

Documentation & verified traces: https://gmv.dev/tools/gmv-storefront-cro-mcp
Repository:                      https://github.com/gmvdotdev/storefront-cro-mcp
`);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && (args[0] === '-h' || args[0] === '--help')) {
    printHelp();
    return;
  }
  if (args.length === 1 && (args[0] === '-v' || args[0] === '--version')) {
    process.stdout.write(`${SERVER_NAME} v${SERVER_VERSION}\n`);
    return;
  }
  if (args.length > 0) {
    process.stderr.write(`Unknown argument(s): ${args.join(' ')}\nRun "${SERVER_NAME} --help" for usage.\n`);
    process.exit(2);
  }

  process.stdout.on('error', (err) => {
    if (err && err.code === 'EPIPE') {
      process.exit(0);
    }
  });

  const server = createStorefrontCroServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);

  const shutdown = async () => {
    try {
      await server.close();
    } finally {
      process.exit(0);
    }
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

main().catch((err) => {
  process.stderr.write(`[${SERVER_NAME}] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});

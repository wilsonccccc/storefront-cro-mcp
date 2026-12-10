import { readFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

import { DomainError } from './lib/common.mjs';
import { auditShopifyLiquid, SUPPORTED_TEMPLATE_TYPES } from './tools/audit-shopify-liquid.mjs';
import { auditPdpCroHtml, SUPPORTED_PDP_PLATFORMS } from './tools/audit-pdp-cro-html.mjs';
import { auditKlaviyoEmailHtml } from './tools/audit-klaviyo-email-html.mjs';
import { auditRobotsSitemapSeo } from './tools/audit-robots-sitemap-seo.mjs';
import { auditStorePoliciesTrust } from './tools/audit-store-policies-trust.mjs';
import { auditUtmPiiLinks } from './tools/audit-utm-pii-links.mjs';

export function readPackageVersion() {
  try {
    const raw = readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const parsed = JSON.parse(raw);
    return typeof parsed.version === 'string' ? parsed.version : '1.0.0';
  } catch {
    return '1.0.0';
  }
}

export const SERVER_NAME = 'gmv-storefront-cro-mcp';
export const SERVER_VERSION = readPackageVersion();

function okToolResult({ summaryText, structured }) {
  return {
    content: [
      {
        type: 'text',
        text: summaryText,
      },
    ],
    structuredContent: structured,
  };
}

function errorToolResult(err) {
  const code = err instanceof DomainError ? err.code : 'INVALID_INPUT';
  const message = err instanceof Error ? err.message : String(err);
  const details = err instanceof DomainError && err.details ? err.details : undefined;
  return {
    isError: true,
    content: [
      {
        type: 'text',
        text: `Error [${code}]: ${message}`,
      },
    ],
    structuredContent: {
      error: {
        code,
        message,
        ...(details ? { details } : {}),
      },
    },
  };
}

function readOnlyAnnotations(title) {
  return {
    title,
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  };
}

function runTool(fn, args) {
  try {
    return okToolResult(fn(args));
  } catch (err) {
    return errorToolResult(err);
  }
}

/**
 * Create and configure the 100% offline GMV Storefront CRO, Technical SEO & Email Audit MCP server.
 * All 6 tools execute deterministically in local memory with zero network or shell calls.
 */
export function createStorefrontCroServer() {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  // 1. audit_shopify_liquid
  server.registerTool(
    'audit_shopify_liquid',
    {
      title: 'Audit Shopify Liquid Template & Section',
      description:
        'Static performance, Core Web Vitals (CLS/LCP), security, and syntax auditor for Shopify Liquid templates, sections, and snippets (<= 2 MB): flags render-blocking <script> tags, deprecated | img_url filters, <img> missing width/height or loading="lazy", nested {% for %} N+1 loops over collections/products, unminified inline CSS/JS bloat, hardcoded insecure HTTP assets, unescaped {{ request... }} reflection, and unclosed Liquid tags.',
      inputSchema: {
        liquid: z
          .string()
          .describe('Raw UTF-8 Shopify Liquid template, section, or snippet source code (max 2 MB).'),
        templateType: z
          .enum(SUPPORTED_TEMPLATE_TYPES)
          .optional()
          .describe('Template context hint: "product", "collection", "theme", "section", or "snippet" (default "section").'),
        fileName: z
          .string()
          .optional()
          .describe('Optional relative template file name for report labeling (e.g. "sections/main-product.liquid").'),
      },
      annotations: readOnlyAnnotations('Audit Shopify Liquid Template & Section'),
    },
    (args) => runTool(auditShopifyLiquid, args),
  );

  // 2. audit_pdp_cro_html
  server.registerTool(
    'audit_pdp_cro_html',
    {
      title: 'Audit Product Detail Page (PDP) CRO & Trust HTML',
      description:
        'Static CRO, buyer-trust, accessibility, and schema.org JSON-LD auditor for e-commerce Product Detail Page HTML (<= 2 MB): checks single clear <h1>, visible price & compare-at savings clarity, primary Add-to-Cart/Buy CTA presence & accessibility, review/star social proof, JSON-LD Product + Offer + AggregateRating validity, image alt coverage %, shipping/returns/guarantee reassurance, mobile viewport meta, and sticky mobile CTA.',
      inputSchema: {
        html: z
          .string()
          .describe('Raw UTF-8 e-commerce Product Detail Page HTML markup (max 2 MB).'),
        targetPlatform: z
          .enum(SUPPORTED_PDP_PLATFORMS)
          .optional()
          .describe('Storefront platform hint: "shopify", "woocommerce", "bigcommerce", or "custom" (default "custom").'),
        currency: z
          .string()
          .optional()
          .describe('Optional expected 3-letter ISO-4217 currency code (e.g. "USD", "EUR", "GBP") to cross-check against Product Offer JSON-LD.'),
      },
      annotations: readOnlyAnnotations('Audit Product Detail Page (PDP) CRO & Trust HTML'),
    },
    (args) => runTool(auditPdpCroHtml, args),
  );

  // 3. audit_klaviyo_email_html
  server.registerTool(
    'audit_klaviyo_email_html',
    {
      title: 'Audit Klaviyo / Marketing Email HTML & Gmail 102 KB Clipping',
      description:
        'Static deliverability and rendering auditor for Klaviyo and Shopify marketing emails (<= 2 MB): measures exact UTF-8 byte size against Gmail\'s 102 KB (104,448-byte) clipping threshold and 90 KB warning threshold, dark-mode readiness (color-scheme meta + prefers-color-scheme: dark), text-to-image ratio & missing image alt tags, Klaviyo/Liquid merge tag balance, mandatory unsubscribe/manage-preferences token, insecure http:// links, unsupported <video>/<form>/<script> tags, and subject/preview length & spam triggers.',
      inputSchema: {
        html: z
          .string()
          .describe('Raw UTF-8 marketing email HTML template (max 2 MB).'),
        subjectLine: z
          .string()
          .optional()
          .describe('Optional email subject line to audit for mobile length truncation, ALL-CAPS shouting, and spam-trigger phrases.'),
        previewText: z
          .string()
          .optional()
          .describe('Optional inbox preview / preheader text to audit for ideal length (40–90 chars) and spam triggers.'),
      },
      annotations: readOnlyAnnotations('Audit Klaviyo / Marketing Email HTML & Gmail 102 KB Clipping'),
    },
    (args) => runTool(auditKlaviyoEmailHtml, args),
  );

  // 4. audit_robots_sitemap_seo
  server.registerTool(
    'audit_robots_sitemap_seo',
    {
      title: 'Audit Storefront robots.txt, sitemap.xml & AI Crawlers',
      description:
        'Static technical SEO and AI-crawler auditor for e-commerce robots.txt and/or sitemap.xml (<= 2 MB each; at least one required): detects catastrophic global Disallow: /, missing crawl-budget guards (/cart, /checkout, /account, *+*, *sort_by=*, *filter.*), AI crawler directives (GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended), Sitemap origin match, 50,000-URL limit, duplicate <loc>, non-HTTPS/staging leaks, query-string pollution, and invalid ISO-8601 <lastmod> dates.',
      inputSchema: {
        robotsTxt: z
          .string()
          .optional()
          .describe('Optional raw UTF-8 robots.txt file contents (max 2 MB). Provide robotsTxt, sitemapXml, or both.'),
        sitemapXml: z
          .string()
          .optional()
          .describe('Optional raw UTF-8 sitemap.xml (<urlset> or <sitemapindex>) contents (max 2 MB). Provide robotsTxt, sitemapXml, or both.'),
        canonicalOrigin: z
          .string()
          .optional()
          .describe('Optional canonical production storefront origin (e.g. "https://www.example.com") to detect domain/protocol mismatches and staging leaks.'),
      },
      annotations: readOnlyAnnotations('Audit Storefront robots.txt, sitemap.xml & AI Crawlers'),
    },
    (args) => runTool(auditRobotsSitemapSeo, args),
  );

  // 5. audit_store_policies_trust
  server.registerTool(
    'audit_store_policies_trust',
    {
      title: 'Audit Store Policies for Google Merchant Center & Buyer Trust',
      description:
        'Static Google Merchant Center (GMC) and buyer-trust completeness auditor for shipping, return, privacy, and contact policies (<= 2 MB each; at least one required): checks handling & transit delivery windows, return window length, return shipping fee responsibility, refund turnaround timeframe, real non-placeholder support contact details, international customs/duties disclosure, and GDPR/CCPA rights markers — outputting gmcReadiness and copy-ready recommendedClauses[].',
      inputSchema: {
        shippingPolicy: z
          .string()
          .optional()
          .describe('Optional Shipping Policy plain text or HTML (max 2 MB).'),
        returnPolicy: z
          .string()
          .optional()
          .describe('Optional Return & Refund Policy plain text or HTML (max 2 MB).'),
        privacyPolicy: z
          .string()
          .optional()
          .describe('Optional Privacy Policy plain text or HTML (max 2 MB).'),
        contactPage: z
          .string()
          .optional()
          .describe('Optional Contact / About / Footer merchant identity text or HTML (max 2 MB).'),
        sellsInternationally: z
          .boolean()
          .default(false)
          .describe('When true, enforces international customs, duties, and import-tax disclosure inside shippingPolicy (default false).'),
      },
      annotations: readOnlyAnnotations('Audit Store Policies for Google Merchant Center & Buyer Trust'),
    },
    (args) => runTool(auditStorePoliciesTrust, args),
  );

  // 6. audit_utm_pii_links
  server.registerTool(
    'audit_utm_pii_links',
    {
      title: 'Audit Campaign URLs for UTM Taxonomy, PII Leaks & GA4 Channels',
      description:
        'Deterministic campaign URL/UTM taxonomy & PII leak scanner (<= 2,000 URLs, <= 2 MB): detects raw emails, phone numbers, SSNs, and sensitive PII query params (email, phone, first_name, ssn, token, api_key, password) in query strings or paths, enforces lowercase/no-whitespace/non-duplicate UTM hygiene, flags insecure http:// links and unencoded spaces, predicts GA4 default channel groupings, and returns sanitizedUrls[] with PII stripped and UTMs normalized.',
      inputSchema: {
        urls: z
          .array(z.string())
          .optional()
          .describe('Optional array of campaign URLs to audit (max 2,000 URLs total across urls + rawText).'),
        rawText: z
          .string()
          .optional()
          .describe('Optional raw campaign brief, email HTML/text, or ad copy from which http(s) URLs are extracted (max 2 MB).'),
        allowedHosts: z
          .array(z.string())
          .optional()
          .describe('Optional allowlist of expected storefront hostnames (e.g. ["www.brand.com", "shop.brand.com"]).'),
      },
      annotations: readOnlyAnnotations('Audit Campaign URLs for UTM Taxonomy, PII Leaks & GA4 Channels'),
    },
    (args) => runTool(auditUtmPiiLinks, args),
  );

  return server;
}

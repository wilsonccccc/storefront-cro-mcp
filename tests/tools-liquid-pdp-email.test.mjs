import test from 'node:test';
import assert from 'node:assert/strict';

import { DomainError } from '../src/lib/common.mjs';
import { auditShopifyLiquid } from '../src/tools/audit-shopify-liquid.mjs';
import { auditPdpCroHtml } from '../src/tools/audit-pdp-cro-html.mjs';
import {
  auditKlaviyoEmailHtml,
  GMAIL_CLIP_THRESHOLD_BYTES,
  GMAIL_WARN_THRESHOLD_BYTES,
} from '../src/tools/audit-klaviyo-email-html.mjs';

// ---------------------------------------------------------------------------
// Tool 1: audit_shopify_liquid
// ---------------------------------------------------------------------------

test('audit_shopify_liquid: clean modern Shopify section scores 100 (Grade A)', () => {
  const cleanLiquid = `
<section class="product-hero">
  <script src="{{ 'product-form.js' | asset_url }}" defer></script>
  <img
    src="{{ product.featured_image | image_url: width: 1200 }}"
    width="1200"
    height="1200"
    fetchpriority="high"
    alt="{{ product.title | escape }}"
  >
  {% for media in product.media limit: 4 %}
    <img
      src="{{ media | image_url: width: 600 }}"
      width="600"
      height="600"
      loading="lazy"
      alt="{{ media.alt | escape }}"
    >
  {% endfor %}
  <p>{{ request.path | escape }}</p>
</section>
`;
  const { structured } = auditShopifyLiquid({
    liquid: cleanLiquid,
    templateType: 'product',
    fileName: 'sections/main-product.liquid',
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.findings.length, 0);
  assert.equal(structured.metrics.scriptCount, 1);
  assert.equal(structured.metrics.renderBlockingScriptCount, 0);
  assert.equal(structured.metrics.imageCount, 2);
  assert.equal(structured.metrics.nestedLoopCount, 0);
  assert.equal(structured.metrics.unclosedTagCount, 0);
});

test('audit_shopify_liquid: detects all performance, CLS, N+1, security, and syntax issues with exact lines', () => {
  const bloatedCss = Array.from({ length: 35 }, (_, i) => `  .rule-${i} { padding: 12px 16px; margin: 4px; }`).join('\n');
  const buggyLiquid = `<script src="https://cdn.example.com/vendor.js"></script>
<style>
${bloatedCss}
</style>
<img class="hero-banner" src="{{ product.featured_image | img_url: '1024x' }}" alt="Hero">
{% for c in collections %}
  {% for p in c.products %}
    <img src="http://legacy.cdn.com/thumb.jpg" alt="{{ p.title }}">
  {% endfor %}
{% endfor %}
<div class="debug">{{ request.path }} {{ search.terms }}</div>
{% if product.available %}
  <span>In stock</span>
`;

  const { structured } = auditShopifyLiquid({
    liquid: buggyLiquid,
    templateType: 'collection',
    fileName: 'sections/broken-grid.liquid',
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('LIQUID_RENDER_BLOCKING_SCRIPT'));
  assert.ok(ruleIds.has('LIQUID_INLINE_ASSET_BLOAT'));
  assert.ok(ruleIds.has('LIQUID_DEPRECATED_IMG_URL'));
  assert.ok(ruleIds.has('LIQUID_IMG_MISSING_DIMENSIONS'));
  assert.ok(ruleIds.has('LIQUID_IMG_MISSING_LAZY_LOADING'));
  assert.ok(ruleIds.has('LIQUID_NESTED_COLLECTION_PRODUCT_LOOP'));
  assert.ok(ruleIds.has('LIQUID_INSECURE_HTTP_ASSET'));
  assert.ok(ruleIds.has('LIQUID_UNESCAPED_REQUEST_REFLECTION'));
  assert.ok(ruleIds.has('LIQUID_UNCLOSED_TAG'));

  assert.equal(structured.metrics.renderBlockingScriptCount, 1);
  assert.equal(structured.metrics.deprecatedImgUrlCount, 1);
  assert.equal(structured.metrics.nestedLoopCount, 1);
  assert.equal(structured.metrics.unclosedTagCount, 1);
  assert.equal(structured.metrics.insecureHttpAssetCount, 1);
  assert.equal(structured.metrics.unescapedReflectionCount, 2);
  assert.ok(structured.score < 50);
  assert.equal(structured.grade, 'F');

  const blockingFinding = structured.findings.find((f) => f.ruleId === 'LIQUID_RENDER_BLOCKING_SCRIPT');
  assert.equal(blockingFinding.line, 1);
});

test('audit_shopify_liquid: handles multi-line {% liquid %} and {% comment %} blocks safely', () => {
  const liquidTagSrc = `
{% comment %}
  {% for c in collections %}{% for p in c.products %}{{ img | img_url }}{% endfor %}{% endfor %}
  {% if never_closed %}
{% endcomment %}
{% liquid
  assign title = product.title
  if product.available
    echo title
  endif
%}
`;
  const { structured } = auditShopifyLiquid({ liquid: liquidTagSrc });
  assert.equal(structured.findings.length, 0);
  assert.equal(structured.score, 100);
});

test('audit_shopify_liquid: rejects empty input and invalid templateType with DomainError', () => {
  assert.throws(
    () => auditShopifyLiquid({ liquid: '   ' }),
    (err) => err instanceof DomainError && err.code === 'EMPTY_INPUT',
  );
  assert.throws(
    () => auditShopifyLiquid({ liquid: '<div>ok</div>', templateType: 'invalid_type' }),
    (err) => err instanceof DomainError && err.code === 'INVALID_TEMPLATE_TYPE',
  );
});

// ---------------------------------------------------------------------------
// Tool 2: audit_pdp_cro_html
// ---------------------------------------------------------------------------

test('audit_pdp_cro_html: high-converting DTC PDP scores 100 (Grade A)', () => {
  const strongPdp = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "Product",
    "name": "HydraGlow Vitamin C Serum",
    "image": ["https://cdn.brand.com/serum-1.jpg"],
    "sku": "HG-SERUM-30ML",
    "offers": {
      "@type": "Offer",
      "price": "58.00",
      "priceCurrency": "USD",
      "availability": "https://schema.org/InStock"
    },
    "aggregateRating": {
      "@type": "AggregateRating",
      "ratingValue": "4.9",
      "reviewCount": "418"
    }
  }
  </script>
</head>
<body>
  <main>
    <div class="gallery">
      <img src="https://cdn.brand.com/serum-1.jpg" alt="HydraGlow Vitamin C Serum bottle">
      <img src="https://cdn.brand.com/serum-2.jpg" alt="Serum texture swatch on skin">
    </div>
    <h1>HydraGlow Vitamin C Serum</h1>
    <div class="reviews">★★★★★ 4.9/5 (418 verified reviews)</div>
    <div class="product-price">
      <span class="price">$58.00</span>
      <s class="compare-at">$72.00</s>
      <span class="badge">Save 19%</span>
    </div>
    <form action="/cart/add" method="post">
      <button type="submit" name="add" class="product-form__submit">Add to Cart</button>
    </form>
    <ul class="trust-badges">
      <li>Free shipping over $50 · Ships within 1–2 business days</li>
      <li>30-day free returns &amp; 60-day money-back guarantee</li>
    </ul>
    <div class="sticky-atc" style="position: sticky; bottom: 0;">
      <button type="button">Add to Cart — $58.00</button>
    </div>
  </main>
</body>
</html>`;

  const { structured } = auditPdpCroHtml({
    html: strongPdp,
    targetPlatform: 'shopify',
    currency: 'USD',
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.signals.h1Count, 1);
  assert.equal(structured.signals.hasVisiblePrice, true);
  assert.equal(structured.signals.hasCompareAtPrice, true);
  assert.equal(structured.signals.hasSavingsClarity, true);
  assert.equal(structured.signals.hasPrimaryCta, true);
  assert.equal(structured.signals.hasSocialProof, true);
  assert.equal(structured.signals.altCoveragePct, 100);
  assert.equal(structured.signals.hasViewportMeta, true);
  assert.equal(structured.signals.hasStickyCta, true);
  assert.equal(structured.schemaSummary.hasProduct, true);
  assert.equal(structured.schemaSummary.hasCompleteOffer, true);
  assert.equal(structured.schemaSummary.hasAggregateRating, true);
  assert.equal(structured.schemaSummary.invalidBlockCount, 0);
});

test('audit_pdp_cro_html: handles malformed JSON-LD gracefully without crashing and flags CRO gaps', () => {
  const weakPdp = `<html><head>
    <script type="application/ld+json">{ "@type": "Product", "name": "Broken", </script>
    <script type="application/ld+json">{"@type":"Product","name":"Partial","image":"https://a.com/1.jpg","offers":{"@type":"Offer","price":"49.00","priceCurrency":"USD","availability":"https://schema.org/InStock"}}</script>
  </head><body>
    <img src="https://a.com/1.jpg" alt="Bottle">
    <img src="https://a.com/2.jpg">
    <img src="https://a.com/3.jpg" alt="">
    <p>Great moisturizer.</p>
  </body></html>`;

  const { structured } = auditPdpCroHtml({
    html: weakPdp,
    targetPlatform: 'woocommerce',
    currency: 'EUR',
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('PDP_MISSING_H1'));
  assert.ok(ruleIds.has('PDP_MISSING_VISIBLE_PRICE'));
  assert.ok(ruleIds.has('PDP_MISSING_PRIMARY_CTA'));
  assert.ok(ruleIds.has('PDP_MISSING_SOCIAL_PROOF'));
  assert.ok(ruleIds.has('PDP_INVALID_JSON_LD'));
  assert.ok(ruleIds.has('PDP_CURRENCY_MISMATCH'));
  assert.ok(ruleIds.has('PDP_LOW_IMAGE_ALT_COVERAGE'));
  assert.ok(ruleIds.has('PDP_MISSING_SHIPPING_REASSURANCE'));
  assert.ok(ruleIds.has('PDP_MISSING_RETURNS_GUARANTEE'));
  assert.ok(ruleIds.has('PDP_MISSING_VIEWPORT_META'));

  assert.equal(structured.schemaSummary.invalidBlockCount, 1);
  assert.equal(structured.schemaSummary.validBlockCount, 1);
  assert.equal(structured.signals.altCoveragePct, 33.3);
  assert.ok(structured.score < 50);
});

// ---------------------------------------------------------------------------
// Tool 3: audit_klaviyo_email_html
// ---------------------------------------------------------------------------

test('audit_klaviyo_email_html: exact Gmail 90 KB warning and 102 KB (104,448 byte) clipping boundaries + UTF-8 multibyte accuracy', () => {
  const makeSizedEmail = (targetBytes) => {
    const prefix =
      '<!doctype html><html><head><meta name="color-scheme" content="light dark"><style>@media (prefers-color-scheme: dark){.card{background:#111;color:#fff}}</style></head><body><p>Hello {{ first_name|default:"friend" }}, discover our newest botanical routine with free shipping on every order today. </p><p>';
    const suffix = '</p><p>{% unsubscribe %}</p></body></html>';
    const baseBytes = Buffer.byteLength(prefix + suffix, 'utf8');
    const padLen = Math.max(0, targetBytes - baseBytes);
    return prefix + 'a'.repeat(padLen) + suffix;
  };

  // 1 byte below warning threshold -> safe
  const safeRes = auditKlaviyoEmailHtml({ html: makeSizedEmail(GMAIL_WARN_THRESHOLD_BYTES - 1) });
  assert.equal(safeRes.structured.byteSize, GMAIL_WARN_THRESHOLD_BYTES - 1);
  assert.equal(safeRes.structured.gmailClipRisk, 'safe');

  // Exact 90 KB (92,160 bytes) -> warning
  const warnLoRes = auditKlaviyoEmailHtml({ html: makeSizedEmail(GMAIL_WARN_THRESHOLD_BYTES) });
  assert.equal(warnLoRes.structured.byteSize, GMAIL_WARN_THRESHOLD_BYTES);
  assert.equal(warnLoRes.structured.gmailClipRisk, 'warning');

  // Exact 102 KB (104,448 bytes) -> warning (not clipped until > 104,448)
  const warnHiRes = auditKlaviyoEmailHtml({ html: makeSizedEmail(GMAIL_CLIP_THRESHOLD_BYTES) });
  assert.equal(warnHiRes.structured.byteSize, GMAIL_CLIP_THRESHOLD_BYTES);
  assert.equal(warnHiRes.structured.gmailClipRisk, 'warning');
  assert.equal(warnHiRes.structured.clipThresholdBytes, 104_448);

  // 1 byte over 102 KB (104,449 bytes) -> clipped!
  const clippedRes = auditKlaviyoEmailHtml({ html: makeSizedEmail(GMAIL_CLIP_THRESHOLD_BYTES + 1) });
  assert.equal(clippedRes.structured.byteSize, GMAIL_CLIP_THRESHOLD_BYTES + 1);
  assert.equal(clippedRes.structured.gmailClipRisk, 'clipped');
  assert.ok(clippedRes.structured.findings.some((f) => f.ruleId === 'EMAIL_GMAIL_CLIPPED'));

  // Multibyte UTF-8 check: 27,000 4-byte emojis = 108,000 UTF-8 bytes even though JS string length is ~54,000!
  const emojiEmail = `<html><body><p>${'🚀'.repeat(27_000)}</p>{% unsubscribe %}</body></html>`;
  const emojiRes = auditKlaviyoEmailHtml({ html: emojiEmail });
  assert.ok(emojiRes.structured.byteSize > GMAIL_CLIP_THRESHOLD_BYTES);
  assert.equal(emojiRes.structured.gmailClipRisk, 'clipped');
});

test('audit_klaviyo_email_html: clean email with minified dark-mode CSS passes with zero merge-tag false positives', () => {
  const cleanEmail = `<!doctype html>
<html>
<head>
  <meta name="color-scheme" content="light dark">
  <meta name="supported-color-schemes" content="light dark">
  <style>@media (prefers-color-scheme: dark){.body{background:#121212;color:#f5f5f5}}</style>
</head>
<body>
  <img src="https://cdn.brand.com/hero.jpg" alt="Autumn Restock Collection" width="600" height="300">
  <img src="https://track.brand.com/open.gif" width="1" height="1" alt="">
  <p>Hi {{ first_name|default:"there" }}, our clinically tested barrier cream is back in stock with free 2-day shipping on orders over $50. {% if person.vip %}Use code VIP15 at checkout for 15% off.{% endif %}</p>
  <a href="https://www.brand.com/products/barrier-cream">Shop the Restock</a>
  <footer>{% manage_preferences %} | {% unsubscribe %}</footer>
</body>
</html>`;

  const { structured } = auditKlaviyoEmailHtml({
    html: cleanEmail,
    subjectLine: 'Our Barrier Cream is back in stock',
    previewText: 'Free 2-day shipping on orders over $50 — restock before it sells out.',
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.gmailClipRisk, 'safe');
  assert.equal(structured.metrics.mergeTagErrors, 0);
  assert.equal(structured.metrics.hasUnsubscribeToken, true);
  assert.equal(structured.metrics.hasDarkModeMeta, true);
  assert.equal(structured.metrics.hasDarkModeMediaQuery, true);
  assert.equal(structured.metrics.imagesMissingAlt, 0);
});

test('audit_klaviyo_email_html: catches missing unsubscribe, broken merge tags, http:// links, unsupported tags, and spammy subject', () => {
  const badEmail = `<html><body>
    <img src="http://cdn.brand.com/banner.jpg">
    <video src="https://cdn.brand.com/promo.mp4"></video>
    <form action="https://brand.com/buy"><input type="submit"></form>
    <script>alert(1)</script>
    <p>Hi {{ first_name {% if person.vip %} VIP</p>
    <a href="http://brand.com/sale">Buy</a>
  </body></html>`;

  const { structured } = auditKlaviyoEmailHtml({
    html: badEmail,
    subjectLine: 'ACT NOW!!! 100% FREE GUARANTEED WINNER OFFER FOR EVERY SINGLE SHOPPER TODAY',
    previewText: 'Buy now',
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('EMAIL_NO_DARK_MODE_SUPPORT'));
  assert.ok(ruleIds.has('EMAIL_MISSING_UNSUBSCRIBE_TOKEN'));
  assert.ok(ruleIds.has('EMAIL_UNBALANCED_MERGE_TAGS'));
  assert.ok(ruleIds.has('EMAIL_INSECURE_HTTP_LINK'));
  assert.ok(ruleIds.has('EMAIL_UNSUPPORTED_TAG'));
  assert.ok(ruleIds.has('EMAIL_IMG_MISSING_ALT'));
  assert.ok(ruleIds.has('EMAIL_LOW_TEXT_TO_IMAGE_RATIO'));
  assert.ok(ruleIds.has('EMAIL_SUBJECT_TOO_LONG'));
  assert.ok(ruleIds.has('EMAIL_SPAM_TRIGGER_WORDS'));
  assert.ok(ruleIds.has('EMAIL_SUBJECT_SHOUTING'));
  assert.ok(ruleIds.has('EMAIL_PREVIEW_TEXT_LENGTH'));
  assert.ok(structured.score < 40);
});

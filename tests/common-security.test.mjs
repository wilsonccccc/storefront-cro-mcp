import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { DomainError, MAX_INPUT_BYTES, MAX_URLS_BATCH } from '../src/lib/common.mjs';
import { auditShopifyLiquid } from '../src/tools/audit-shopify-liquid.mjs';
import { auditPdpCroHtml } from '../src/tools/audit-pdp-cro-html.mjs';
import { auditKlaviyoEmailHtml } from '../src/tools/audit-klaviyo-email-html.mjs';
import { auditRobotsSitemapSeo } from '../src/tools/audit-robots-sitemap-seo.mjs';
import { auditStorePoliciesTrust } from '../src/tools/audit-store-policies-trust.mjs';
import { auditUtmPiiLinks } from '../src/tools/audit-utm-pii-links.mjs';

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)));

test('Security: zero network or child_process imports/calls in src/ and bin/', () => {
  const dirs = [
    join(ROOT_DIR, 'src'),
    join(ROOT_DIR, 'src/lib'),
    join(ROOT_DIR, 'src/tools'),
    join(ROOT_DIR, 'bin'),
  ];
  const forbidden = [
    /\bfetch\s*\(/,
    /\b(?:globalThis|window|self)\.fetch\b/,
    /['"`](?:node:)?(?:https?|http2|net|tls|dgram|undici|axios|got|node-fetch|child_process)['"`]/,
    /\b(?:execSync|spawnSync|execFileSync|execFile|XMLHttpRequest|WebSocket|EventSource)\b/,
  ];

  let scanned = 0;
  for (const dir of dirs) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.mjs')) continue;
      const source = readFileSync(join(dir, entry.name), 'utf8');
      scanned++;
      for (const re of forbidden) {
        assert.equal(re.test(source), false, `Forbidden pattern ${re} matched in ${entry.name}`);
      }
    }
  }
  assert.ok(scanned >= 9, `Expected >= 9 source files scanned, got ${scanned}`);
});

test('Security: prototype-pollution resistance across all 6 tools', () => {
  const protoBefore = Object.getOwnPropertyNames(Object.prototype).sort();

  // 1. Liquid with __proto__/constructor/prototype HTML attributes
  auditShopifyLiquid({
    liquid: '<img __proto__="polluted" constructor="bad" prototype="bad" src="https://cdn.shop.com/a.jpg" width="800" height="600" alt="Hero">',
  });

  // 2. PDP HTML with prototype keys in HTML attrs & JSON-LD
  auditPdpCroHtml({
    html: `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
      <script type="application/ld+json">{"@type":"Product","name":"Mug","image":"https://a.com/1.jpg","__proto__":{"polluted":true},"offers":{"@type":"Offer","price":"29","priceCurrency":"USD","availability":"https://schema.org/InStock"}}</script>
      </head><body><h1 __proto__="1" constructor="2">Mug</h1><p>$29.00</p><button type="submit">Add to Cart</button></body></html>`,
  });

  // 3. Klaviyo email with prototype attributes
  auditKlaviyoEmailHtml({
    html: '<table __proto__="x" constructor="y"><tr><td>Hello {% unsubscribe %}</td></tr></table>',
  });

  // 4. robots.txt + sitemap.xml with prototype user-agents and <loc> values
  auditRobotsSitemapSeo({
    robotsTxt: 'User-agent: __proto__\nDisallow: /a\nUser-agent: constructor\nDisallow: /b\nUser-agent: prototype\nDisallow: /c\nUser-agent: *\nDisallow: /cart\n',
    sitemapXml:
      '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
      '<url><loc>https://brand.com/__proto__</loc></url>' +
      '<url><loc>https://brand.com/constructor</loc></url>' +
      '<url><loc>https://brand.com/prototype</loc></url></urlset>',
  });

  // 5. UTM/PII links with __proto__, constructor, prototype query keys
  const utmRes = auditUtmPiiLinks({
    urls: [
      'https://brand.com/products/serum?__proto__=polluted&constructor=bad&prototype=bad&utm_source=google&utm_medium=cpc&utm_campaign=brand',
      'https://brand.com/products/serum?__proto__=dup&__proto__=dup2&utm_source=klaviyo&utm_medium=email&utm_campaign=welcome',
    ],
  });
  assert.equal(utmRes.structured.summary.validUrls, 2);

  // Verify Object.prototype was never modified
  assert.equal(({}).polluted, undefined);
  assert.deepEqual(Object.getOwnPropertyNames(Object.prototype).sort(), protoBefore);
});

test('Security: strict 2 MB payload cap and 2,000 URL batch cap throw DomainError', () => {
  const oversized = 'a'.repeat(MAX_INPUT_BYTES + 10);

  assert.throws(
    () => auditShopifyLiquid({ liquid: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );
  assert.throws(
    () => auditPdpCroHtml({ html: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );
  assert.throws(
    () => auditKlaviyoEmailHtml({ html: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );
  assert.throws(
    () => auditRobotsSitemapSeo({ robotsTxt: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );
  assert.throws(
    () => auditStorePoliciesTrust({ shippingPolicy: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );
  assert.throws(
    () => auditUtmPiiLinks({ rawText: oversized }),
    (err) => err instanceof DomainError && err.code === 'PAYLOAD_TOO_LARGE',
  );

  const tooManyUrls = Array.from({ length: MAX_URLS_BATCH + 1 }, (_, i) => `https://brand.com/p/${i}`);
  assert.throws(
    () => auditUtmPiiLinks({ urls: tooManyUrls }),
    (err) => err instanceof DomainError && err.code === 'TOO_MANY_URLS',
  );
});

test('ReDoS resilience: pathological unclosed HTML/Liquid/URL strings scan in linear time', () => {
  const start = performance.now();

  const nastyHtml = '<img ' + 'data-x="a '.repeat(25_000) + '<!-- unclosed comment ' + '{% if a '.repeat(5_000);
  auditShopifyLiquid({ liquid: nastyHtml });
  auditPdpCroHtml({ html: nastyHtml });
  auditKlaviyoEmailHtml({ html: nastyHtml });

  const nastyText = 'https://brand.com/' + 'a'.repeat(50_000) + '?utm_source=google&utm_medium=cpc&utm_campaign=test';
  auditUtmPiiLinks({ rawText: nastyText });

  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 2_000, `Pathological inputs took too long (${elapsedMs.toFixed(1)}ms)`);
});

test('Determinism: repeated invocations return identical structured JSON', () => {
  const r1 = auditShopifyLiquid({ liquid: '<script src="https://x.com/a.js"></script><img src="{{ img | img_url }}">' });
  const r2 = auditShopifyLiquid({ liquid: '<script src="https://x.com/a.js"></script><img src="{{ img | img_url }}">' });
  assert.equal(JSON.stringify(r1), JSON.stringify(r2));

  const u1 = auditUtmPiiLinks({ urls: ['https://shop.com/p?email=a@b.com&UTM_Source=Meta&utm_medium=Paid Social&utm_campaign=Q4'] });
  const u2 = auditUtmPiiLinks({ urls: ['https://shop.com/p?email=a@b.com&UTM_Source=Meta&utm_medium=Paid Social&utm_campaign=Q4'] });
  assert.equal(JSON.stringify(u1), JSON.stringify(u2));
});

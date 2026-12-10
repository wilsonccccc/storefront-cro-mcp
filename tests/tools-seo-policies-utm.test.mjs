import test from 'node:test';
import assert from 'node:assert/strict';

import { DomainError } from '../src/lib/common.mjs';
import { auditRobotsSitemapSeo } from '../src/tools/audit-robots-sitemap-seo.mjs';
import { auditStorePoliciesTrust } from '../src/tools/audit-store-policies-trust.mjs';
import { auditUtmPiiLinks } from '../src/tools/audit-utm-pii-links.mjs';

// ---------------------------------------------------------------------------
// Tool 4: audit_robots_sitemap_seo
// ---------------------------------------------------------------------------

test('audit_robots_sitemap_seo: clean production robots.txt and sitemap.xml score 100 (Grade A)', () => {
  const robotsTxt = `
User-agent: *
Disallow: /cart
Disallow: /checkout
Disallow: /account
Disallow: /collections/*+*
Disallow: /*sort_by=*
Disallow: /*filter.*

User-agent: GPTBot
Disallow: /

User-agent: OAI-SearchBot
Allow: /

Sitemap: https://www.lumina.shop/sitemap.xml
`;

  const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://www.lumina.shop/</loc>
    <lastmod>2026-11-15</lastmod>
  </url>
  <url>
    <loc>https://www.lumina.shop/products/vitamin-c-serum</loc>
    <lastmod>2026-11-14T08:30:00Z</lastmod>
  </url>
  <url>
    <loc>https://www.lumina.shop/collections/skincare</loc>
    <lastmod>2024-02-29</lastmod>
  </url>
</urlset>`;

  const { structured } = auditRobotsSitemapSeo({
    robotsTxt,
    sitemapXml,
    canonicalOrigin: 'https://www.lumina.shop',
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.findings.length, 0);
  assert.equal(structured.robotsSummary.hasGlobalDisallowAll, false);
  assert.equal(structured.robotsSummary.missingCrawlGuards.length, 0);
  assert.equal(structured.sitemapSummary.urlCount, 3);
  assert.equal(structured.aiCrawlerAccess.GPTBot, 'explicit_disallow');
  assert.equal(structured.aiCrawlerAccess['OAI-SearchBot'], 'explicit_allow');
  assert.equal(structured.aiCrawlerAccess.ClaudeBot, 'inherited_allow');
  assert.equal(structured.aiCrawlerAccess.PerplexityBot, 'inherited_allow');
  assert.equal(structured.aiCrawlerAccess['Google-Extended'], 'inherited_allow');
});

test('audit_robots_sitemap_seo: catches global Disallow:/, staging leaks, duplicates, query pollution, and invalid lastmod', () => {
  const robotsTxt = `
User-agent: *
Disallow: /
Sitemap: http://staging.lumina.shop/sitemap.xml
`;

  const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://www.lumina.shop/products/serum</loc><lastmod>2026-02-30</lastmod></url>
  <url><loc>https://www.lumina.shop/products/serum</loc><lastmod>11/15/2026</lastmod></url>
  <url><loc>http://www.lumina.shop/collections/all?sort_by=best-selling</loc><lastmod>2026-10-01</lastmod></url>
  <url><loc>https://staging.lumina.shop/products/test</loc></url>
  <url><loc>https://lumina-dev.myshopify.com/products/draft</loc></url>
</urlset>`;

  const { structured } = auditRobotsSitemapSeo({
    robotsTxt,
    sitemapXml,
    canonicalOrigin: 'https://www.lumina.shop',
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('SEO_ROBOTS_GLOBAL_DISALLOW'));
  assert.ok(ruleIds.has('SEO_ROBOTS_INSECURE_SITEMAP'));
  assert.ok(ruleIds.has('SEO_ROBOTS_SITEMAP_ORIGIN_MISMATCH'));
  assert.ok(ruleIds.has('SEO_SITEMAP_DUPLICATE_LOC'));
  assert.ok(ruleIds.has('SEO_SITEMAP_NON_HTTPS_URL'));
  assert.ok(ruleIds.has('SEO_SITEMAP_STAGING_LEAK'));
  assert.ok(ruleIds.has('SEO_SITEMAP_QUERY_POLLUTION'));
  assert.ok(ruleIds.has('SEO_SITEMAP_INVALID_LASTMOD'));

  assert.equal(structured.robotsSummary.hasGlobalDisallowAll, true);
  assert.equal(structured.aiCrawlerAccess.GPTBot, 'inherited_disallow');
  assert.equal(structured.sitemapSummary.duplicateLocCount, 1);
  assert.equal(structured.sitemapSummary.stagingLeakCount, 2);
  assert.equal(structured.sitemapSummary.queryParamUrlCount, 1);
  assert.equal(structured.sitemapSummary.invalidLastmodCount, 2);
  assert.equal(structured.grade, 'F');
});

test('audit_robots_sitemap_seo: rejects empty inputs and malformed XML with clean DomainError', () => {
  assert.throws(
    () => auditRobotsSitemapSeo({}),
    (err) => err instanceof DomainError && err.code === 'EMPTY_INPUT',
  );
  assert.throws(
    () => auditRobotsSitemapSeo({ sitemapXml: '<urlset><url><loc>https://a.com</url></urlset>' }),
    (err) => err instanceof DomainError && err.code === 'MALFORMED_SITEMAP_XML',
  );
  assert.throws(
    () => auditRobotsSitemapSeo({ sitemapXml: '<html><body>Not a sitemap</body></html>' }),
    (err) => err instanceof DomainError && err.code === 'MALFORMED_SITEMAP_XML',
  );
  assert.throws(
    () => auditRobotsSitemapSeo({ robotsTxt: 'User-agent: *\nAllow: /', canonicalOrigin: 'not-a-url' }),
    (err) => err instanceof DomainError && err.code === 'INVALID_ORIGIN',
  );
});

// ---------------------------------------------------------------------------
// Tool 5: audit_store_policies_trust
// ---------------------------------------------------------------------------

test('audit_store_policies_trust: complete US + international policy suite is GMC ready (Grade A)', () => {
  const { structured } = auditStorePoliciesTrust({
    shippingPolicy:
      'Handling time: In-stock orders are processed within 1-2 business days. Standard shipping takes 3-5 business days ($5.95 flat rate, or free shipping on orders over $50). International orders ship DDP with all customs, duties, and import VAT calculated at checkout.',
    returnPolicy:
      'We accept returns within 30 days of delivery. We provide a free prepaid return label for defective items; buyer pays return shipping for change-of-mind returns (no restocking fee). Refunds are processed within 5-7 business days to your original payment method.',
    privacyPolicy:
      'We collect personal information and cookies for checkout and analytics. Under GDPR and CCPA/CPRA, you have the right to request deletion of your personal data and opt out of targeted advertising ("Do Not Sell or Share My Personal Information").',
    contactPage:
      'Contact Lumina Botanicals LLC at support@lumina.shop or call +1 (415) 890-4210, Monday-Friday 9am-5pm PST. Mailing Address: 548 Market Street, Suite 41200, San Francisco, CA 94104.',
    sellsInternationally: true,
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.gmcReadiness, 'ready');
  assert.equal(structured.coverage.returns.returnWindowDays, 30);
  assert.equal(structured.coverage.shipping.hasIntlCustomsDisclosure, true);
  assert.equal(structured.coverage.contact.hasSupportEmail, true);
  assert.equal(structured.coverage.contact.hasPlaceholderContact, false);
  assert.equal(structured.recommendedClauses.length, 0);
});

test('audit_store_policies_trust: flags placeholder contacts, missing GMC fields, and generates copy-ready clauses', () => {
  const { structured } = auditStorePoliciesTrust({
    shippingPolicy: '<p>We ship fast across the world!</p>',
    returnPolicy: '<p>Contact us if you are unhappy with your order.</p>',
    privacyPolicy: '<p>We respect your privacy and collect cookies to improve our store.</p>',
    contactPage: '<p>Email us at support@example.com or visit 123 Main St, [Insert City].</p>',
    sellsInternationally: true,
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('POLICY_SHIPPING_MISSING_HANDLING_TIME'));
  assert.ok(ruleIds.has('POLICY_SHIPPING_MISSING_TRANSIT_WINDOW'));
  assert.ok(ruleIds.has('POLICY_MISSING_INTL_CUSTOMS_DISCLOSURE'));
  assert.ok(ruleIds.has('POLICY_RETURN_MISSING_WINDOW'));
  assert.ok(ruleIds.has('POLICY_RETURN_MISSING_FEE_RESPONSIBILITY'));
  assert.ok(ruleIds.has('POLICY_RETURN_MISSING_REFUND_TIMELINE'));
  assert.ok(ruleIds.has('POLICY_PLACEHOLDER_CONTACT_DETECTED'));
  assert.ok(ruleIds.has('POLICY_MISSING_SUPPORT_EMAIL'));
  assert.ok(ruleIds.has('POLICY_PRIVACY_MISSING_RIGHTS_MARKERS'));

  assert.equal(structured.gmcReadiness, 'incomplete');
  assert.equal(structured.coverage.contact.hasPlaceholderContact, true);
  assert.ok(structured.recommendedClauses.length >= 6);
});

test('audit_store_policies_trust: errors cleanly when all policy inputs are omitted', () => {
  assert.throws(
    () => auditStorePoliciesTrust({}),
    (err) => err instanceof DomainError && err.code === 'EMPTY_INPUT',
  );
});

// ---------------------------------------------------------------------------
// Tool 6: audit_utm_pii_links
// ---------------------------------------------------------------------------

test('audit_utm_pii_links: predicts GA4 default channels cleanly on well-formed campaign links', () => {
  const { structured } = auditUtmPiiLinks({
    urls: [
      'https://www.lumina.shop/p/serum?utm_source=google&utm_medium=cpc&utm_campaign=nonbrand_serum',
      'https://www.lumina.shop/p/serum?utm_source=meta&utm_medium=paid_social&utm_campaign=q4_prospecting',
      'https://www.lumina.shop/p/serum?utm_source=klaviyo&utm_medium=email&utm_campaign=welcome_flow_1',
      'https://www.lumina.shop/p/serum?utm_source=attentive&utm_medium=sms&utm_campaign=vip_drop',
      'https://www.lumina.shop/p/serum?utm_source=shareasale&utm_medium=affiliate&utm_campaign=creator_q4',
      'https://www.lumina.shop/p/serum?utm_source=instagram&utm_medium=social&utm_campaign=link_in_bio',
      'https://www.lumina.shop/p/serum?utm_source=wirecutter&utm_medium=referral&utm_campaign=review_2026',
    ],
    allowedHosts: ['lumina.shop'],
  });

  assert.equal(structured.score, 100);
  assert.equal(structured.grade, 'A');
  assert.equal(structured.summary.piiLeakCount, 0);
  assert.equal(structured.summary.utmErrorCount, 0);
  assert.equal(structured.channelBreakdown['Paid Search'], 1);
  assert.equal(structured.channelBreakdown['Paid Social'], 1);
  assert.equal(structured.channelBreakdown.Email, 1);
  assert.equal(structured.channelBreakdown.SMS, 1);
  assert.equal(structured.channelBreakdown.Affiliates, 1);
  assert.equal(structured.channelBreakdown['Organic Social'], 1);
  assert.equal(structured.channelBreakdown.Referral, 1);
});

test('audit_utm_pii_links: detects query & path PII leaks, UTM hygiene bugs, http://, spaces, duplicates, and sanitizes URLs', () => {
  const { structured } = auditUtmPiiLinks({
    urls: [
      'http://www.lumina.shop/orders/jane.doe@gmail.com/track?email=jane.doe@gmail.com&phone=%2B1-415-555-0199&first_name=Jane&api_key=sk_123&UTM_Source=Klaviyo&utm_medium=Email&utm_campaign=BFCM Launch&utm_source=duplicate',
      'https://partner.offdomain.com/deal?utm_source=creator&utm_medium=custom_blast&token=secret999',
    ],
    rawText: 'Check out https://www.lumina.shop/sale?utm_source=facebook&utm_medium=paid_social&utm_campaign=retarget&ref=bob@company.io today!',
    allowedHosts: ['www.lumina.shop'],
  });

  const ruleIds = new Set(structured.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('URL_PII_QUERY_LEAK'));
  assert.ok(ruleIds.has('URL_PII_PATH_LEAK'));
  assert.ok(ruleIds.has('URL_INSECURE_HTTP'));
  assert.ok(ruleIds.has('URL_UNENCODED_SPACE'));
  assert.ok(ruleIds.has('URL_DUPLICATE_QUERY_KEY'));
  assert.ok(ruleIds.has('URL_UTM_CASE_OR_WHITESPACE'));
  assert.ok(ruleIds.has('URL_UTM_INCOMPLETE_TRIO'));
  assert.ok(ruleIds.has('URL_GA4_UNASSIGNED_CHANNEL'));
  assert.ok(ruleIds.has('URL_DISALLOWED_HOST'));

  assert.equal(structured.summary.totalUrls, 3);
  assert.equal(structured.summary.piiLeakCount, 3);
  assert.equal(structured.summary.insecureHttpCount, 1);
  assert.equal(structured.summary.unencodedSpaceCount, 1);
  assert.equal(structured.summary.duplicateKeyCount, 1);

  // Verify sanitized URL #0 has PII stripped, path redacted, UTMs lowercased + underscored + deduplicated
  const firstSanitized = structured.sanitizedUrls[0];
  assert.ok(!firstSanitized.sanitizedUrl.includes('jane.doe@gmail.com'));
  assert.ok(!firstSanitized.sanitizedUrl.includes('api_key'));
  assert.ok(!firstSanitized.sanitizedUrl.includes('first_name'));
  assert.ok(firstSanitized.sanitizedUrl.includes('/orders/[redacted]/track'));
  assert.ok(firstSanitized.sanitizedUrl.includes('utm_source=klaviyo'));
  assert.ok(firstSanitized.sanitizedUrl.includes('utm_medium=email'));
  assert.ok(firstSanitized.sanitizedUrl.includes('utm_campaign=bfcm_launch'));
  assert.equal(firstSanitized.predictedChannel, 'Email');
  assert.ok(firstSanitized.strippedPiiParams.includes('email'));
  assert.ok(firstSanitized.strippedPiiParams.includes('phone'));
  assert.ok(firstSanitized.strippedPiiParams.includes('api_key'));

  // Raw email must NOT leak unredacted into finding messages
  for (const f of structured.findings) {
    assert.ok(!f.message.includes('jane.doe@gmail.com'), 'Finding message should redact raw email');
    assert.ok(!f.message.includes('bob@company.io'), 'Finding message should redact raw email');
  }
});

test('audit_utm_pii_links: errors cleanly when zero valid URLs are found', () => {
  assert.throws(
    () => auditUtmPiiLinks({ rawText: 'No links in this copy at all.' }),
    (err) => err instanceof DomainError && err.code === 'NO_VALID_URLS',
  );
  assert.throws(
    () => auditUtmPiiLinks({ urls: ['not-a-valid-url', 'javascript:alert(1)'] }),
    (err) => err instanceof DomainError && err.code === 'NO_VALID_URLS',
  );
});

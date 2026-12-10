/**
 * Tool 2: audit_pdp_cro_html
 * Static CRO, structured data, accessibility, and buyer-trust analyzer for e-commerce Product Detail Page HTML.
 * 100% offline, deterministic, O(n) scanning, zero network calls.
 */

import {
  DomainError,
  assertTextInput,
  clampScore,
  extractElementsWithText,
  roundTo,
  safeDictGet,
  safeDictHas,
  scanHtmlDocument,
  scoreToGrade,
  sortFindings,
} from '../lib/common.mjs';

export const SUPPORTED_PDP_PLATFORMS = ['shopify', 'woocommerce', 'bigcommerce', 'custom'];

const CTA_TEXT_RE = /\b(?:add to cart|add to bag|add to basket|buy now|buy it now|shop now|pre-?order|subscribe\s*(?:&|and)\s*save|checkout|order now)\b/i;
const VAGUE_CTA_RE = /^(?:submit|click here|go|ok|send|continue)$/i;
const VISIBLE_PRICE_RE = /(?:(?:\$|€|£|¥|A\$|CA\$|C\$|US\$|NZ\$)\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\b(?:USD|EUR|GBP|CAD|AUD)\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?)/i;
const SAVINGS_TEXT_RE = /\b(?:save\s+(?:\$|€|£|\d+%)|\d{1,2}%\s*off|you save|discount|was\s+(?:\$|€|£)\d)/i;
const SOCIAL_PROOF_TEXT_RE = /\b(?:\d(?:\.\d)?\s*(?:\/\s*5|out of 5)\s*(?:stars?)?|\d[\d,]{0,12}\+?\s*(?:verified\s+)?(?:reviews?|ratings?|buyers?|customers?)|verified\s+(?:buyer|review|purchase))\b|[★⭐]/i;
const SOCIAL_PROOF_ATTR_RE = /\b(?:reviews?|rating|stars?|yotpo|jdgm|judge\.?me|okendo|loox|stamped|trustpilot|klaviyo-reviews|spr-badge|bazaarvoice)\b/i;
const SHIPPING_REASSURANCE_RE = /\b(?:free\s+(?:standard\s+|express\s+)?shipping|ships?\s+(?:within|in)\s+\d|fast\s+shipping|same[- ]day\s+(?:dispatch|shipping)|delivery\s+in\s+\d|\d[-–to\s]+\d\s+business\s+days?|estimated\s+delivery)\b/i;
const RETURNS_REASSURANCE_RE = /\b(?:free\s+returns?|easy\s+returns?|hassle[- ]free\s+returns?|\d{1,3}[- ]day\s+(?:free\s+)?returns?|return\s+policy|free\s+exchanges?)\b/i;
const GUARANTEE_REASSURANCE_RE = /\b(?:money[- ]back\s+guarantee|\d{1,3}[- ]day\s+guarantee|satisfaction\s+guarantee|lifetime\s+warranty|\d+[- ]year\s+warranty|secure\s+checkout|ssl\s+encrypted|256[- ]bit)\b/i;
const STICKY_HINT_RE = /\b(?:sticky[-_ ]?(?:atc|cta|bar|cart|add|buy|footer)|fixed[-_ ]?bottom)\b/i;

function normalizeTypeList(rawType) {
  if (typeof rawType === 'string') return [rawType.toLowerCase()];
  if (Array.isArray(rawType)) {
    return rawType.filter((t) => typeof t === 'string').map((t) => t.toLowerCase());
  }
  return [];
}

function collectJsonLdNodes(root, out = [], depth = 0) {
  if (!root || typeof root !== 'object' || depth > 12) return out;
  if (Array.isArray(root)) {
    for (const item of root) collectJsonLdNodes(item, out, depth + 1);
    return out;
  }
  out.push(root);
  if (Array.isArray(root['@graph'])) {
    for (const item of root['@graph']) collectJsonLdNodes(item, out, depth + 1);
  }
  return out;
}

function extractOfferObjects(rawOffers) {
  if (!rawOffers) return [];
  if (Array.isArray(rawOffers)) return rawOffers.filter((o) => o && typeof o === 'object');
  if (typeof rawOffers === 'object') {
    if (Array.isArray(rawOffers.offers)) {
      return [rawOffers, ...rawOffers.offers.filter((o) => o && typeof o === 'object')];
    }
    return [rawOffers];
  }
  return [];
}

export function auditPdpCroHtml(args = {}) {
  const { text: html } = assertTextInput(args.html, 'html', { required: true });

  let targetPlatform = 'custom';
  if (args.targetPlatform !== undefined && args.targetPlatform !== null && args.targetPlatform !== '') {
    if (typeof args.targetPlatform !== 'string' || !SUPPORTED_PDP_PLATFORMS.includes(args.targetPlatform)) {
      throw new DomainError(
        'INVALID_PLATFORM',
        `targetPlatform must be one of: ${SUPPORTED_PDP_PLATFORMS.join(', ')}.`,
      );
    }
    targetPlatform = args.targetPlatform;
  }

  let currency;
  if (args.currency !== undefined && args.currency !== null && args.currency !== '') {
    if (typeof args.currency !== 'string' || !/^[A-Za-z]{3}$/.test(args.currency.trim())) {
      throw new DomainError('INVALID_CURRENCY', 'currency must be a 3-letter ISO-4217 code (e.g. "USD", "EUR", "GBP").');
    }
    currency = args.currency.trim().toUpperCase();
  }

  const doc = scanHtmlDocument(html);
  const findings = [];
  const visibleText = doc.visibleText;

  // 1. Single clear <h1>
  const h1Elements = extractElementsWithText(html, doc.tags, 'h1');
  const h1Count = h1Elements.length;
  const primaryH1Text = h1Count > 0 ? h1Elements[0].innerText : '';

  if (h1Count === 0) {
    findings.push({
      severity: 'high',
      ruleId: 'PDP_MISSING_H1',
      impact: 'high',
      line: 1,
      message: 'Product page is missing an <h1> heading for the product title.',
      fix: 'Render a single descriptive <h1> product title above the fold to anchor shopper clarity and SEO relevance.',
    });
  } else {
    if (h1Count > 1) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_MULTIPLE_H1',
        impact: 'medium',
        line: h1Elements[1].tag.line,
        message: `Found ${h1Count} <h1> elements; a PDP should have exactly one primary <h1> product title.`,
        fix: 'Reserve <h1> exclusively for the product title and demote secondary headings or logos to <h2>/<span>.',
      });
    }
    if (primaryH1Text.length < 3) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_EMPTY_H1',
        impact: 'medium',
        line: h1Elements[0].tag.line,
        message: 'Primary <h1> element has empty or overly short text.',
        fix: 'Ensure the <h1> contains the full human-readable product title (not an unlabeled image or empty container).',
      });
    }
  }

  // 2. Visible price + compare-at / savings clarity
  let hasPriceAttrHint = false;
  let hasCompareAtMarkup = false;
  for (const tag of doc.tags) {
    if (tag.isClosing) continue;
    const cls = safeDictGet(tag.attrs, 'class', '');
    const itemprop = safeDictGet(tag.attrs, 'itemprop', '').toLowerCase();
    if (itemprop === 'price' || safeDictHas(tag.attrs, 'data-price') || /\b(?:product[-_]?price|price[-_]?item|woocommerce-Price-amount)\b/i.test(cls)) {
      hasPriceAttrHint = true;
    }
    if (
      tag.name === 's' ||
      tag.name === 'del' ||
      /\b(?:compare[-_]?at|regular[-_]?price|was[-_]?price|sale[-_]?badge|savings)\b/i.test(cls)
    ) {
      hasCompareAtMarkup = true;
    }
  }

  const hasVisiblePrice = VISIBLE_PRICE_RE.test(visibleText) || hasPriceAttrHint;
  const hasSavingsClarity = SAVINGS_TEXT_RE.test(visibleText);
  const hasCompareAtPrice = hasCompareAtMarkup || /\bwas\s+(?:\$|€|£)\d/i.test(visibleText);

  if (!hasVisiblePrice) {
    findings.push({
      severity: 'critical',
      ruleId: 'PDP_MISSING_VISIBLE_PRICE',
      impact: 'high',
      line: 1,
      message: 'No clearly formatted visible product price detected in PDP HTML.',
      fix: 'Display the active product price prominently near the product title and primary CTA with clear currency formatting.',
    });
  } else if (hasCompareAtPrice && !hasSavingsClarity) {
    findings.push({
      severity: 'low',
      ruleId: 'PDP_COMPARE_PRICE_SAVINGS_CLARITY',
      impact: 'medium',
      line: 1,
      message: 'Compare-at / struck-through price is present without an explicit savings badge (e.g. "Save $20" or "25% off").',
      fix: 'Pair compare-at pricing with an explicit dollar or percentage savings callout to reinforce deal perception.',
    });
  }

  // 3. Primary Add-to-Cart / Buy CTA presence, clarity, and accessibility
  const buttonElements = extractElementsWithText(html, doc.tags, 'button');
  const anchorElements = extractElementsWithText(html, doc.tags, 'a');
  let hasPrimaryCta = false;
  let primaryCtaText = '';
  let primaryCtaLine = 1;
  let hasAccessibleCta = false;
  let hasVagueCtaOnly = false;
  let hasCartAddForm = false;

  for (const tag of doc.tags) {
    if (tag.isClosing) continue;
    if (tag.name === 'form' && /\/cart\/add|add-to-cart|cart/i.test(safeDictGet(tag.attrs, 'action', ''))) {
      hasCartAddForm = true;
    }
    if (tag.name === 'input') {
      const type = safeDictGet(tag.attrs, 'type', '').toLowerCase();
      const val = safeDictGet(tag.attrs, 'value', '').trim();
      const name = safeDictGet(tag.attrs, 'name', '').toLowerCase();
      if ((type === 'submit' || type === 'button') && (CTA_TEXT_RE.test(val) || name === 'add')) {
        hasPrimaryCta = true;
        primaryCtaText = val || 'Add to Cart';
        primaryCtaLine = tag.line;
        hasAccessibleCta = Boolean(val || safeDictGet(tag.attrs, 'aria-label', '').trim());
      }
    }
  }

  for (const btn of buttonElements) {
    const label = btn.innerText || safeDictGet(btn.tag.attrs, 'aria-label', '').trim();
    const nameAttr = safeDictGet(btn.tag.attrs, 'name', '').toLowerCase();
    const cls = safeDictGet(btn.tag.attrs, 'class', '');
    const hasCartAttr =
      nameAttr === 'add' ||
      safeDictHas(btn.tag.attrs, 'data-add-to-cart') ||
      /\b(?:add-to-cart|product-form__submit|single_add_to_cart_button|atc-btn)\b/i.test(cls);

    if (CTA_TEXT_RE.test(label) || hasCartAttr) {
      hasPrimaryCta = true;
      if (!primaryCtaText || CTA_TEXT_RE.test(label)) {
        primaryCtaText = label;
        primaryCtaLine = btn.tag.line;
      }
      if (label.length > 0) {
        hasAccessibleCta = true;
      }
      if (VAGUE_CTA_RE.test(label) || label.length === 0) {
        hasVagueCtaOnly = true;
      }
    }
  }

  // Fallback check for anchor-styled CTAs or non-semantic clickable divs
  let nonSemanticCtaLine = null;
  if (!hasPrimaryCta) {
    for (const a of anchorElements) {
      const label = a.innerText || safeDictGet(a.tag.attrs, 'aria-label', '').trim();
      if (CTA_TEXT_RE.test(label)) {
        hasPrimaryCta = true;
        primaryCtaText = label;
        primaryCtaLine = a.tag.line;
        hasAccessibleCta = safeDictHas(a.tag.attrs, 'href') || safeDictGet(a.tag.attrs, 'role', '') === 'button';
        break;
      }
    }
  }
  for (const tag of doc.tags) {
    if (tag.isClosing) continue;
    if ((tag.name === 'div' || tag.name === 'span') && safeDictHas(tag.attrs, 'onclick')) {
      const onclick = safeDictGet(tag.attrs, 'onclick', '');
      const cls = safeDictGet(tag.attrs, 'class', '');
      if (/cart|buy|checkout|add/i.test(`${onclick} ${cls}`) && !safeDictHas(tag.attrs, 'role')) {
        nonSemanticCtaLine = tag.line;
      }
    }
  }

  if (!hasPrimaryCta) {
    findings.push({
      severity: 'critical',
      ruleId: 'PDP_MISSING_PRIMARY_CTA',
      impact: 'high',
      line: 1,
      message: 'No clear primary Add-to-Cart or Buy Now CTA button detected.',
      fix: 'Add a high-contrast semantic <button type="submit"> with explicit copy such as "Add to Cart" or "Buy Now".',
    });
  } else {
    if (hasVagueCtaOnly) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_WEAK_CTA_CLARITY',
        impact: 'high',
        line: primaryCtaLine,
        message: `Primary cart button copy "${primaryCtaText || '(empty)'}" is unclear or generic.`,
        fix: 'Use explicit action-oriented CTA text such as "Add to Cart" or "Add to Bag — $XX".',
      });
    }
    if (!hasAccessibleCta || nonSemanticCtaLine !== null) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_CTA_ACCESSIBILITY',
        impact: 'medium',
        line: nonSemanticCtaLine ?? primaryCtaLine,
        message: 'Primary purchase CTA lacks semantic <button> markup or an accessible text/aria-label.',
        fix: 'Use a native <button type="submit"> with visible label text (avoid clickable <div> elements without keyboard support).',
      });
    }
  }

  // 4. Sticky CTA basics
  let hasStickyCta = false;
  for (const tag of doc.tags) {
    if (tag.isClosing) continue;
    const cls = safeDictGet(tag.attrs, 'class', '');
    const id = safeDictGet(tag.attrs, 'id', '');
    const style = safeDictGet(tag.attrs, 'style', '');
    if (
      STICKY_HINT_RE.test(`${cls} ${id}`) ||
      (/\b(?:atc|cart|buy|cta)\b/i.test(`${cls} ${id}`) && /position\s*:\s*(?:sticky|fixed)/i.test(style))
    ) {
      hasStickyCta = true;
      break;
    }
  }
  if (!hasStickyCta) {
    for (const st of doc.styles) {
      if (STICKY_HINT_RE.test(st.body) && /position\s*:\s*(?:sticky|fixed)/i.test(st.body)) {
        hasStickyCta = true;
        break;
      }
    }
  }
  if (!hasStickyCta) {
    findings.push({
      severity: 'low',
      ruleId: 'PDP_NO_STICKY_CTA',
      impact: 'medium',
      line: primaryCtaLine,
      message: 'No sticky mobile Add-to-Cart bar detected for long-scroll PDP shoppers.',
      fix: 'Add a lightweight sticky mobile ATC bar (position: sticky/fixed) showing variant price and primary CTA as users scroll past the fold.',
    });
  }

  // 5. JSON-LD Product + Offer + AggregateRating structured data
  const jsonLdScripts = doc.scripts.filter(
    (s) => safeDictGet(s.attrs, 'type', '').trim().toLowerCase() === 'application/ld+json',
  );
  let validBlockCount = 0;
  let invalidBlockCount = 0;
  let hasProduct = false;
  let hasOffer = false;
  let hasCompleteOffer = false;
  let hasAggregateRating = false;
  let productMissingNameOrImage = false;
  const detectedCurrencies = new Set();
  const schemaErrors = [];

  for (const script of jsonLdScripts) {
    const raw = script.body.trim();
    if (!raw) {
      invalidBlockCount++;
      schemaErrors.push(`Line ${script.line}: Empty JSON-LD script block`);
      findings.push({
        severity: 'high',
        ruleId: 'PDP_INVALID_JSON_LD',
        impact: 'high',
        line: script.line,
        message: 'Empty <script type="application/ld+json"> block detected.',
        fix: 'Populate the JSON-LD block with valid schema.org Product, Offer, and AggregateRating markup or remove the empty tag.',
      });
      continue;
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
      validBlockCount++;
    } catch (err) {
      invalidBlockCount++;
      const errMsg = `Line ${script.line}: Malformed JSON-LD (${err instanceof Error ? err.message : 'parse error'})`;
      schemaErrors.push(errMsg);
      findings.push({
        severity: 'high',
        ruleId: 'PDP_INVALID_JSON_LD',
        impact: 'high',
        line: script.line,
        message: `Malformed JSON-LD structured data block failed JSON parsing on line ${script.line}.`,
        fix: 'Validate JSON-LD syntax (escape quotes with Liquid "| json" and remove trailing commas) so Google Rich Results can parse Product offers.',
      });
      continue;
    }

    const nodes = collectJsonLdNodes(parsed);
    for (const node of nodes) {
      const types = normalizeTypeList(node['@type']);
      if (types.includes('product') || types.includes('productgroup')) {
        hasProduct = true;
        if (!node.name || !node.image) {
          productMissingNameOrImage = true;
        }
        const offers = extractOfferObjects(node.offers);
        if (offers.length > 0) {
          hasOffer = true;
          for (const offer of offers) {
            const priceVal = offer.price ?? offer.lowPrice;
            const curVal = typeof offer.priceCurrency === 'string' ? offer.priceCurrency.trim().toUpperCase() : '';
            if (curVal) detectedCurrencies.add(curVal);
            const hasPriceField = priceVal !== undefined && priceVal !== null && String(priceVal).trim() !== '';
            const hasAvail = typeof offer.availability === 'string' && offer.availability.trim().length > 0;
            if (hasPriceField && curVal && hasAvail) {
              hasCompleteOffer = true;
            }
          }
        }
        if (node.aggregateRating && typeof node.aggregateRating === 'object') {
          const ar = node.aggregateRating;
          if (ar.ratingValue !== undefined && (ar.reviewCount !== undefined || ar.ratingCount !== undefined)) {
            hasAggregateRating = true;
          }
        }
      } else if (types.includes('aggregaterating')) {
        if (node.ratingValue !== undefined && (node.reviewCount !== undefined || node.ratingCount !== undefined)) {
          hasAggregateRating = true;
        }
      }
    }
  }

  if (!hasProduct) {
    findings.push({
      severity: 'high',
      ruleId: 'PDP_MISSING_PRODUCT_SCHEMA',
      impact: 'high',
      line: 1,
      message: 'No valid JSON-LD schema.org Product object detected.',
      fix: 'Embed a <script type="application/ld+json"> block with "@type": "Product", name, image, sku, offers (price, priceCurrency, availability), and aggregateRating.',
    });
  } else {
    if (productMissingNameOrImage) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_INCOMPLETE_PRODUCT_SCHEMA',
        impact: 'medium',
        line: jsonLdScripts[0]?.line ?? 1,
        message: 'Product JSON-LD is missing required "name" or "image" fields.',
        fix: 'Populate both "name" and high-resolution "image" URLs in your Product JSON-LD.',
      });
    }
    if (!hasOffer || !hasCompleteOffer) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_INCOMPLETE_OFFER_SCHEMA',
        impact: 'high',
        line: jsonLdScripts[0]?.line ?? 1,
        message: !hasOffer
          ? 'Product JSON-LD is missing an "offers" object.'
          : 'Product JSON-LD "offers" is missing price, priceCurrency, or availability.',
        fix: 'Include an Offer with numeric "price", 3-letter "priceCurrency", and schema.org "availability" (e.g. https://schema.org/InStock).',
      });
    }
    if (currency && detectedCurrencies.size > 0 && !detectedCurrencies.has(currency)) {
      findings.push({
        severity: 'medium',
        ruleId: 'PDP_CURRENCY_MISMATCH',
        impact: 'medium',
        line: jsonLdScripts[0]?.line ?? 1,
        message: `Expected currency "${currency}" does not match JSON-LD priceCurrency (${[...detectedCurrencies].join(', ')}).`,
        fix: `Align Offer.priceCurrency in JSON-LD with the storefront's displayed currency ("${currency}") to prevent Merchant Center price mismatches.`,
      });
    }
    if (!hasAggregateRating) {
      findings.push({
        severity: 'low',
        ruleId: 'PDP_MISSING_RATING_SCHEMA',
        impact: 'medium',
        line: jsonLdScripts[0]?.line ?? 1,
        message: 'Product JSON-LD lacks AggregateRating (ratingValue + reviewCount) for rich star snippets in search.',
        fix: 'Sync verified review averages into "aggregateRating" inside the Product JSON-LD block.',
      });
    }
  }

  // 6. Review / star social proof signals (visible HTML or schema)
  let hasReviewAttrSignal = false;
  for (const tag of doc.tags) {
    if (tag.isClosing) continue;
    const combined = `${safeDictGet(tag.attrs, 'class', '')} ${safeDictGet(tag.attrs, 'id', '')} ${safeDictGet(tag.attrs, 'aria-label', '')} ${safeDictGet(tag.attrs, 'itemprop', '')}`;
    if (SOCIAL_PROOF_ATTR_RE.test(combined)) {
      hasReviewAttrSignal = true;
      break;
    }
  }
  const hasSocialProof = SOCIAL_PROOF_TEXT_RE.test(visibleText) || hasReviewAttrSignal || hasAggregateRating;

  if (!hasSocialProof) {
    findings.push({
      severity: 'high',
      ruleId: 'PDP_MISSING_SOCIAL_PROOF',
      impact: 'high',
      line: 1,
      message: 'No customer review, star rating, or social proof signals detected on the PDP.',
      fix: 'Display aggregate star ratings near the product title and a verified customer reviews widget below the fold.',
    });
  }

  // 7. Image alt coverage %
  let imageCount = 0;
  let imagesWithAlt = 0;
  let firstMissingAltLine = 1;
  for (const tag of doc.tags) {
    if (tag.isClosing || tag.name !== 'img') continue;
    imageCount++;
    const alt = safeDictGet(tag.attrs, 'alt', '').trim();
    const role = safeDictGet(tag.attrs, 'role', '').trim().toLowerCase();
    if (alt.length > 0 || role === 'presentation' || safeDictGet(tag.attrs, 'aria-hidden', '') === 'true') {
      imagesWithAlt++;
    } else if (firstMissingAltLine === 1) {
      firstMissingAltLine = tag.line;
    }
  }

  const altCoveragePct = imageCount === 0 ? 0 : roundTo((imagesWithAlt / imageCount) * 100, 1);

  if (imageCount === 0) {
    findings.push({
      severity: 'high',
      ruleId: 'PDP_MISSING_PRODUCT_IMAGES',
      impact: 'high',
      line: 1,
      message: 'No <img> product gallery elements found in PDP HTML.',
      fix: 'Render high-resolution product images with descriptive alt text and explicit width/height attributes.',
    });
  } else if (altCoveragePct < 100) {
    const sev = altCoveragePct < 50 ? 'high' : altCoveragePct < 90 ? 'medium' : 'low';
    findings.push({
      severity: sev,
      ruleId: 'PDP_LOW_IMAGE_ALT_COVERAGE',
      impact: sev === 'high' ? 'high' : 'medium',
      line: firstMissingAltLine,
      message: `Only ${imagesWithAlt}/${imageCount} (${altCoveragePct}%) PDP images have descriptive alt text.`,
      fix: 'Add descriptive, keyword-accurate alt attributes to every product photo for ADA accessibility and Google Images discovery.',
    });
  }

  // 8. Shipping / returns / guarantee reassurance signals
  const hasShippingReassurance = SHIPPING_REASSURANCE_RE.test(visibleText);
  const hasReturnsReassurance = RETURNS_REASSURANCE_RE.test(visibleText);
  const hasGuaranteeSignal = GUARANTEE_REASSURANCE_RE.test(visibleText);

  if (!hasShippingReassurance) {
    findings.push({
      severity: 'medium',
      ruleId: 'PDP_MISSING_SHIPPING_REASSURANCE',
      impact: 'high',
      line: primaryCtaLine,
      message: 'No shipping speed or free-shipping reassurance copy detected near the buying zone.',
      fix: 'Add concise delivery expectations (e.g. "Free shipping over $50 · Ships within 1–2 business days") directly below the Add-to-Cart button.',
    });
  }
  if (!hasReturnsReassurance && !hasGuaranteeSignal) {
    findings.push({
      severity: 'medium',
      ruleId: 'PDP_MISSING_RETURNS_GUARANTEE',
      impact: 'high',
      line: primaryCtaLine,
      message: 'No returns policy or money-back guarantee trust signal detected on the PDP.',
      fix: 'Include clear risk-reversal reassurance (e.g. "30-day hassle-free returns" or "Money-back guarantee") beside the CTA.',
    });
  }

  // 9. Mobile <meta name="viewport">
  let hasViewportMeta = false;
  let viewportLine = 1;
  let viewportBlocksZoom = false;
  for (const tag of doc.tags) {
    if (tag.isClosing || tag.name !== 'meta') continue;
    if (safeDictGet(tag.attrs, 'name', '').trim().toLowerCase() === 'viewport') {
      const content = safeDictGet(tag.attrs, 'content', '').toLowerCase();
      viewportLine = tag.line;
      if (content.includes('width=device-width')) {
        hasViewportMeta = true;
      }
      if (/user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0)?\b/.test(content)) {
        viewportBlocksZoom = true;
      }
    }
  }

  if (!hasViewportMeta) {
    findings.push({
      severity: 'high',
      ruleId: 'PDP_MISSING_VIEWPORT_META',
      impact: 'high',
      line: 1,
      message: 'Missing mobile <meta name="viewport" content="width=device-width, initial-scale=1"> tag.',
      fix: 'Add <meta name="viewport" content="width=device-width, initial-scale=1"> inside <head> for mobile responsiveness.',
    });
  } else if (viewportBlocksZoom) {
    findings.push({
      severity: 'low',
      ruleId: 'PDP_VIEWPORT_BLOCKS_ZOOM',
      impact: 'low',
      line: viewportLine,
      message: 'Viewport meta disables pinch-to-zoom (user-scalable=no or maximum-scale=1), hurting mobile product inspection & accessibility.',
      fix: 'Allow shoppers to zoom product photos by using content="width=device-width, initial-scale=1".',
    });
  }

  // Deterministic score calculation
  const penaltyByRule = {
    PDP_MISSING_VISIBLE_PRICE: 20,
    PDP_MISSING_PRIMARY_CTA: 22,
    PDP_MISSING_H1: 10,
    PDP_MULTIPLE_H1: 5,
    PDP_EMPTY_H1: 6,
    PDP_WEAK_CTA_CLARITY: 7,
    PDP_CTA_ACCESSIBILITY: 6,
    PDP_NO_STICKY_CTA: 3,
    PDP_INVALID_JSON_LD: 12,
    PDP_MISSING_PRODUCT_SCHEMA: 12,
    PDP_INCOMPLETE_PRODUCT_SCHEMA: 5,
    PDP_INCOMPLETE_OFFER_SCHEMA: 7,
    PDP_CURRENCY_MISMATCH: 6,
    PDP_MISSING_RATING_SCHEMA: 3,
    PDP_MISSING_SOCIAL_PROOF: 12,
    PDP_MISSING_PRODUCT_IMAGES: 14,
    PDP_LOW_IMAGE_ALT_COVERAGE: 8,
    PDP_MISSING_SHIPPING_REASSURANCE: 7,
    PDP_MISSING_RETURNS_GUARANTEE: 7,
    PDP_MISSING_VIEWPORT_META: 10,
    PDP_VIEWPORT_BLOCKS_ZOOM: 2,
    PDP_COMPARE_PRICE_SAVINGS_CLARITY: 2,
  };

  let totalPenalty = 0;
  for (const f of findings) {
    if (f.ruleId === 'PDP_LOW_IMAGE_ALT_COVERAGE') {
      totalPenalty += f.severity === 'high' ? 10 : f.severity === 'medium' ? 6 : 3;
    } else {
      totalPenalty += penaltyByRule[f.ruleId] ?? 5;
    }
  }

  const score = clampScore(100 - totalPenalty);
  const grade = scoreToGrade(score);
  const sortedFindings = sortFindings(findings);

  const signals = {
    h1Count,
    h1Text: primaryH1Text,
    hasVisiblePrice,
    hasCompareAtPrice,
    hasSavingsClarity,
    hasPrimaryCta,
    primaryCtaText,
    hasCartAddForm,
    hasAccessibleCta,
    hasStickyCta,
    hasSocialProof,
    hasViewportMeta,
    imageCount,
    imagesWithAlt,
    altCoveragePct,
    hasShippingReassurance,
    hasReturnsReassurance,
    hasGuaranteeSignal,
  };

  const schemaSummary = {
    jsonLdBlockCount: jsonLdScripts.length,
    validBlockCount,
    invalidBlockCount,
    hasProduct,
    hasOffer,
    hasCompleteOffer,
    hasAggregateRating,
    currencies: [...detectedCurrencies].sort(),
    errors: schemaErrors,
  };

  const structured = {
    targetPlatform,
    ...(currency ? { currency } : {}),
    score,
    grade,
    signals,
    schemaSummary,
    findings: sortedFindings,
  };

  const topFindingsText =
    sortedFindings.length === 0
      ? 'All core PDP CRO and trust checks passed.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `PDP CRO & Trust Audit [${targetPlatform}]: Score ${score}/100 (Grade ${grade})`,
    `Signals: H1=${h1Count}, Price=${hasVisiblePrice}, PrimaryCTA=${hasPrimaryCta} ("${primaryCtaText || 'none'}"), SocialProof=${hasSocialProof}, AltCoverage=${altCoveragePct}%, Viewport=${hasViewportMeta}, ProductSchema=${hasProduct} (Offer=${hasCompleteOffer}, Rating=${hasAggregateRating}).`,
    `Findings (${sortedFindings.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

/**
 * Tool 1: audit_shopify_liquid
 * Static performance, CLS, security, and syntax analyzer for Shopify Liquid templates/sections.
 * 100% offline, deterministic, O(n) scanning, zero network calls.
 */

import {
  DomainError,
  assertTextInput,
  clampScore,
  offsetToLine,
  safeDictGet,
  safeDictHas,
  scanHtmlDocument,
  scanLiquidTokens,
  scoreToGrade,
  sortFindings,
} from '../lib/common.mjs';

export const SUPPORTED_TEMPLATE_TYPES = ['product', 'collection', 'theme', 'section', 'snippet'];

const LIQUID_BLOCK_PAIRS = Object.freeze({
  if: 'endif',
  unless: 'endunless',
  for: 'endfor',
  case: 'endcase',
  capture: 'endcapture',
  form: 'endform',
  paginate: 'endpaginate',
  tablerow: 'endtablerow',
  schema: 'endschema',
  stylesheet: 'endstylesheet',
  style: 'endstyle',
  javascript: 'endjavascript',
  comment: 'endcomment',
  raw: 'endraw',
});

const LIQUID_CLOSERS_TO_OPENERS = Object.freeze(
  Object.fromEntries(Object.entries(LIQUID_BLOCK_PAIRS).map(([open, close]) => [close, open])),
);

const NON_BLOCKING_SCRIPT_TYPES = new Set([
  'application/ld+json',
  'application/json',
  'importmap',
  'module',
  'speculationrules',
  'text/template',
  'text/x-template',
]);

const DATA_SCRIPT_TYPES = new Set([
  'application/ld+json',
  'application/json',
  'importmap',
  'speculationrules',
  'text/template',
  'text/x-template',
]);

const DEPRECATED_IMG_URL_RE = /\|\s*(img_url|product_img_url|collection_img_url|article_img_url|asset_img_url|file_img_url)\b/i;
const ESCAPING_FILTER_RE = /\|\s*(?:escape|escape_once|h|strip_html|json|url_encode|handle|handleize)\b/i;
const REQUEST_REFLECTION_RE = /\b(?:request\.[a-z_][a-z0-9_]*|search\.terms|cart\.attributes(?:\.[a-z0-9_]+|\[[^\]]+\])?|query_string|url_params?|search_query)\b/i;
const COLLECTION_PRODUCT_ITER_RE = /\b(?:collections|all_products|products)\b|\.products\b/i;
const HERO_HINT_RE = /\b(?:hero|lcp|banner|above[-_]?fold|logo|preload|featured[-_]?media)\b/i;
const INSECURE_HTTP_URL_RE = /^http:\/\/(?!www\.w3\.org\/|schema\.org(?:\/|$)|localhost\b|127\.0\.0\.1\b)/i;
const CSS_INSECURE_HTTP_RE = /url\(\s*['"]?(http:\/\/[^'")\s]+)/gi;

function isUnminifiedInlineAsset(body) {
  const bytes = Buffer.byteLength(body, 'utf8');
  if (bytes >= 1024) return { flagged: true, severity: bytes >= 4096 ? 'high' : 'medium', bytes };
  if (bytes < 400) return { flagged: false, severity: 'low', bytes };

  const lines = body.split(/\r?\n/);
  if (lines.length < 10) return { flagged: false, severity: 'low', bytes };

  let whitespaceChars = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) whitespaceChars++;
  }
  const whitespaceRatio = whitespaceChars / body.length;
  const hasBlockComments = body.includes('/*') || body.includes('//');
  if (whitespaceRatio >= 0.22 || hasBlockComments) {
    return { flagged: true, severity: 'medium', bytes };
  }
  return { flagged: false, severity: 'low', bytes };
}

function isOffsetInsideSpans(offset, spans) {
  for (const span of spans) {
    if (offset >= span.start && offset <= span.end) return true;
  }
  return false;
}

export function auditShopifyLiquid(args = {}) {
  const { text: liquid, byteSize } = assertTextInput(args.liquid, 'liquid', { required: true });

  let templateType = 'section';
  if (args.templateType !== undefined && args.templateType !== null && args.templateType !== '') {
    if (typeof args.templateType !== 'string' || !SUPPORTED_TEMPLATE_TYPES.includes(args.templateType)) {
      throw new DomainError(
        'INVALID_TEMPLATE_TYPE',
        `templateType must be one of: ${SUPPORTED_TEMPLATE_TYPES.join(', ')}.`,
      );
    }
    templateType = args.templateType;
  }

  let fileName;
  if (args.fileName !== undefined && args.fileName !== null && args.fileName !== '') {
    if (typeof args.fileName !== 'string' || args.fileName.length > 512) {
      throw new DomainError('INVALID_INPUT', 'fileName must be a string up to 512 characters.');
    }
    fileName = args.fileName.trim();
  }

  const findings = [];
  const htmlDoc = scanHtmlDocument(liquid, { respectLiquid: true });
  const liquidScan = scanLiquidTokens(liquid);

  // 1. Liquid syntax, tag balance, nested {% for %} loops, deprecated img_url, and unescaped request reflection
  const blockStack = [];
  const forStack = [];
  const forLoopSpans = [];
  let forLoopCount = 0;
  let nestedLoopCount = 0;
  let deprecatedImgUrlCount = 0;
  let unclosedTagCount = 0;
  let unescapedReflectionCount = 0;

  for (const derr of liquidScan.delimiterErrors) {
    unclosedTagCount++;
    findings.push({
      severity: 'critical',
      ruleId: 'LIQUID_DELIMITER_ERROR',
      line: derr.line,
      message: derr.message,
      fix: 'Balance every "{{ ... }}" output delimiter and "{% ... %}" tag delimiter so Shopify Liquid compiles cleanly.',
    });
  }

  for (const tok of liquidScan.tokens) {
    // Check deprecated img_url filter in outputs or assign/echo tags
    if (tok.kind === 'output' || (tok.kind === 'tag' && (tok.name === 'assign' || tok.name === 'echo'))) {
      const depMatch = tok.content.match(DEPRECATED_IMG_URL_RE);
      if (depMatch) {
        deprecatedImgUrlCount++;
        findings.push({
          severity: 'medium',
          ruleId: 'LIQUID_DEPRECATED_IMG_URL',
          line: tok.line,
          message: `Deprecated Shopify filter "| ${depMatch[1]}" found in Liquid expression.`,
          fix: 'Replace "| img_url" with the modern "| image_url: width: 800 | image_tag" filter for responsive srcset and automatic width/height.',
        });
      }
    }

    // Check raw unescaped {{ request... }} / query reflection hints
    if (tok.kind === 'output' || (tok.kind === 'tag' && tok.name === 'echo')) {
      const refMatch = tok.content.match(REQUEST_REFLECTION_RE);
      if (refMatch && !ESCAPING_FILTER_RE.test(tok.content)) {
        unescapedReflectionCount++;
        findings.push({
          severity: 'high',
          ruleId: 'LIQUID_UNESCAPED_REQUEST_REFLECTION',
          line: tok.line,
          message: `Unescaped reflection of "${refMatch[0]}" in Liquid output increases XSS / HTML injection risk.`,
          fix: 'Apply "| escape" (or "| json" inside <script> blocks) before rendering request paths, search terms, or URL query parameters.',
        });
      }
    }

    if (tok.kind !== 'tag') continue;

    // Block opening tags
    if (Object.prototype.hasOwnProperty.call(LIQUID_BLOCK_PAIRS, tok.name)) {
      // comment and raw are handled by tokenizer; skip double-stacking them
      if (tok.name !== 'comment' && tok.name !== 'raw') {
        blockStack.push({ name: tok.name, line: tok.line, startOffset: tok.startOffset });
      }

      if (tok.name === 'for') {
        forLoopCount++;
        const inMatch = tok.content.match(/^for\s+[a-zA-Z0-9_]+\s+in\s+([^\s]+)/i);
        const iterable = inMatch ? inMatch[1] : tok.content;
        const entry = { iterable, line: tok.line, startOffset: tok.startOffset };
        forStack.push(entry);

        if (forStack.length >= 2) {
          nestedLoopCount++;
          const outer = forStack[forStack.length - 2];
          const isCollectionProductNPlusOne =
            COLLECTION_PRODUCT_ITER_RE.test(outer.iterable) ||
            COLLECTION_PRODUCT_ITER_RE.test(entry.iterable);

          if (isCollectionProductNPlusOne) {
            findings.push({
              severity: 'critical',
              ruleId: 'LIQUID_NESTED_COLLECTION_PRODUCT_LOOP',
              line: tok.line,
              message: `Nested N+1 Liquid {% for %} loop ("${entry.iterable}" inside "${outer.iterable}" opened on line ${outer.line}) severely degrades TTFB on large catalogs.`,
              fix: 'Eliminate nested collections/products loops by using metafields, explicit "limit:" caps, section blocks, or pre-filtered handles.',
            });
          } else {
            findings.push({
              severity: 'medium',
              ruleId: 'LIQUID_NESTED_FOR_LOOP',
              line: tok.line,
              message: `Nested {% for %} loop depth ${forStack.length} ("${entry.iterable}" inside "${outer.iterable}").`,
              fix: 'Flatten nested Liquid loops or bound iteration with "limit:" to keep server-side Liquid render time predictable.',
            });
          }
        }
      }
      continue;
    }

    // Block closing tags
    if (Object.prototype.hasOwnProperty.call(LIQUID_CLOSERS_TO_OPENERS, tok.name)) {
      const expectedOpener = LIQUID_CLOSERS_TO_OPENERS[tok.name];
      if (expectedOpener === 'comment' || expectedOpener === 'raw') {
        continue;
      }

      if (tok.name === 'endfor' && forStack.length > 0) {
        const openedFor = forStack.pop();
        forLoopSpans.push({ start: openedFor.startOffset, end: tok.endOffset });
      }

      if (blockStack.length === 0) {
        unclosedTagCount++;
        findings.push({
          severity: 'high',
          ruleId: 'LIQUID_ORPHAN_CLOSING_TAG',
          line: tok.line,
          message: `Unexpected "{% ${tok.name} %}" with no matching opening "{% ${expectedOpener} %}".`,
          fix: `Remove the stray "{% ${tok.name} %}" or restore its missing "{% ${expectedOpener} %}" opening tag.`,
        });
      } else if (blockStack[blockStack.length - 1].name === expectedOpener) {
        blockStack.pop();
      } else {
        // Search stack for matching opener to avoid cascading false errors
        let matchIdx = -1;
        for (let s = blockStack.length - 1; s >= 0; s--) {
          if (blockStack[s].name === expectedOpener) {
            matchIdx = s;
            break;
          }
        }
        if (matchIdx !== -1) {
          while (blockStack.length - 1 > matchIdx) {
            const unclosed = blockStack.pop();
            unclosedTagCount++;
            findings.push({
              severity: 'critical',
              ruleId: 'LIQUID_UNCLOSED_TAG',
              line: unclosed.line,
              message: `Unclosed Liquid "{% ${unclosed.name} %}" tag opened on line ${unclosed.line} before "{% ${tok.name} %}" on line ${tok.line}.`,
              fix: `Add the missing "{% ${LIQUID_BLOCK_PAIRS[unclosed.name]} %}" closing tag before line ${tok.line}.`,
            });
          }
          blockStack.pop();
        } else {
          unclosedTagCount++;
          findings.push({
            severity: 'critical',
            ruleId: 'LIQUID_MISMATCHED_TAG',
            line: tok.line,
            message: `Mismatched closing tag "{% ${tok.name} %}" — currently inside "{% ${blockStack[blockStack.length - 1].name} %}" opened on line ${blockStack[blockStack.length - 1].line}.`,
            fix: `Close "{% ${blockStack[blockStack.length - 1].name} %}" with "{% ${LIQUID_BLOCK_PAIRS[blockStack[blockStack.length - 1].name]} %}" or fix the typo in "{% ${tok.name} %}".`,
          });
        }
      }
    }
  }

  // Remaining unclosed blocks at EOF
  for (const unclosed of blockStack) {
    unclosedTagCount++;
    findings.push({
      severity: 'critical',
      ruleId: 'LIQUID_UNCLOSED_TAG',
      line: unclosed.line,
      message: `Unclosed Liquid "{% ${unclosed.name} %}" tag opened on line ${unclosed.line} is never closed.`,
      fix: `Add "{% ${LIQUID_BLOCK_PAIRS[unclosed.name]} %}" to close the block.`,
    });
  }

  // Also close any unclosed for loop spans to EOF so image checks know they are in loops
  for (const openFor of forStack) {
    forLoopSpans.push({ start: openFor.startOffset, end: liquid.length });
  }

  // 2. Scripts: render-blocking check + inline script bloat + unescaped Liquid in JS
  let scriptCount = 0;
  let renderBlockingScriptCount = 0;
  let inlineAssetBytes = 0;
  let inlineStyleCount = 0;
  let insecureHttpAssetCount = 0;

  for (const script of htmlDoc.scripts) {
    scriptCount++;
    const typeAttr = (safeDictGet(script.attrs, 'type', '') || '').trim().toLowerCase();
    const hasSrc = safeDictHas(script.attrs, 'src') && safeDictGet(script.attrs, 'src', '').trim().length > 0;
    const hasDefer = safeDictHas(script.attrs, 'defer');
    const hasAsync = safeDictHas(script.attrs, 'async');

    if (hasSrc) {
      if (!hasDefer && !hasAsync && !NON_BLOCKING_SCRIPT_TYPES.has(typeAttr)) {
        renderBlockingScriptCount++;
        findings.push({
          severity: 'high',
          ruleId: 'LIQUID_RENDER_BLOCKING_SCRIPT',
          line: script.line,
          message: `Render-blocking <script src="${safeDictGet(script.attrs, 'src', '').slice(0, 80)}"> lacks "defer" or "async".`,
          fix: 'Add the "defer" (preferred for theme scripts) or "async" attribute to avoid blocking First Contentful Paint.',
        });
      }
    } else if (!DATA_SCRIPT_TYPES.has(typeAttr)) {
      const bloat = isUnminifiedInlineAsset(script.body);
      inlineAssetBytes += bloat.bytes;
      if (bloat.flagged) {
        findings.push({
          severity: bloat.severity,
          ruleId: 'LIQUID_INLINE_ASSET_BLOAT',
          line: script.line,
          message: `Large unminified inline <script> block (${bloat.bytes} bytes) bloats HTML payload and bypasses browser asset caching.`,
          fix: 'Move inline JavaScript into a minified theme asset loaded with "{{ \'file.js\' | asset_url }}" and "defer".',
        });
      }
    }
  }

  // 3. Inline <style> bloat + CSS http:// url() checks
  for (const style of htmlDoc.styles) {
    inlineStyleCount++;
    const bloat = isUnminifiedInlineAsset(style.body);
    inlineAssetBytes += bloat.bytes;
    if (bloat.flagged) {
      findings.push({
        severity: bloat.severity,
        ruleId: 'LIQUID_INLINE_ASSET_BLOAT',
        line: style.line,
        message: `Large unminified inline <style> block (${bloat.bytes} bytes) increases render-blocking CSS parse time.`,
        fix: 'Extract non-critical styles into a minified stylesheet loaded via "{{ \'section.css\' | asset_url | stylesheet_tag }}".',
      });
    }

    CSS_INSECURE_HTTP_RE.lastIndex = 0;
    let cssMatch;
    while ((cssMatch = CSS_INSECURE_HTTP_RE.exec(style.body)) !== null) {
      if (INSECURE_HTTP_URL_RE.test(cssMatch[1])) {
        insecureHttpAssetCount++;
        const absOffset = style.startOffset + cssMatch.index;
        findings.push({
          severity: 'high',
          ruleId: 'LIQUID_INSECURE_HTTP_ASSET',
          line: offsetToLine(htmlDoc.lineOffsets, absOffset),
          message: `Hardcoded insecure HTTP asset URL inside <style>: "${cssMatch[1].slice(0, 90)}".`,
          fix: 'Upgrade the asset URL to HTTPS or host it in Shopify Files / theme assets using "asset_url".',
        });
      }
    }
  }

  // 4. Image checks (CLS dimensions + lazy loading) & hardcoded external http:// assets across all tags
  let imageCount = 0;
  let imagesMissingDimensions = 0;
  let imagesMissingLazyLoading = 0;

  for (const tag of htmlDoc.tags) {
    if (tag.isClosing) continue;

    // Hardcoded external HTTP assets on tags
    for (const attrName of ['src', 'href', 'poster', 'data-src']) {
      if (!safeDictHas(tag.attrs, attrName)) continue;
      const val = safeDictGet(tag.attrs, attrName, '').trim();
      if (INSECURE_HTTP_URL_RE.test(val)) {
        // Only treat <a href> as asset if pointing to static asset; flag src/poster/data-src/link href always
        const isAssetTag =
          tag.name === 'img' ||
          tag.name === 'script' ||
          tag.name === 'link' ||
          tag.name === 'source' ||
          tag.name === 'video' ||
          tag.name === 'audio' ||
          tag.name === 'iframe' ||
          attrName !== 'href';
        if (isAssetTag) {
          insecureHttpAssetCount++;
          findings.push({
            severity: 'high',
            ruleId: 'LIQUID_INSECURE_HTTP_ASSET',
            line: tag.line,
            message: `Hardcoded insecure HTTP asset on <${tag.name} ${attrName}="${val.slice(0, 80)}"> causes mixed-content blocking.`,
            fix: 'Switch the URL to "https://" or serve via Shopify CDN using "asset_url" / "file_url".',
          });
        }
      }
    }

    if (tag.name === 'img') {
      const imgIdx = imageCount++;
      const widthVal = safeDictGet(tag.attrs, 'width', '').trim();
      const heightVal = safeDictGet(tag.attrs, 'height', '').trim();
      const loadingVal = safeDictGet(tag.attrs, 'loading', '').trim().toLowerCase();
      const fetchPriority = safeDictGet(tag.attrs, 'fetchpriority', '').trim().toLowerCase();
      const combinedHints = `${safeDictGet(tag.attrs, 'class', '')} ${safeDictGet(tag.attrs, 'id', '')} ${safeDictGet(tag.attrs, 'alt', '')} ${safeDictGet(tag.attrs, 'src', '')}`;

      if (!widthVal || !heightVal) {
        imagesMissingDimensions++;
        const missing = !widthVal && !heightVal ? 'width and height' : !widthVal ? 'width' : 'height';
        findings.push({
          severity: 'high',
          ruleId: 'LIQUID_IMG_MISSING_DIMENSIONS',
          line: tag.line,
          message: `<img> tag is missing explicit ${missing} attribute(s), creating Cumulative Layout Shift (CLS) risk.`,
          fix: 'Add explicit numeric or Liquid "width" and "height" attributes (or render via "{{ image | image_url: width: 800 | image_tag }}").',
        });
      }

      const inForLoop = isOffsetInsideSpans(tag.startOffset, forLoopSpans);
      const isHero =
        fetchPriority === 'high' ||
        loadingVal === 'eager' ||
        HERO_HINT_RE.test(combinedHints) ||
        (imgIdx === 0 && !inForLoop && templateType !== 'collection');

      if (!isHero && loadingVal !== 'lazy') {
        imagesMissingLazyLoading++;
        findings.push({
          severity: 'medium',
          ruleId: 'LIQUID_IMG_MISSING_LAZY_LOADING',
          line: tag.line,
          message: 'Non-hero <img> tag is missing loading="lazy", wasting initial bandwidth and delaying LCP.',
          fix: 'Add loading="lazy" (and decoding="async") to below-the-fold and looped card images.',
        });
      } else if (isHero && loadingVal === 'lazy' && !inForLoop) {
        findings.push({
          severity: 'low',
          ruleId: 'LIQUID_HERO_IMG_LAZY_LCP',
          line: tag.line,
          message: 'Hero/above-the-fold <img> uses loading="lazy", which delays Largest Contentful Paint (LCP).',
          fix: 'Remove loading="lazy" on the primary hero image and add fetchpriority="high".',
        });
      }
    }
  }

  // Deterministic bounded scoring (deduct per finding with per-rule caps)
  const penaltyBySeverity = { critical: 20, high: 12, medium: 7, low: 3, info: 0 };
  const capByRule = {
    LIQUID_RENDER_BLOCKING_SCRIPT: 24,
    LIQUID_DEPRECATED_IMG_URL: 18,
    LIQUID_IMG_MISSING_DIMENSIONS: 24,
    LIQUID_IMG_MISSING_LAZY_LOADING: 18,
    LIQUID_NESTED_COLLECTION_PRODUCT_LOOP: 30,
    LIQUID_NESTED_FOR_LOOP: 14,
    LIQUID_INLINE_ASSET_BLOAT: 18,
    LIQUID_INSECURE_HTTP_ASSET: 24,
    LIQUID_UNESCAPED_REQUEST_REFLECTION: 24,
    LIQUID_UNCLOSED_TAG: 30,
    LIQUID_MISMATCHED_TAG: 25,
    LIQUID_ORPHAN_CLOSING_TAG: 15,
    LIQUID_DELIMITER_ERROR: 25,
    LIQUID_HERO_IMG_LAZY_LCP: 6,
  };

  const ruleTotals = Object.create(null);
  let totalPenalty = 0;
  for (const f of findings) {
    const base = penaltyBySeverity[f.severity] ?? 5;
    const cap = capByRule[f.ruleId] ?? 20;
    const prev = ruleTotals[f.ruleId] ?? 0;
    const add = Math.max(0, Math.min(base, cap - prev));
    ruleTotals[f.ruleId] = prev + add;
    totalPenalty += add;
  }

  const score = clampScore(100 - totalPenalty);
  const grade = scoreToGrade(score);
  const sortedFindings = sortFindings(findings);

  const metrics = {
    lineCount: htmlDoc.lineCount,
    byteSize,
    scriptCount,
    renderBlockingScriptCount,
    inlineStyleCount,
    inlineAssetBytes,
    imageCount,
    imagesMissingDimensions,
    imagesMissingLazyLoading,
    deprecatedImgUrlCount,
    forLoopCount,
    nestedLoopCount,
    insecureHttpAssetCount,
    unescapedReflectionCount,
    unclosedTagCount,
  };

  const structured = {
    templateType,
    ...(fileName ? { fileName } : {}),
    score,
    grade,
    metrics,
    findings: sortedFindings,
  };

  const topFindingsText =
    sortedFindings.length === 0
      ? 'No issues detected.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] L${f.line} ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `Shopify Liquid Audit${fileName ? ` (${fileName})` : ''} [${templateType}]: Score ${score}/100 (Grade ${grade})`,
    `Metrics: ${metrics.lineCount} lines, ${metrics.byteSize} bytes, ${metrics.scriptCount} scripts (${metrics.renderBlockingScriptCount} render-blocking), ${metrics.imageCount} images (${metrics.imagesMissingDimensions} missing dimensions, ${metrics.imagesMissingLazyLoading} missing lazy), ${metrics.nestedLoopCount} nested loops, ${metrics.unclosedTagCount} unclosed tags.`,
    `Findings (${sortedFindings.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

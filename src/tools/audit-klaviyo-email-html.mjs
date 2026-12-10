/**
 * Tool 3: audit_klaviyo_email_html
 * Static deliverability, Gmail 102 KB clipping, dark-mode, compliance, and merge-tag auditor
 * for Klaviyo and Shopify marketing emails. 100% offline, deterministic, zero network calls.
 */

import {
  assertTextInput,
  clampScore,
  roundTo,
  safeDictGet,
  safeDictHas,
  scanHtmlDocument,
  scanLiquidTokens,
  scoreToGrade,
  sortFindings,
} from '../lib/common.mjs';

export const GMAIL_CLIP_THRESHOLD_BYTES = 104_448; // 102 * 1024 bytes (102 KB)
export const GMAIL_WARN_THRESHOLD_BYTES = 92_160; // 90 * 1024 bytes (90 KB)

const EMAIL_BLOCK_PAIRS = Object.freeze({
  if: 'endif',
  for: 'endfor',
  unless: 'endunless',
  with: 'endwith',
  block: 'endblock',
  case: 'endcase',
});

const EMAIL_CLOSERS_TO_OPENERS = Object.freeze(
  Object.fromEntries(Object.entries(EMAIL_BLOCK_PAIRS).map(([o, c]) => [c, o])),
);

const UNSUBSCRIBE_TOKEN_RE = /\b(?:unsubscribe|unsubscribe_url|unsubscribe_link|manage_preferences|manage_preferences_url|web_view|opt_out|email_preferences)\b/i;
const INSECURE_HTTP_RE = /^http:\/\/(?!www\.w3\.org\/|schemas\.microsoft\.com\/|ns\.adobe\.com\/)/i;
const UNSUPPORTED_EMAIL_TAGS = new Set(['script', 'form', 'iframe', 'video', 'object', 'embed', 'audio']);
const SPAM_PHRASES = [
  '100% free',
  'act now',
  'free money',
  'guaranteed winner',
  'risk-free',
  'risk free',
  'earn cash',
  'click here',
  'no obligation',
  'wire transfer',
  'buy direct',
  'double your income',
  'congratulations you won',
  'urgent action required',
  'winner selected',
  'make money fast',
];

function checkSpamAndStyle(text, fieldLabel) {
  const issues = [];
  const lower = text.toLowerCase();
  const matchedPhrases = SPAM_PHRASES.filter((phrase) => lower.includes(phrase));
  if (matchedPhrases.length > 0) {
    issues.push({
      severity: 'medium',
      ruleId: 'EMAIL_SPAM_TRIGGER_WORDS',
      message: `${fieldLabel} contains spam-filter trigger phrase(s): ${matchedPhrases.map((p) => `"${p}"`).join(', ')}.`,
      fix: `Rewrite ${fieldLabel.toLowerCase()} using clear product/benefit phrasing rather than promotional spam triggers.`,
    });
  }

  const letters = text.replace(/[^a-zA-Z]/g, '');
  const upperLetters = text.replace(/[^A-Z]/g, '');
  const isAllCaps = letters.length >= 10 && upperLetters.length / letters.length >= 0.7;
  const hasExcessivePunct = /[!?]{3,}|\${2,}/.test(text);
  if (isAllCaps || hasExcessivePunct) {
    issues.push({
      severity: 'medium',
      ruleId: 'EMAIL_SUBJECT_SHOUTING',
      message: `${fieldLabel} uses excessive ALL-CAPS or repeated punctuation ("!!!" / "$$$"), hurting inbox placement.`,
      fix: `Use sentence or title case with at most a single exclamation mark in ${fieldLabel.toLowerCase()}.`,
    });
  }

  return issues;
}

export function auditKlaviyoEmailHtml(args = {}) {
  const { text: html, byteSize } = assertTextInput(args.html, 'html', { required: true });
  const subjectCheck = assertTextInput(args.subjectLine, 'subjectLine', { required: false, maxBytes: 4096 });
  const previewCheck = assertTextInput(args.previewText, 'previewText', { required: false, maxBytes: 8192 });

  const doc = scanHtmlDocument(html);
  const liquidScan = scanLiquidTokens(html);
  const findings = [];

  // 1. Exact UTF-8 byte size vs Gmail 102 KB (104,448 bytes) clipping threshold
  let gmailClipRisk = 'safe';
  if (byteSize > GMAIL_CLIP_THRESHOLD_BYTES) {
    gmailClipRisk = 'clipped';
    const overBy = byteSize - GMAIL_CLIP_THRESHOLD_BYTES;
    findings.push({
      severity: 'critical',
      ruleId: 'EMAIL_GMAIL_CLIPPED',
      line: 1,
      message: `Email HTML is ${byteSize} UTF-8 bytes (${roundTo(byteSize / 1024, 2)} KB), exceeding Gmail's 102 KB (${GMAIL_CLIP_THRESHOLD_BYTES} bytes) clipping limit by ${overBy} bytes.`,
      fix: 'Minify HTML/CSS, remove redundant table wrapper markup and unused MSO styles, or split long sections to stay safely below 90 KB.',
    });
  } else if (byteSize >= GMAIL_WARN_THRESHOLD_BYTES) {
    gmailClipRisk = 'warning';
    const headroom = GMAIL_CLIP_THRESHOLD_BYTES - byteSize;
    findings.push({
      severity: 'high',
      ruleId: 'EMAIL_GMAIL_CLIP_WARNING',
      line: 1,
      message: `Email HTML is ${byteSize} UTF-8 bytes (${roundTo(byteSize / 1024, 2)} KB), leaving only ${headroom} bytes before Gmail clips at 102 KB (merge-tag expansion or tracking links may push it over).`,
      fix: 'Trim redundant inline styles and whitespace to keep rendered HTML under 90 KB (92,160 bytes) after Klaviyo merge-tag and click-tracking expansion.',
    });
  }

  // 2. Dark-mode readiness (color-scheme meta + prefers-color-scheme: dark media query)
  let hasDarkModeMeta = false;
  let hasDarkModeMediaQuery = false;

  for (const tag of doc.tags) {
    if (tag.isClosing || tag.name !== 'meta') continue;
    const name = safeDictGet(tag.attrs, 'name', '').trim().toLowerCase();
    const content = safeDictGet(tag.attrs, 'content', '').trim().toLowerCase();
    if ((name === 'color-scheme' || name === 'supported-color-schemes') && content.includes('dark')) {
      hasDarkModeMeta = true;
    }
  }
  for (const st of doc.styles) {
    if (/prefers-color-scheme\s*:\s*dark/i.test(st.body)) {
      hasDarkModeMediaQuery = true;
    }
  }

  if (!hasDarkModeMeta && !hasDarkModeMediaQuery) {
    findings.push({
      severity: 'medium',
      ruleId: 'EMAIL_NO_DARK_MODE_SUPPORT',
      line: 1,
      message: 'Email lacks both <meta name="color-scheme" content="light dark"> and @media (prefers-color-scheme: dark) CSS rules.',
      fix: 'Add <meta name="color-scheme" content="light dark">, <meta name="supported-color-schemes" content="light dark">, and explicit dark-mode CSS overrides for brand surfaces and logos.',
    });
  } else if (!hasDarkModeMeta || !hasDarkModeMediaQuery) {
    findings.push({
      severity: 'low',
      ruleId: 'EMAIL_PARTIAL_DARK_MODE_SUPPORT',
      line: 1,
      message: !hasDarkModeMeta
        ? 'Dark-mode CSS media query found, but <meta name="color-scheme" content="light dark"> is missing.'
        : '<meta name="color-scheme"> found, but no @media (prefers-color-scheme: dark) styles are defined.',
      fix: 'Pair <meta name="color-scheme" content="light dark"> with @media (prefers-color-scheme: dark) rules so Apple Mail, iOS, and Outlook render cleanly.',
    });
  }

  // 3. Text-to-image ratio, missing image alt tags, insecure http:// links, unsupported tags
  let imageCount = 0;
  let contentImageCount = 0;
  let imagesMissingAlt = 0;
  let insecureHttpCount = 0;
  let unsupportedTagCount = 0;

  for (const tag of doc.tags) {
    if (tag.isClosing) continue;

    // Unsupported email tags
    if (UNSUPPORTED_EMAIL_TAGS.has(tag.name)) {
      unsupportedTagCount++;
      const highRisk = tag.name === 'script' || tag.name === 'form' || tag.name === 'iframe';
      findings.push({
        severity: highRisk ? 'high' : 'medium',
        ruleId: 'EMAIL_UNSUPPORTED_TAG',
        line: tag.line,
        message: `Unsupported email HTML tag <${tag.name}> is stripped by major inbox clients and can trigger spam filters.`,
        fix:
          tag.name === 'video'
            ? 'Replace <video> with a static thumbnail image (or lightweight GIF) with a play-button overlay linking to your landing page.'
            : `Remove <${tag.name}> and replace interactive behavior with standard HTML links pointing to your storefront.`,
      });
    }

    // Insecure http:// links and assets
    for (const attr of ['href', 'src']) {
      if (!safeDictHas(tag.attrs, attr)) continue;
      const val = safeDictGet(tag.attrs, attr, '').trim();
      if (INSECURE_HTTP_RE.test(val)) {
        insecureHttpCount++;
        findings.push({
          severity: 'high',
          ruleId: 'EMAIL_INSECURE_HTTP_LINK',
          line: tag.line,
          message: `Insecure "http://" URL on <${tag.name} ${attr}="${val.slice(0, 80)}"> degrades trust and deliverability.`,
          fix: 'Upgrade all email links and hosted image assets to HTTPS.',
        });
      }
    }

    // Images & alt attributes
    if (tag.name === 'img') {
      imageCount++;
      const w = safeDictGet(tag.attrs, 'width', '').trim();
      const h = safeDictGet(tag.attrs, 'height', '').trim();
      const isTrackingPixel = (w === '1' && h === '1') || (w === '0' && h === '0');
      const role = safeDictGet(tag.attrs, 'role', '').trim().toLowerCase();
      if (!isTrackingPixel) {
        contentImageCount++;
        const hasAlt = safeDictHas(tag.attrs, 'alt');
        const altVal = safeDictGet(tag.attrs, 'alt', '').trim();
        if (!hasAlt || (altVal.length === 0 && role !== 'presentation' && role !== 'none')) {
          imagesMissingAlt++;
          findings.push({
            severity: 'medium',
            ruleId: 'EMAIL_IMG_MISSING_ALT',
            line: tag.line,
            message: 'Email <img> is missing descriptive alt text (blank box when images are blocked by inbox clients).',
            fix: 'Add descriptive alt text conveying the offer/CTA, or set alt="" role="presentation" for purely decorative spacers.',
          });
        }
      }
    }
  }

  // Visible text-to-image balance
  const visibleTextChars = doc.visibleText.length;
  const textToImageCharsPerImg =
    contentImageCount > 0 ? roundTo(visibleTextChars / contentImageCount, 1) : visibleTextChars;

  if (contentImageCount > 0 && (visibleTextChars < 100 || textToImageCharsPerImg < 50)) {
    const isImageOnly = visibleTextChars < 60;
    findings.push({
      severity: isImageOnly ? 'high' : 'medium',
      ruleId: 'EMAIL_LOW_TEXT_TO_IMAGE_RATIO',
      line: 1,
      message: isImageOnly
        ? `Image-only email risk: ${contentImageCount} content image(s) with only ${visibleTextChars} characters of live HTML text.`
        : `Low text-to-image ratio: ${visibleTextChars} live text characters across ${contentImageCount} content image(s) (${textToImageCharsPerImg} chars/image).`,
      fix: 'Maintain a balanced mix (~60% live HTML text / 40% imagery, >= 150–300 chars of live copy) so spam filters and image-blocked inboxes read the offer.',
    });
  }

  // 4. Klaviyo / Liquid merge tag balance + mandatory unsubscribe token
  let mergeTagErrors = 0;
  let hasUnsubscribeToken = false;
  const blockStack = [];

  for (const derr of liquidScan.delimiterErrors) {
    mergeTagErrors++;
    findings.push({
      severity: 'critical',
      ruleId: 'EMAIL_UNBALANCED_MERGE_TAGS',
      line: derr.line,
      message: derr.message,
      fix: 'Fix broken "{{ ... }}" or "{% ... %}" delimiters so Klaviyo/Shopify template compilation does not fail or leak raw syntax.',
    });
  }

  for (const tok of liquidScan.tokens) {
    if (UNSUBSCRIBE_TOKEN_RE.test(tok.content)) {
      hasUnsubscribeToken = true;
    }

    if (tok.kind !== 'tag') continue;

    if (Object.prototype.hasOwnProperty.call(EMAIL_BLOCK_PAIRS, tok.name)) {
      blockStack.push({ name: tok.name, line: tok.line });
    } else if (Object.prototype.hasOwnProperty.call(EMAIL_CLOSERS_TO_OPENERS, tok.name)) {
      const expected = EMAIL_CLOSERS_TO_OPENERS[tok.name];
      if (blockStack.length > 0 && blockStack[blockStack.length - 1].name === expected) {
        blockStack.pop();
      } else {
        mergeTagErrors++;
        findings.push({
          severity: 'critical',
          ruleId: 'EMAIL_UNBALANCED_MERGE_TAGS',
          line: tok.line,
          message: `Unmatched template closing tag "{% ${tok.name} %}" (expected closing tag for "${blockStack[blockStack.length - 1]?.name ?? 'none'}").`,
          fix: `Ensure every "{% ${expected} %}" block is properly opened and closed with "{% ${tok.name} %}".`,
        });
      }
    }
  }

  for (const unclosed of blockStack) {
    mergeTagErrors++;
    findings.push({
      severity: 'critical',
      ruleId: 'EMAIL_UNBALANCED_MERGE_TAGS',
      line: unclosed.line,
      message: `Unclosed template block "{% ${unclosed.name} %}" opened on line ${unclosed.line}.`,
      fix: `Add "{% ${EMAIL_BLOCK_PAIRS[unclosed.name]} %}" before the end of the email template.`,
    });
  }

  if (!hasUnsubscribeToken) {
    findings.push({
      severity: 'critical',
      ruleId: 'EMAIL_MISSING_UNSUBSCRIBE_TOKEN',
      line: doc.lineCount,
      message: 'Missing mandatory unsubscribe or manage-preferences token (e.g. {% unsubscribe %} or {{ unsubscribe_url }}).',
      fix: 'Include Klaviyo "{% unsubscribe %}" / "{% manage_preferences %}" or Shopify "{{ unsubscribe_url }}" in the footer for CAN-SPAM, GDPR, and Gmail/Yahoo bulk sender compliance.',
    });
  }

  // 5. Subject line & preview text checks
  const subjectText = subjectCheck.text.trim();
  const previewText = previewCheck.text.trim();

  if (subjectCheck.provided) {
    if (subjectText.length > 60) {
      findings.push({
        severity: subjectText.length > 80 ? 'medium' : 'low',
        ruleId: 'EMAIL_SUBJECT_TOO_LONG',
        line: 1,
        message: `Subject line is ${subjectText.length} characters (recommended <= 60 chars to avoid mobile inbox truncation).`,
        fix: 'Front-load the core hook within the first 35–50 characters and move secondary details into preview text.',
      });
    }
    for (const issue of checkSpamAndStyle(subjectText, 'Subject line')) {
      findings.push({ ...issue, line: 1 });
    }
  }

  if (previewCheck.provided) {
    if (previewText.length < 35 || previewText.length > 110) {
      findings.push({
        severity: 'low',
        ruleId: 'EMAIL_PREVIEW_TEXT_LENGTH',
        line: 1,
        message:
          previewText.length < 35
            ? `Preview text is short (${previewText.length} chars; recommended 40–90 chars), risking body/alt text leaking into inbox snippets.`
            : `Preview text is ${previewText.length} chars (recommended 40–90 chars) and will truncate on mobile clients.`,
        fix: 'Craft a 40–90 character preview text that complements (rather than repeats) the subject line.',
      });
    }
    for (const issue of checkSpamAndStyle(previewText, 'Preview text')) {
      findings.push({ ...issue, line: 1 });
    }
  }

  // Deterministic bounded scoring
  const penaltyBySeverity = { critical: 22, high: 12, medium: 7, low: 3, info: 0 };
  const capByRule = {
    EMAIL_GMAIL_CLIPPED: 28,
    EMAIL_GMAIL_CLIP_WARNING: 14,
    EMAIL_MISSING_UNSUBSCRIBE_TOKEN: 25,
    EMAIL_UNBALANCED_MERGE_TAGS: 26,
    EMAIL_NO_DARK_MODE_SUPPORT: 8,
    EMAIL_PARTIAL_DARK_MODE_SUPPORT: 4,
    EMAIL_LOW_TEXT_TO_IMAGE_RATIO: 12,
    EMAIL_IMG_MISSING_ALT: 14,
    EMAIL_INSECURE_HTTP_LINK: 16,
    EMAIL_UNSUPPORTED_TAG: 18,
    EMAIL_SUBJECT_TOO_LONG: 6,
    EMAIL_PREVIEW_TEXT_LENGTH: 4,
    EMAIL_SPAM_TRIGGER_WORDS: 10,
    EMAIL_SUBJECT_SHOUTING: 8,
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
    byteSize,
    kbSize: roundTo(byteSize / 1024, 2),
    percentOfClipLimit: roundTo((byteSize / GMAIL_CLIP_THRESHOLD_BYTES) * 100, 2),
    hasDarkModeMeta,
    hasDarkModeMediaQuery,
    imageCount,
    contentImageCount,
    imagesMissingAlt,
    visibleTextChars,
    textToImageCharsPerImg,
    mergeTagErrors,
    hasUnsubscribeToken,
    insecureHttpCount,
    unsupportedTagCount,
    ...(subjectCheck.provided ? { subjectLength: subjectText.length } : {}),
    ...(previewCheck.provided ? { previewTextLength: previewText.length } : {}),
  };

  const structured = {
    score,
    grade,
    gmailClipRisk,
    byteSize,
    clipThresholdBytes: GMAIL_CLIP_THRESHOLD_BYTES,
    warningThresholdBytes: GMAIL_WARN_THRESHOLD_BYTES,
    metrics,
    findings: sortedFindings,
  };

  const topFindingsText =
    sortedFindings.length === 0
      ? 'No deliverability or rendering issues detected.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `Klaviyo / Marketing Email Audit: Score ${score}/100 (Grade ${grade}) · Gmail Clip Risk: ${gmailClipRisk.toUpperCase()} (${byteSize} / ${GMAIL_CLIP_THRESHOLD_BYTES} bytes, ${metrics.kbSize} KB)`,
    `Checks: Unsubscribe=${hasUnsubscribeToken}, MergeTagErrors=${mergeTagErrors}, DarkMode=${hasDarkModeMeta && hasDarkModeMediaQuery ? 'full' : hasDarkModeMeta || hasDarkModeMediaQuery ? 'partial' : 'none'}, Images=${contentImageCount} (${imagesMissingAlt} missing alt), VisibleText=${visibleTextChars} chars, InsecureHttp=${insecureHttpCount}, UnsupportedTags=${unsupportedTagCount}.`,
    `Findings (${sortedFindings.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

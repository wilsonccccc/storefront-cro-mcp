/**
 * Tool 6: audit_utm_pii_links
 * Deterministic campaign URL / UTM taxonomy, PII leak scanner, and GA4 channel grouping predictor.
 * 100% offline, prototype-safe Object.create(null), <= 2,000 URLs / <= 2 MB, zero network calls.
 */

import {
  DomainError,
  MAX_INPUT_BYTES,
  MAX_URLS_BATCH,
  assertTextInput,
  clampScore,
  findEmailsLinear,
  safeDict,
  safeDictGet,
  safeDictHas,
  safeDictInc,
  safeDictSet,
  scoreToGrade,
  sortFindings,
} from '../lib/common.mjs';

const PII_PARAM_KEYS = new Set([
  'email',
  'e-mail',
  'e_mail',
  'user_email',
  'customer_email',
  'contact_email',
  'subscriber_email',
  'mail',
  'phone',
  'phone_number',
  'phonenumber',
  'tel',
  'telephone',
  'mobile',
  'cell',
  'sms_phone',
  'first_name',
  'firstname',
  'fname',
  'given_name',
  'last_name',
  'lastname',
  'lname',
  'family_name',
  'full_name',
  'fullname',
  'customer_name',
  'ssn',
  'social_security',
  'dob',
  'date_of_birth',
  'birth_date',
  'address',
  'street',
  'street_address',
  'postal_code',
  'zip_code',
  'password',
  'passwd',
  'pwd',
  'secret',
  'client_secret',
  'token',
  'access_token',
  'auth_token',
  'id_token',
  'refresh_token',
  'session_token',
  'api_key',
  'apikey',
  'x-api-key',
  'credit_card',
  'card_number',
  'cvv',
  'cc_num',
]);

const UTM_CORE_KEYS = ['utm_source', 'utm_medium', 'utm_campaign'];
const UTM_ALL_KEYS = new Set(['utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'utm_id']);

const PHONE_VALUE_RE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b|\+\d{10,15}\b)/;
const SSN_VALUE_RE = /\b\d{3}-\d{2}-\d{4}\b/;

const SEARCH_SOURCES = new Set([
  'google',
  'bing',
  'yahoo',
  'duckduckgo',
  'baidu',
  'yandex',
  'ecosia',
  'naver',
  'aol',
  'ask',
  'adwords',
  'google_ads',
  'googleads',
]);

const SOCIAL_SOURCES = new Set([
  'facebook',
  'fb',
  'instagram',
  'ig',
  'meta',
  'tiktok',
  'pinterest',
  'snapchat',
  'linkedin',
  'twitter',
  'x',
  'reddit',
  'youtube',
  'yt',
  'threads',
  'fb_ig',
]);

const PAID_SEARCH_MEDIUM_RE = /^(?:cpc|ppc|paid|paidsearch|paid_search|paid-search|cpv|cpa|cpm|cpp|sem)$/;
const PAID_SOCIAL_MEDIUM_RE = /^(?:cpc|ppc|paid|paidsocial|paid_social|paid-social|cpm|cpv|cpa|cpp|retargeting|prospecting|paid_ads)$/;
const ORGANIC_SOCIAL_MEDIUM_RE = /^(?:social|social-network|social-media|sm|social_network|social_media|organic_social|organic-social|bio|linkinbio|organic)$/;
const EMAIL_TOKEN_RE = /^(?:email|e-mail|e_mail|e mail|klaviyo_email)$/;

function safeDecode(str) {
  if (!str) return '';
  try {
    return decodeURIComponent(str.replace(/\+/g, ' '));
  } catch {
    return str;
  }
}

function hasEmailLinear(val) {
  return findEmailsLinear(val, 1).length > 0;
}

function redactEmail(val) {
  const found = findEmailsLinear(val, 1);
  if (found.length === 0) return '[redacted]';
  const parts = found[0].split('@');
  const local = parts[0];
  return `${local.slice(0, 1)}***@${parts[1]}`;
}

/**
 * Linear-time extractor for http(s):// URLs embedded in raw text.
 */
function extractUrlsFromText(text) {
  const out = [];
  const lower = text.toLowerCase();
  const len = text.length;
  let pos = 0;

  while (pos < len) {
    const httpIdx = lower.indexOf('http://', pos);
    const httpsIdx = lower.indexOf('https://', pos);
    let start = -1;
    if (httpIdx !== -1 && httpsIdx !== -1) {
      start = Math.min(httpIdx, httpsIdx);
    } else {
      start = httpIdx !== -1 ? httpIdx : httpsIdx;
    }
    if (start === -1) break;

    let end = start;
    while (end < len) {
      const c = text[end];
      if (
        c === ' ' ||
        c === '\t' ||
        c === '\n' ||
        c === '\r' ||
        c === '"' ||
        c === "'" ||
        c === '<' ||
        c === '>' ||
        c === '`'
      ) {
        break;
      }
      end++;
    }

    let candidate = text.slice(start, end);
    // Strip trailing sentence punctuation cleanly
    while (candidate.length > 8 && /[.,;!?)\]}]$/.test(candidate)) {
      candidate = candidate.slice(0, -1);
    }
    if (candidate.length > 8) {
      out.push(candidate);
    }
    pos = end;
  }

  return out;
}

function normalizeHostAllowlist(rawHosts) {
  if (rawHosts === undefined || rawHosts === null) return null;
  if (!Array.isArray(rawHosts)) {
    throw new DomainError('INVALID_INPUT', 'allowedHosts must be an array of hostnames.');
  }
  const normalized = new Set();
  for (const h of rawHosts) {
    if (typeof h !== 'string' || !h.trim()) continue;
    let cleaned = h.trim().toLowerCase();
    if (cleaned.startsWith('http://') || cleaned.startsWith('https://')) {
      try {
        cleaned = new URL(cleaned).hostname.toLowerCase();
      } catch {
        continue;
      }
    }
    cleaned = cleaned.replace(/\/.*$/, '').replace(/^\.+|\.+$/g, '');
    if (cleaned) normalized.add(cleaned);
  }
  return normalized.size > 0 ? normalized : null;
}

function isHostAllowed(hostname, allowlist) {
  if (!allowlist) return true;
  const h = hostname.toLowerCase();
  if (allowlist.has(h)) return true;
  for (const allowed of allowlist) {
    if (h.endsWith(`.${allowed}`)) return true;
  }
  return false;
}

function predictGa4Channel(utmSource, utmMedium) {
  const src = (utmSource || '').trim().toLowerCase();
  const med = (utmMedium || '').trim().toLowerCase();

  if (!src && !med) return 'Unassigned';

  if (EMAIL_TOKEN_RE.test(src) || EMAIL_TOKEN_RE.test(med)) {
    return 'Email';
  }
  if (src === 'sms' || med === 'sms') {
    return 'SMS';
  }
  if (med === 'affiliate' || med === 'affiliates') {
    return 'Affiliates';
  }
  if (
    med === 'paidsearch' ||
    med === 'paid_search' ||
    med === 'paid-search' ||
    (SEARCH_SOURCES.has(src) && PAID_SEARCH_MEDIUM_RE.test(med))
  ) {
    return 'Paid Search';
  }
  if (
    med === 'paidsocial' ||
    med === 'paid_social' ||
    med === 'paid-social' ||
    (SOCIAL_SOURCES.has(src) && PAID_SOCIAL_MEDIUM_RE.test(med))
  ) {
    return 'Paid Social';
  }
  if (SOCIAL_SOURCES.has(src) && ORGANIC_SOCIAL_MEDIUM_RE.test(med)) {
    return 'Organic Social';
  }
  if (med === 'referral' || med === 'app' || med === 'link') {
    return 'Referral';
  }
  return 'Unassigned';
}

function parseRawQueryPairs(rawQuery) {
  if (!rawQuery) return [];
  const trimmed = rawQuery.startsWith('?') ? rawQuery.slice(1) : rawQuery;
  if (!trimmed) return [];
  const parts = trimmed.split('&');
  const pairs = [];
  for (const part of parts) {
    if (part === '') continue;
    const eq = part.indexOf('=');
    if (eq === -1) {
      pairs.push({ rawKey: part, rawValue: '', decodedKey: safeDecode(part), decodedValue: '' });
    } else {
      const rawKey = part.slice(0, eq);
      const rawValue = part.slice(eq + 1);
      pairs.push({
        rawKey,
        rawValue,
        decodedKey: safeDecode(rawKey),
        decodedValue: safeDecode(rawValue),
      });
    }
  }
  return pairs;
}

export function auditUtmPiiLinks(args = {}) {
  const candidates = [];
  let totalInputBytes = 0;

  if (args.urls !== undefined && args.urls !== null) {
    if (!Array.isArray(args.urls)) {
      throw new DomainError('INVALID_INPUT', 'Field "urls" must be an array of URL strings.');
    }
    if (args.urls.length > MAX_URLS_BATCH) {
      throw new DomainError(
        'TOO_MANY_URLS',
        `Received ${args.urls.length} URLs, exceeding the ${MAX_URLS_BATCH} URL batch safety limit.`,
        { count: args.urls.length, maxUrls: MAX_URLS_BATCH },
      );
    }
    for (const item of args.urls) {
      if (typeof item !== 'string') {
        throw new DomainError('INVALID_INPUT', 'Every entry in "urls" must be a string.');
      }
      totalInputBytes += Buffer.byteLength(item, 'utf8');
      if (totalInputBytes > MAX_INPUT_BYTES) {
        throw new DomainError(
          'PAYLOAD_TOO_LARGE',
          `Total byte size of "urls" exceeds the ${MAX_INPUT_BYTES} byte (2 MB) safety limit.`,
          { byteSize: totalInputBytes, maxBytes: MAX_INPUT_BYTES },
        );
      }
      const trimmed = item.trim();
      if (trimmed.length > 0) {
        candidates.push(trimmed);
      }
    }
  }

  const rawTextInput = assertTextInput(args.rawText, 'rawText', { required: false });
  if (rawTextInput.provided) {
    const extracted = extractUrlsFromText(rawTextInput.text);
    for (const u of extracted) {
      candidates.push(u);
      if (candidates.length > MAX_URLS_BATCH) {
        throw new DomainError(
          'TOO_MANY_URLS',
          `Extracted URLs exceed the ${MAX_URLS_BATCH} URL batch safety limit.`,
          { maxUrls: MAX_URLS_BATCH },
        );
      }
    }
  }

  if (candidates.length === 0) {
    throw new DomainError(
      'NO_VALID_URLS',
      'No URLs found in "urls" or "rawText". Provide at least one http(s) campaign URL.',
    );
  }

  const allowedHosts = normalizeHostAllowlist(args.allowedHosts);
  const findings = [];
  const sanitizedUrls = [];
  const channelBreakdown = safeDict();

  let validUrls = 0;
  let malformedUrls = 0;
  let piiLeakCount = 0;
  let utmErrorCount = 0;
  let insecureHttpCount = 0;
  let unencodedSpaceCount = 0;
  let duplicateKeyCount = 0;
  let disallowedHostCount = 0;
  let unassignedChannelCount = 0;

  for (let idx = 0; idx < candidates.length; idx++) {
    const rawUrl = candidates[idx];
    const hasUnencodedSpaces = rawUrl.includes(' ');
    const parseCandidate = hasUnencodedSpaces ? rawUrl.replace(/ /g, '%20') : rawUrl;

    let parsed;
    try {
      parsed = new URL(parseCandidate);
    } catch {
      malformedUrls++;
      findings.push({
        severity: 'high',
        ruleId: 'URL_MALFORMED',
        urlIndex: idx,
        message: `URL #${idx + 1} "${rawUrl.slice(0, 80)}" is not a valid absolute URL.`,
        fix: 'Fix URL syntax and include an explicit "https://" scheme and valid hostname.',
      });
      continue;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      malformedUrls++;
      findings.push({
        severity: 'high',
        ruleId: 'URL_UNSUPPORTED_PROTOCOL',
        urlIndex: idx,
        message: `URL #${idx + 1} uses unsupported protocol "${parsed.protocol}".`,
        fix: 'Use "https://" campaign links only.',
      });
      continue;
    }

    validUrls++;

    if (hasUnencodedSpaces) {
      unencodedSpaceCount++;
      findings.push({
        severity: 'medium',
        ruleId: 'URL_UNENCODED_SPACE',
        urlIndex: idx,
        message: `URL #${idx + 1} contains raw unencoded whitespace, which breaks link click tracking in email and SMS clients.`,
        fix: 'Encode spaces or replace spaces inside UTM values with underscores ("_").',
      });
    }

    if (parsed.protocol === 'http:') {
      insecureHttpCount++;
      findings.push({
        severity: 'high',
        ruleId: 'URL_INSECURE_HTTP',
        urlIndex: idx,
        message: `URL #${idx + 1} (${parsed.hostname}) uses insecure "http://" instead of HTTPS.`,
        fix: 'Upgrade the destination URL to "https://" to avoid redirect parameter loss and browser security warnings.',
      });
    }

    if (!isHostAllowed(parsed.hostname, allowedHosts)) {
      disallowedHostCount++;
      findings.push({
        severity: 'medium',
        ruleId: 'URL_DISALLOWED_HOST',
        urlIndex: idx,
        message: `URL #${idx + 1} host "${parsed.hostname}" is not in allowedHosts.`,
        fix: 'Verify the campaign destination domain or update allowedHosts if this external host is intentional.',
      });
    }

    // Check URL path & hash for raw email/SSN PII leaks
    let sanitizedPath = parsed.pathname;
    const decodedPath = safeDecode(parsed.pathname);
    let urlHasPii = false;
    const strippedPiiParams = [];

    if (hasEmailLinear(decodedPath) || SSN_VALUE_RE.test(decodedPath)) {
      urlHasPii = true;
      sanitizedPath = parsed.pathname
        .split('/')
        .map((seg) => {
          const dec = safeDecode(seg);
          return hasEmailLinear(dec) || SSN_VALUE_RE.test(dec) ? '[redacted]' : seg;
        })
        .join('/');
      findings.push({
        severity: 'critical',
        ruleId: 'URL_PII_PATH_LEAK',
        urlIndex: idx,
        message: `URL #${idx + 1} leaks PII directly in the URL path (${redactEmail(decodedPath)}), violating GA4 and Meta/Google Ads Terms of Service.`,
        fix: 'Replace raw emails/identifiers in URL paths with opaque hashed or internal customer IDs.',
      });
    }

    let sanitizedHash = parsed.hash;
    if (sanitizedHash) {
      const decodedHash = safeDecode(sanitizedHash);
      if (hasEmailLinear(decodedHash) || SSN_VALUE_RE.test(decodedHash)) {
        urlHasPii = true;
        sanitizedHash = '';
        findings.push({
          severity: 'critical',
          ruleId: 'URL_PII_PATH_LEAK',
          urlIndex: idx,
          message: `URL #${idx + 1} leaks PII inside the URL fragment (#hash).`,
          fix: 'Strip personal identifiers from URL fragments before sending traffic to analytics-enabled pages.',
        });
      }
    }

    // Extract raw query string directly from parseCandidate (preserving exact casing and duplicate keys)
    const qStart = parseCandidate.indexOf('?');
    const hashStart = parseCandidate.indexOf('#');
    let rawQuery = '';
    if (qStart !== -1) {
      rawQuery = hashStart !== -1 && hashStart > qStart
        ? parseCandidate.slice(qStart + 1, hashStart)
        : parseCandidate.slice(qStart + 1);
    }

    const pairs = parseRawQueryPairs(rawQuery);
    const keySeenCounts = safeDict();
    const utmValues = safeDict();
    const sanitizedParams = [];
    const seenSanitizedKeys = safeDict();

    let hasAnyUtm = false;
    let hasUtmFormatIssue = false;
    let hasDuplicateKey = false;

    for (const pair of pairs) {
      const lowerKey = pair.decodedKey.trim().toLowerCase();
      if (!lowerKey) continue;

      const count = safeDictInc(keySeenCounts, lowerKey, 1);
      if (count === 2) {
        hasDuplicateKey = true;
      }

      // Check PII by key name OR value content
      const isPiiKey = PII_PARAM_KEYS.has(lowerKey);
      const valHasEmail = hasEmailLinear(pair.decodedValue);
      const valHasSsn = SSN_VALUE_RE.test(pair.decodedValue);
      const valHasPhone =
        PHONE_VALUE_RE.test(pair.decodedValue) &&
        !(lowerKey === 'v' || lowerKey === 'variant' || lowerKey === 'id' || lowerKey === 'product_id');

      if (isPiiKey || valHasEmail || valHasSsn || valHasPhone) {
        urlHasPii = true;
        if (!strippedPiiParams.includes(lowerKey)) {
          strippedPiiParams.push(lowerKey);
        }
        const reason = valHasEmail
          ? `raw email (${redactEmail(pair.decodedValue)})`
          : valHasSsn
            ? 'SSN pattern'
            : valHasPhone
              ? 'phone number pattern'
              : `sensitive key "${lowerKey}"`;
        findings.push({
          severity: 'critical',
          ruleId: 'URL_PII_QUERY_LEAK',
          urlIndex: idx,
          message: `URL #${idx + 1} leaks PII in query parameter "${pair.decodedKey}" (${reason}), risking GA4/ad-platform compliance violations.`,
          fix: `Strip "${pair.decodedKey}" from outbound campaign URLs and pass subscriber identity server-side or via hashed non-PII tokens.`,
        });
        continue;
      }

      // UTM parameter inspection & normalization
      if (lowerKey.startsWith('utm_')) {
        hasAnyUtm = true;
        const origKey = pair.decodedKey;
        const origVal = pair.decodedValue;
        const normalizedVal = origVal.trim().toLowerCase().replace(/\s+/g, '_');

        if (origKey !== lowerKey || origVal !== normalizedVal || /\s/.test(origVal)) {
          hasUtmFormatIssue = true;
        }

        if (!safeDictHas(utmValues, lowerKey) || !safeDictGet(utmValues, lowerKey)) {
          safeDictSet(utmValues, lowerKey, normalizedVal);
        }

        // Deduplicate normalized UTM parameters in sanitized output
        if (!safeDictHas(seenSanitizedKeys, lowerKey)) {
          safeDictSet(seenSanitizedKeys, lowerKey, true);
          sanitizedParams.push([lowerKey, normalizedVal]);
        }
        continue;
      }

      // Non-PII, non-UTM param preserved cleanly (deduplicated if exact duplicate)
      if (!safeDictHas(seenSanitizedKeys, lowerKey) || !UTM_ALL_KEYS.has(lowerKey)) {
        sanitizedParams.push([pair.decodedKey, pair.decodedValue]);
      }
    }

    if (urlHasPii) {
      piiLeakCount++;
    }

    if (hasDuplicateKey) {
      duplicateKeyCount++;
      utmErrorCount++;
      findings.push({
        severity: 'high',
        ruleId: 'URL_DUPLICATE_QUERY_KEY',
        urlIndex: idx,
        message: `URL #${idx + 1} contains duplicate query parameter keys (causes unpredictable attribution overrides in GA4).`,
        fix: 'Remove duplicate query keys so each UTM and tracking parameter appears at most once.',
      });
    }

    if (hasUtmFormatIssue) {
      utmErrorCount++;
      findings.push({
        severity: 'medium',
        ruleId: 'URL_UTM_CASE_OR_WHITESPACE',
        urlIndex: idx,
        message: `URL #${idx + 1} uses uppercase characters or whitespace in UTM keys/values (splits GA4 reports into fragmented rows).`,
        fix: 'Standardize all UTM keys and values to lowercase snake_case with zero whitespace.',
      });
    }

    if (hasAnyUtm) {
      const missingCore = UTM_CORE_KEYS.filter((k) => !safeDictGet(utmValues, k));
      if (missingCore.length > 0) {
        utmErrorCount++;
        findings.push({
          severity: 'high',
          ruleId: 'URL_UTM_INCOMPLETE_TRIO',
          urlIndex: idx,
          message: `URL #${idx + 1} has partial UTM tags but is missing required core parameter(s): ${missingCore.join(', ')}.`,
          fix: 'Always populate utm_source, utm_medium, and utm_campaign together for clean GA4 channel attribution.',
        });
      }
    } else {
      findings.push({
        severity: 'low',
        ruleId: 'URL_MISSING_UTM_TAGS',
        urlIndex: idx,
        message: `URL #${idx + 1} has no UTM parameters (campaign traffic may fall into Direct/Unassigned).`,
        fix: 'Tag outbound campaign links with lowercase utm_source, utm_medium, and utm_campaign.',
      });
    }

    const utmSource = safeDictGet(utmValues, 'utm_source', '');
    const utmMedium = safeDictGet(utmValues, 'utm_medium', '');
    const predictedChannel = predictGa4Channel(utmSource, utmMedium);
    safeDictInc(channelBreakdown, predictedChannel, 1);

    if (hasAnyUtm && predictedChannel === 'Unassigned') {
      unassignedChannelCount++;
      utmErrorCount++;
      findings.push({
        severity: 'medium',
        ruleId: 'URL_GA4_UNASSIGNED_CHANNEL',
        urlIndex: idx,
        message: `URL #${idx + 1} UTM pair (utm_source="${utmSource || '(missing)'}", utm_medium="${utmMedium || '(missing)'}") maps to GA4 "Unassigned" channel.`,
        fix: 'Use GA4-recognized utm_medium values (e.g. "email", "sms", "cpc", "paid_social", "affiliate", "referral") paired with canonical utm_source names.',
      });
    }

    // Reconstruct sanitized URL cleanly
    const rebuiltQuery = sanitizedParams
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join('&');
    const sanitizedUrl = `${parsed.origin}${sanitizedPath}${rebuiltQuery ? `?${rebuiltQuery}` : ''}${sanitizedHash}`;

    sanitizedUrls.push({
      index: idx,
      originalUrl: rawUrl,
      sanitizedUrl,
      predictedChannel,
      strippedPiiParams,
      normalizedUtmParams: utmValues,
    });
  }

  if (validUrls === 0) {
    throw new DomainError(
      'NO_VALID_URLS',
      `None of the ${candidates.length} candidate string(s) were valid http(s) URLs.`,
    );
  }

  // Deterministic bounded scoring
  const penaltyByRule = {
    URL_PII_QUERY_LEAK: 25,
    URL_PII_PATH_LEAK: 25,
    URL_INSECURE_HTTP: 10,
    URL_MALFORMED: 10,
    URL_UNSUPPORTED_PROTOCOL: 10,
    URL_DUPLICATE_QUERY_KEY: 8,
    URL_UTM_INCOMPLETE_TRIO: 8,
    URL_GA4_UNASSIGNED_CHANNEL: 7,
    URL_UTM_CASE_OR_WHITESPACE: 5,
    URL_UNENCODED_SPACE: 5,
    URL_DISALLOWED_HOST: 6,
    URL_MISSING_UTM_TAGS: 3,
  };
  const capByRule = {
    URL_PII_QUERY_LEAK: 45,
    URL_PII_PATH_LEAK: 35,
    URL_INSECURE_HTTP: 20,
    URL_MALFORMED: 20,
    URL_UNSUPPORTED_PROTOCOL: 15,
    URL_DUPLICATE_QUERY_KEY: 16,
    URL_UTM_INCOMPLETE_TRIO: 16,
    URL_GA4_UNASSIGNED_CHANNEL: 14,
    URL_UTM_CASE_OR_WHITESPACE: 10,
    URL_UNENCODED_SPACE: 10,
    URL_DISALLOWED_HOST: 12,
    URL_MISSING_UTM_TAGS: 6,
  };

  const ruleTotals = Object.create(null);
  let totalPenalty = 0;
  for (const f of findings) {
    const base = penaltyByRule[f.ruleId] ?? 5;
    const cap = capByRule[f.ruleId] ?? 20;
    const prev = ruleTotals[f.ruleId] ?? 0;
    const add = Math.max(0, Math.min(base, cap - prev));
    ruleTotals[f.ruleId] = prev + add;
    totalPenalty += add;
  }

  const score = clampScore(100 - totalPenalty);
  const grade = scoreToGrade(score);
  const sortedFindings = sortFindings(findings);

  const summary = {
    totalUrls: candidates.length,
    validUrls,
    malformedUrls,
    piiLeakCount,
    utmErrorCount,
    insecureHttpCount,
    unencodedSpaceCount,
    duplicateKeyCount,
    disallowedHostCount,
    unassignedChannelCount,
  };

  const structured = {
    score,
    grade,
    summary,
    channelBreakdown,
    findings: sortedFindings,
    sanitizedUrls,
  };

  const channelsText = Object.entries(channelBreakdown)
    .map(([ch, n]) => `${ch}=${n}`)
    .join(', ');
  const topFindingsText =
    sortedFindings.length === 0
      ? 'No PII leaks or UTM hygiene issues detected.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `UTM Taxonomy & PII Link Audit: Score ${score}/100 (Grade ${grade}) · ${validUrls}/${candidates.length} valid URLs`,
    `Summary: PIILeaks=${piiLeakCount}, UtmErrors=${utmErrorCount}, InsecureHttp=${insecureHttpCount}, UnencodedSpaces=${unencodedSpaceCount}, DuplicateKeys=${duplicateKeyCount}.`,
    `GA4 Predicted Channels: ${channelsText || 'none'}`,
    `Findings (${sortedFindings.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

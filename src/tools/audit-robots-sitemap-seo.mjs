/**
 * Tool 4: audit_robots_sitemap_seo
 * Static technical SEO & AI-crawler auditor for e-commerce robots.txt and sitemap.xml.
 * 100% offline, deterministic, prototype-safe, linear-time XML parser, zero network calls.
 */

import {
  DomainError,
  assertTextInput,
  clampScore,
  computeLineOffsets,
  decodeBasicEntities,
  offsetToLine,
  safeDict,
  safeDictGet,
  safeDictHas,
  safeDictInc,
  safeDictSet,
  scoreToGrade,
  sortFindings,
} from '../lib/common.mjs';

export const TRACKED_AI_CRAWLERS = [
  'GPTBot',
  'OAI-SearchBot',
  'ClaudeBot',
  'PerplexityBot',
  'Google-Extended',
];

export const SITEMAP_URL_LIMIT = 50_000;

const PRIVATE_CRAWL_GUARDS = [
  { id: '/cart', test: (p) => /^\/?\*?\/?cart(?:\b|\/|\*|$)/i.test(p) },
  { id: '/checkout', test: (p) => /^\/?\*?\/?checkouts?(?:\b|\/|\*|$)/i.test(p) },
  { id: '/account', test: (p) => /^\/?\*?\/?(?:account|my-account|orders)(?:\b|\/|\*|$)/i.test(p) },
];

const FACET_CRAWL_GUARDS = [
  { id: '*+*', test: (p) => p.includes('*+*') || p.includes('/collections/*+*') },
  { id: '*sort_by=*', test: (p) => p.toLowerCase().includes('sort_by=') },
  { id: '*filter.*', test: (p) => p.toLowerCase().includes('filter.') || p.toLowerCase().includes('filter=') },
];

function isValidIso8601Lastmod(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return false;

  // W3C Datetime formats: YYYY | YYYY-MM | YYYY-MM-DD | YYYY-MM-DDThh:mm(:ss(.s+)?)?(Z|[+-]hh:mm)
  const m = s.match(
    /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:\d{2}))?)?)?$/,
  );
  if (!m) return false;

  const year = Number(m[1]);
  const month = m[2] !== undefined ? Number(m[2]) : null;
  const day = m[3] !== undefined ? Number(m[3]) : null;
  const hour = m[4] !== undefined ? Number(m[4]) : null;
  const minute = m[5] !== undefined ? Number(m[5]) : null;
  const second = m[6] !== undefined ? Number(m[6]) : null;
  const tz = m[8] ?? null;

  if (year < 1970 || year > 2199) return false;
  if (month !== null && (month < 1 || month > 12)) return false;
  if (day !== null) {
    const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    const daysInMonth = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (day < 1 || day > daysInMonth[month - 1]) return false;
  }
  if (hour !== null && (hour < 0 || hour > 23)) return false;
  if (minute !== null && (minute < 0 || minute > 59)) return false;
  if (second !== null && (second < 0 || second > 59)) return false;
  if (tz && tz !== 'Z') {
    const tzH = Number(tz.slice(1, 3));
    const tzM = Number(tz.slice(4, 6));
    if (tzH > 23 || tzM > 59) return false;
  }
  return true;
}

function isStagingOrLocalHost(hostname, canonicalHost = '') {
  const h = hostname.toLowerCase();
  if (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '0.0.0.0' ||
    h === '::1' ||
    h.endsWith('.local') ||
    h.endsWith('.localhost') ||
    h.endsWith('.test') ||
    h.endsWith('.internal') ||
    h.endsWith('.example')
  ) {
    return true;
  }
  if (
    /^(?:staging|stage|dev|qa|preview|sandbox|test|uat)\./i.test(h) ||
    /(?:^|[.-])staging(?:\.|-)/i.test(h)
  ) {
    return true;
  }
  if (
    canonicalHost &&
    !canonicalHost.endsWith('.myshopify.com') &&
    h.endsWith('.myshopify.com')
  ) {
    return true;
  }
  return false;
}

function parseRobotsTxt(text) {
  const lines = text.split(/\r?\n/);
  const rulesByAgent = safeDict();
  const sitemapDeclarations = [];
  const syntaxErrors = [];

  let currentAgents = [];
  let seenRuleInGroup = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    const hashIdx = raw.indexOf('#');
    const clean = (hashIdx === -1 ? raw : raw.slice(0, hashIdx)).trim();
    if (!clean) continue;

    const colonIdx = clean.indexOf(':');
    if (colonIdx === -1) {
      syntaxErrors.push({ line: lineNo, raw: clean.slice(0, 80) });
      continue;
    }

    const directive = clean.slice(0, colonIdx).trim().toLowerCase();
    const value = clean.slice(colonIdx + 1).trim();

    if (directive === 'user-agent') {
      if (seenRuleInGroup) {
        currentAgents = [];
        seenRuleInGroup = false;
      }
      if (value) {
        const agentKey = value.toLowerCase();
        currentAgents.push(agentKey);
        if (!safeDictHas(rulesByAgent, agentKey)) {
          safeDictSet(rulesByAgent, agentKey, []);
        }
      }
    } else if (directive === 'disallow' || directive === 'allow') {
      seenRuleInGroup = true;
      const targets = currentAgents.length > 0 ? currentAgents : ['*'];
      for (const agentKey of targets) {
        if (!safeDictHas(rulesByAgent, agentKey)) {
          safeDictSet(rulesByAgent, agentKey, []);
        }
        safeDictGet(rulesByAgent, agentKey).push({
          type: directive,
          path: value,
          line: lineNo,
        });
      }
    } else if (directive === 'sitemap') {
      if (value) {
        sitemapDeclarations.push({ url: value, line: lineNo });
      }
    }
  }

  return {
    lineCount: lines.length,
    rulesByAgent,
    sitemapDeclarations,
    syntaxErrors,
  };
}

function classifyAgentRules(rules) {
  if (!rules || rules.length === 0) return 'allow';
  const disallows = rules.filter((r) => r.type === 'disallow' && r.path.length > 0);
  const allows = rules.filter((r) => r.type === 'allow' && r.path.length > 0);
  const hasRootDisallow = disallows.some((r) => r.path === '/');
  const hasRootAllow = allows.some((r) => r.path === '/');

  if (hasRootDisallow && !hasRootAllow) {
    return allows.length > 0 ? 'partial' : 'disallow';
  }
  if (disallows.length === 0) return 'allow';
  return 'partial';
}

/**
 * Linear-time strict XML scanner for <urlset> and <sitemapindex> sitemaps.
 * Throws DomainError('MALFORMED_SITEMAP_XML') on broken or non-sitemap XML.
 */
function parseSitemapXmlStrict(xml) {
  const trimmed = xml.replace(/^\uFEFF/, '').trim();
  const lineOffsets = computeLineOffsets(trimmed);

  if (!trimmed.startsWith('<')) {
    throw new DomainError('MALFORMED_SITEMAP_XML', 'sitemapXml does not start with valid XML markup.');
  }

  const len = trimmed.length;
  let i = 0;
  let rootTag = null;
  let rootClosed = false;
  const entries = [];
  const stack = [];
  let currentEntry = null;
  let capturingTag = null;
  let captureStart = 0;

  while (i < len) {
    const lt = trimmed.indexOf('<', i);
    if (lt === -1) break;

    // Processing instruction <?xml ... ?>
    if (trimmed.startsWith('<?', lt)) {
      const endPi = trimmed.indexOf('?>', lt + 2);
      if (endPi === -1) {
        throw new DomainError('MALFORMED_SITEMAP_XML', `Unclosed XML processing instruction on line ${offsetToLine(lineOffsets, lt)}.`);
      }
      i = endPi + 2;
      continue;
    }

    // Comment <!-- ... -->
    if (trimmed.startsWith('<!--', lt)) {
      const endComment = trimmed.indexOf('-->', lt + 4);
      if (endComment === -1) {
        throw new DomainError('MALFORMED_SITEMAP_XML', `Unclosed XML comment on line ${offsetToLine(lineOffsets, lt)}.`);
      }
      i = endComment + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (trimmed.startsWith('<![CDATA[', lt)) {
      const endCdata = trimmed.indexOf(']]>', lt + 9);
      if (endCdata === -1) {
        throw new DomainError('MALFORMED_SITEMAP_XML', `Unclosed CDATA section on line ${offsetToLine(lineOffsets, lt)}.`);
      }
      i = endCdata + 3;
      continue;
    }

    // Closing tag </name>
    if (trimmed[lt + 1] === '/') {
      const gt = trimmed.indexOf('>', lt + 2);
      if (gt === -1) {
        throw new DomainError('MALFORMED_SITEMAP_XML', `Unclosed XML closing tag on line ${offsetToLine(lineOffsets, lt)}.`);
      }
      const rawName = trimmed.slice(lt + 2, gt).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_.:-]*$/.test(rawName)) {
        throw new DomainError('MALFORMED_SITEMAP_XML', `Invalid XML closing tag "</${rawName}>" on line ${offsetToLine(lineOffsets, lt)}.`);
      }
      const localName = rawName.includes(':') ? rawName.split(':').pop().toLowerCase() : rawName.toLowerCase();

      if (stack.length === 0 || stack[stack.length - 1].name !== localName) {
        const expected = stack.length > 0 ? stack[stack.length - 1].name : 'none';
        throw new DomainError(
          'MALFORMED_SITEMAP_XML',
          `Mismatched XML closing tag "</${rawName}>" on line ${offsetToLine(lineOffsets, lt)} (expected "</${expected}>").`,
        );
      }
      stack.pop();

      if (capturingTag === localName && currentEntry) {
        let rawVal = trimmed.slice(captureStart, lt).trim();
        if (rawVal.startsWith('<![CDATA[') && rawVal.endsWith(']]>')) {
          rawVal = rawVal.slice(9, -3).trim();
        } else {
          rawVal = decodeBasicEntities(rawVal).trim();
        }
        if (localName === 'loc') currentEntry.loc = rawVal;
        if (localName === 'lastmod') currentEntry.lastmod = rawVal;
        capturingTag = null;
      }

      if ((localName === 'url' || localName === 'sitemap') && currentEntry) {
        entries.push(currentEntry);
        currentEntry = null;
      }

      if (localName === rootTag && stack.length === 0) {
        rootClosed = true;
      }

      i = gt + 1;
      continue;
    }

    // Opening tag <name ...>
    const gt = trimmed.indexOf('>', lt + 1);
    if (gt === -1) {
      throw new DomainError('MALFORMED_SITEMAP_XML', `Unclosed XML opening tag on line ${offsetToLine(lineOffsets, lt)}.`);
    }
    const inner = trimmed.slice(lt + 1, gt);
    if (inner.includes('<')) {
      throw new DomainError('MALFORMED_SITEMAP_XML', `Malformed nested "<" inside XML tag on line ${offsetToLine(lineOffsets, lt)}.`);
    }
    const isSelfClosing = inner.trimEnd().endsWith('/');
    const nameMatch = inner.match(/^([A-Za-z_][A-Za-z0-9_.:-]*)/);
    if (!nameMatch) {
      throw new DomainError('MALFORMED_SITEMAP_XML', `Invalid XML tag syntax on line ${offsetToLine(lineOffsets, lt)}.`);
    }

    const fullName = nameMatch[1];
    const localName = fullName.includes(':') ? fullName.split(':').pop().toLowerCase() : fullName.toLowerCase();
    const lineNo = offsetToLine(lineOffsets, lt);

    if (rootTag === null) {
      if (localName !== 'urlset' && localName !== 'sitemapindex') {
        throw new DomainError(
          'MALFORMED_SITEMAP_XML',
          `Invalid sitemap root element "<${fullName}>" (expected <urlset> or <sitemapindex>).`,
        );
      }
      rootTag = localName;
    }

    if (!isSelfClosing) {
      stack.push({ name: localName, line: lineNo });
      if ((rootTag === 'urlset' && localName === 'url') || (rootTag === 'sitemapindex' && localName === 'sitemap')) {
        currentEntry = { line: lineNo, loc: null, lastmod: null };
      } else if (currentEntry && (localName === 'loc' || localName === 'lastmod')) {
        capturingTag = localName;
        captureStart = gt + 1;
      }
    } else if (localName === rootTag && stack.length === 0) {
      rootClosed = true;
    }

    i = gt + 1;
  }

  if (rootTag === null) {
    throw new DomainError('MALFORMED_SITEMAP_XML', 'Sitemap XML is missing <urlset> or <sitemapindex> root element.');
  }
  if (stack.length > 0 || !rootClosed) {
    const unclosed = stack[stack.length - 1];
    throw new DomainError(
      'MALFORMED_SITEMAP_XML',
      `Unclosed XML element "<${unclosed ? unclosed.name : rootTag}>" opened on line ${unclosed ? unclosed.line : 1}.`,
    );
  }

  return { format: rootTag, entries };
}

export function auditRobotsSitemapSeo(args = {}) {
  const robotsInput = assertTextInput(args.robotsTxt, 'robotsTxt', { required: false });
  const sitemapInput = assertTextInput(args.sitemapXml, 'sitemapXml', { required: false });

  if (!robotsInput.provided && !sitemapInput.provided) {
    throw new DomainError(
      'EMPTY_INPUT',
      'Provide at least one non-empty "robotsTxt" or "sitemapXml" input to audit.',
    );
  }

  let canonicalOrigin;
  let canonicalHost = '';
  if (args.canonicalOrigin !== undefined && args.canonicalOrigin !== null && args.canonicalOrigin !== '') {
    if (typeof args.canonicalOrigin !== 'string') {
      throw new DomainError('INVALID_ORIGIN', 'canonicalOrigin must be a valid http(s) origin string.');
    }
    let parsedOrigin;
    try {
      parsedOrigin = new URL(args.canonicalOrigin.trim());
    } catch {
      throw new DomainError('INVALID_ORIGIN', `Invalid canonicalOrigin "${args.canonicalOrigin}". Expected e.g. "https://www.example.com".`);
    }
    if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
      throw new DomainError('INVALID_ORIGIN', 'canonicalOrigin must use http:// or https:// protocol.');
    }
    canonicalOrigin = parsedOrigin.origin.toLowerCase();
    canonicalHost = parsedOrigin.hostname.toLowerCase();
  }

  const findings = [];
  const aiCrawlerAccess = safeDict();
  let robotsSummary = {
    provided: false,
    lineCount: 0,
    userAgentCount: 0,
    hasGlobalDisallowAll: false,
    sitemapDeclarations: [],
    matchedCrawlGuards: [],
    missingCrawlGuards: [],
  };

  // 1. Audit robots.txt
  if (robotsInput.provided) {
    const parsedRobots = parseRobotsTxt(robotsInput.text);
    const wildcardRules = safeDictGet(parsedRobots.rulesByAgent, '*', []) || [];
    const wildcardDisallows = wildcardRules
      .filter((r) => r.type === 'disallow' && r.path.length > 0)
      .map((r) => r.path);
    const wildcardStatus = classifyAgentRules(wildcardRules);
    const hasGlobalDisallowAll = wildcardStatus === 'disallow';

    if (hasGlobalDisallowAll) {
      const rootRule = wildcardRules.find((r) => r.type === 'disallow' && r.path === '/');
      findings.push({
        severity: 'critical',
        ruleId: 'SEO_ROBOTS_GLOBAL_DISALLOW',
        line: rootRule?.line ?? 1,
        message: 'Catastrophic "User-agent: *" + "Disallow: /" blocks search engines from crawling the entire storefront.',
        fix: 'Remove the global "Disallow: /" rule (unless intentionally blocking a staging domain) and disallow only checkout, account, and faceted crawl traps.',
      });
    }

    // E-commerce crawl-budget guards
    const missingPrivate = [];
    const missingFacet = [];
    const matchedGuards = [];

    for (const guard of PRIVATE_CRAWL_GUARDS) {
      if (wildcardDisallows.some((p) => guard.test(p))) {
        matchedGuards.push(guard.id);
      } else {
        missingPrivate.push(guard.id);
      }
    }
    for (const guard of FACET_CRAWL_GUARDS) {
      if (wildcardDisallows.some((p) => guard.test(p))) {
        matchedGuards.push(guard.id);
      } else {
        missingFacet.push(guard.id);
      }
    }

    if (!hasGlobalDisallowAll && missingPrivate.length > 0) {
      findings.push({
        severity: 'medium',
        ruleId: 'SEO_ROBOTS_MISSING_PRIVATE_GUARDS',
        line: 1,
        message: `Missing robots.txt Disallow guards for transactional/private store paths: ${missingPrivate.join(', ')}.`,
        fix: `Add "Disallow: /cart", "Disallow: /checkout", and "Disallow: /account" under "User-agent: *" to protect crawl budget.`,
      });
    }
    if (!hasGlobalDisallowAll && missingFacet.length > 0) {
      findings.push({
        severity: 'medium',
        ruleId: 'SEO_ROBOTS_MISSING_FACET_GUARDS',
        line: 1,
        message: `Missing robots.txt crawl-budget guards for faceted/sorted URL traps: ${missingFacet.join(', ')}.`,
        fix: 'Add Disallow patterns for tag combinations ("*+*"), sort parameters ("*sort_by=*"), and filter facets ("*filter.*") to prevent infinite crawl traps.',
      });
    }

    // Sitemap declarations
    if (parsedRobots.sitemapDeclarations.length === 0) {
      findings.push({
        severity: 'medium',
        ruleId: 'SEO_ROBOTS_MISSING_SITEMAP',
        line: parsedRobots.lineCount,
        message: 'robots.txt is missing a "Sitemap:" declaration.',
        fix: `Add "Sitemap: ${canonicalOrigin || 'https://yourstore.com'}/sitemap.xml" at the bottom of robots.txt.`,
      });
    } else {
      for (const decl of parsedRobots.sitemapDeclarations) {
        let parsedUrl;
        try {
          parsedUrl = new URL(decl.url);
        } catch {
          findings.push({
            severity: 'high',
            ruleId: 'SEO_ROBOTS_INVALID_SITEMAP_URL',
            line: decl.line,
            message: `Malformed Sitemap URL "${decl.url}" in robots.txt.`,
            fix: 'Use an absolute HTTPS URL (e.g. "Sitemap: https://www.example.com/sitemap.xml").',
          });
          continue;
        }
        if (parsedUrl.protocol !== 'https:') {
          findings.push({
            severity: 'high',
            ruleId: 'SEO_ROBOTS_INSECURE_SITEMAP',
            line: decl.line,
            message: `Sitemap directive uses non-HTTPS URL "${decl.url}".`,
            fix: 'Update the Sitemap directive to use "https://".',
          });
        }
        if (canonicalOrigin && parsedUrl.origin.toLowerCase() !== canonicalOrigin) {
          findings.push({
            severity: 'high',
            ruleId: 'SEO_ROBOTS_SITEMAP_ORIGIN_MISMATCH',
            line: decl.line,
            message: `Sitemap origin "${parsedUrl.origin}" does not match canonicalOrigin "${canonicalOrigin}".`,
            fix: `Point Sitemap directive to "${canonicalOrigin}/sitemap.xml" so crawlers index the canonical storefront domain.`,
          });
        }
      }
    }

    // Syntax warnings
    for (const syn of parsedRobots.syntaxErrors.slice(0, 5)) {
      findings.push({
        severity: 'low',
        ruleId: 'SEO_ROBOTS_SYNTAX_ERROR',
        line: syn.line,
        message: `Unrecognized robots.txt line without ":" directive separator: "${syn.raw}".`,
        fix: 'Remove stray text or prefix comments with "#".',
      });
    }

    // AI Crawler directives inventory
    for (const crawler of TRACKED_AI_CRAWLERS) {
      const key = crawler.toLowerCase();
      if (safeDictHas(parsedRobots.rulesByAgent, key)) {
        const status = classifyAgentRules(safeDictGet(parsedRobots.rulesByAgent, key));
        safeDictSet(aiCrawlerAccess, crawler, `explicit_${status}`);
      } else {
        safeDictSet(aiCrawlerAccess, crawler, wildcardStatus === 'disallow' ? 'inherited_disallow' : 'inherited_allow');
      }
    }

    robotsSummary = {
      provided: true,
      lineCount: parsedRobots.lineCount,
      userAgentCount: Object.keys(parsedRobots.rulesByAgent).length,
      hasGlobalDisallowAll,
      sitemapDeclarations: parsedRobots.sitemapDeclarations.map((d) => d.url),
      matchedCrawlGuards: matchedGuards,
      missingCrawlGuards: [...missingPrivate, ...missingFacet],
    };
  } else {
    for (const crawler of TRACKED_AI_CRAWLERS) {
      safeDictSet(aiCrawlerAccess, crawler, 'not_checked');
    }
  }

  // 2. Audit sitemap.xml
  let sitemapSummary = {
    provided: false,
    format: null,
    urlCount: 0,
    exceeds50kLimit: false,
    duplicateLocCount: 0,
    nonHttpsCount: 0,
    stagingLeakCount: 0,
    originMismatchCount: 0,
    queryParamUrlCount: 0,
    invalidLastmodCount: 0,
    invalidLocCount: 0,
  };

  if (sitemapInput.provided) {
    const parsedSitemap = parseSitemapXmlStrict(sitemapInput.text);
    const entries = parsedSitemap.entries;
    const urlCount = entries.length;
    const exceeds50kLimit = urlCount > SITEMAP_URL_LIMIT;

    if (urlCount === 0) {
      findings.push({
        severity: 'high',
        ruleId: 'SEO_SITEMAP_EMPTY',
        line: 1,
        message: `Sitemap <${parsedSitemap.format}> contains 0 URL entries.`,
        fix: 'Populate the sitemap with canonical indexable product, collection, and content URLs.',
      });
    }
    if (exceeds50kLimit) {
      findings.push({
        severity: 'critical',
        ruleId: 'SEO_SITEMAP_EXCEEDS_50K_LIMIT',
        line: 1,
        message: `Sitemap contains ${urlCount} URLs, exceeding the 50,000 URL sitemaps.org protocol limit.`,
        fix: 'Split the sitemap into multiple child sitemaps (<= 50,000 URLs each) referenced from a <sitemapindex>.',
      });
    }

    const locCounts = safeDict();
    let duplicateLocCount = 0;
    let nonHttpsCount = 0;
    let stagingLeakCount = 0;
    let originMismatchCount = 0;
    let queryParamUrlCount = 0;
    let invalidLastmodCount = 0;
    let invalidLocCount = 0;

    const sampleDupes = [];
    const sampleNonHttps = [];
    const sampleStaging = [];
    const sampleOriginMismatch = [];
    const sampleQueryUrls = [];
    const sampleBadLastmod = [];
    const sampleBadLoc = [];

    for (const entry of entries) {
      if (!entry.loc) {
        invalidLocCount++;
        if (sampleBadLoc.length < 3) sampleBadLoc.push(`line ${entry.line} (missing <loc>)`);
        continue;
      }

      const prevCount = safeDictInc(locCounts, entry.loc, 1);
      if (prevCount === 2) {
        duplicateLocCount++;
        if (sampleDupes.length < 3) sampleDupes.push(entry.loc);
      } else if (prevCount > 2) {
        duplicateLocCount++;
      }

      let parsedUrl;
      try {
        parsedUrl = new URL(entry.loc);
      } catch {
        invalidLocCount++;
        if (sampleBadLoc.length < 3) sampleBadLoc.push(entry.loc.slice(0, 80));
        continue;
      }

      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        invalidLocCount++;
        if (sampleBadLoc.length < 3) sampleBadLoc.push(entry.loc.slice(0, 80));
        continue;
      }

      if (parsedUrl.protocol === 'http:') {
        nonHttpsCount++;
        if (sampleNonHttps.length < 3) sampleNonHttps.push(entry.loc);
      }

      if (isStagingOrLocalHost(parsedUrl.hostname, canonicalHost)) {
        stagingLeakCount++;
        if (sampleStaging.length < 3) sampleStaging.push(entry.loc);
      } else if (canonicalOrigin && parsedUrl.origin.toLowerCase() !== canonicalOrigin) {
        originMismatchCount++;
        if (sampleOriginMismatch.length < 3) sampleOriginMismatch.push(entry.loc);
      }

      if (parsedUrl.search.length > 0) {
        queryParamUrlCount++;
        if (sampleQueryUrls.length < 3) sampleQueryUrls.push(entry.loc);
      }

      if (entry.lastmod !== null && !isValidIso8601Lastmod(entry.lastmod)) {
        invalidLastmodCount++;
        if (sampleBadLastmod.length < 3) sampleBadLastmod.push(entry.lastmod);
      }
    }

    if (duplicateLocCount > 0) {
      findings.push({
        severity: 'high',
        ruleId: 'SEO_SITEMAP_DUPLICATE_LOC',
        line: 1,
        message: `Found ${duplicateLocCount} duplicate <loc> URL entry/entries (e.g. ${sampleDupes.join(', ')}).`,
        fix: 'Deduplicate sitemap URLs so each canonical page appears exactly once.',
      });
    }
    if (invalidLocCount > 0) {
      findings.push({
        severity: 'high',
        ruleId: 'SEO_SITEMAP_INVALID_LOC',
        line: 1,
        message: `Found ${invalidLocCount} missing or malformed <loc> URL(s) (e.g. ${sampleBadLoc.join(', ')}).`,
        fix: 'Ensure every <url> contains a valid, RFC-3986 encoded absolute HTTPS URL inside <loc>.',
      });
    }
    if (nonHttpsCount > 0) {
      findings.push({
        severity: 'high',
        ruleId: 'SEO_SITEMAP_NON_HTTPS_URL',
        line: 1,
        message: `Found ${nonHttpsCount} insecure http:// URL(s) in sitemap (e.g. ${sampleNonHttps.join(', ')}).`,
        fix: 'Emit canonical https:// URLs only so crawlers do not waste hops on HTTP->HTTPS redirects.',
      });
    }
    if (stagingLeakCount > 0) {
      findings.push({
        severity: 'critical',
        ruleId: 'SEO_SITEMAP_STAGING_LEAK',
        line: 1,
        message: `Found ${stagingLeakCount} staging/dev/localhost URL leak(s) in sitemap (e.g. ${sampleStaging.join(', ')}).`,
        fix: 'Configure your sitemap generator with the production canonical storefront domain and purge staging hosts immediately.',
      });
    }
    if (originMismatchCount > 0) {
      findings.push({
        severity: 'high',
        ruleId: 'SEO_SITEMAP_ORIGIN_MISMATCH',
        line: 1,
        message: `Found ${originMismatchCount} sitemap URL(s) whose origin differs from canonicalOrigin "${canonicalOrigin}" (e.g. ${sampleOriginMismatch.join(', ')}).`,
        fix: `Ensure all sitemap <loc> entries match "${canonicalOrigin}" (check www vs non-www consistency).`,
      });
    }
    if (queryParamUrlCount > 0) {
      findings.push({
        severity: 'medium',
        ruleId: 'SEO_SITEMAP_QUERY_POLLUTION',
        line: 1,
        message: `Found ${queryParamUrlCount} parameterized URL(s) with "?" query strings in sitemap (e.g. ${sampleQueryUrls.join(', ')}).`,
        fix: 'Strip sort, filter, variant, and UTM tracking query parameters from sitemap.xml — list clean canonical URLs only.',
      });
    }
    if (invalidLastmodCount > 0) {
      findings.push({
        severity: 'medium',
        ruleId: 'SEO_SITEMAP_INVALID_LASTMOD',
        line: 1,
        message: `Found ${invalidLastmodCount} invalid ISO-8601 <lastmod> value(s) (e.g. ${sampleBadLastmod.join(', ')}).`,
        fix: 'Format <lastmod> using valid W3C Datetime ISO-8601 values (e.g. "2026-11-15" or "2026-11-15T14:30:00Z").',
      });
    }

    sitemapSummary = {
      provided: true,
      format: parsedSitemap.format,
      urlCount,
      exceeds50kLimit,
      duplicateLocCount,
      nonHttpsCount,
      stagingLeakCount,
      originMismatchCount,
      queryParamUrlCount,
      invalidLastmodCount,
      invalidLocCount,
    };
  }

  // Deterministic score calculation
  const penaltyByRule = {
    SEO_ROBOTS_GLOBAL_DISALLOW: 45,
    SEO_SITEMAP_STAGING_LEAK: 30,
    SEO_SITEMAP_EXCEEDS_50K_LIMIT: 25,
    SEO_ROBOTS_MISSING_SITEMAP: 10,
    SEO_ROBOTS_INVALID_SITEMAP_URL: 12,
    SEO_ROBOTS_INSECURE_SITEMAP: 10,
    SEO_ROBOTS_SITEMAP_ORIGIN_MISMATCH: 12,
    SEO_ROBOTS_MISSING_PRIVATE_GUARDS: 10,
    SEO_ROBOTS_MISSING_FACET_GUARDS: 10,
    SEO_ROBOTS_SYNTAX_ERROR: 4,
    SEO_SITEMAP_EMPTY: 20,
    SEO_SITEMAP_DUPLICATE_LOC: 12,
    SEO_SITEMAP_INVALID_LOC: 14,
    SEO_SITEMAP_NON_HTTPS_URL: 14,
    SEO_SITEMAP_ORIGIN_MISMATCH: 12,
    SEO_SITEMAP_QUERY_POLLUTION: 10,
    SEO_SITEMAP_INVALID_LASTMOD: 8,
  };

  let totalPenalty = 0;
  for (const f of findings) {
    totalPenalty += penaltyByRule[f.ruleId] ?? 5;
  }

  const score = clampScore(100 - totalPenalty);
  const grade = scoreToGrade(score);
  const sortedFindings = sortFindings(findings);

  const structured = {
    score,
    grade,
    ...(canonicalOrigin ? { canonicalOrigin } : {}),
    robotsSummary,
    sitemapSummary,
    aiCrawlerAccess,
    findings: sortedFindings,
  };

  const aiSummary = TRACKED_AI_CRAWLERS.map((c) => `${c}=${aiCrawlerAccess[c]}`).join(', ');
  const topFindingsText =
    sortedFindings.length === 0
      ? 'No technical SEO issues detected.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `Technical SEO Audit (robots.txt / sitemap.xml): Score ${score}/100 (Grade ${grade})`,
    `Robots: provided=${robotsSummary.provided}, globalDisallow=${robotsSummary.hasGlobalDisallowAll}, sitemaps=${robotsSummary.sitemapDeclarations.length}, missingGuards=${robotsSummary.missingCrawlGuards.length}.`,
    `Sitemap: provided=${sitemapSummary.provided}, urls=${sitemapSummary.urlCount}, dupes=${sitemapSummary.duplicateLocCount}, nonHttps=${sitemapSummary.nonHttpsCount}, stagingLeaks=${sitemapSummary.stagingLeakCount}, queryPollution=${sitemapSummary.queryParamUrlCount}, invalidLastmod=${sitemapSummary.invalidLastmodCount}.`,
    `AI Crawlers: ${aiSummary}`,
    `Findings (${sortedFindings.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

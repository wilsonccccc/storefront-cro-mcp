/**
 * Shared offline primitives for gmv-storefront-cro-mcp:
 * - DomainError & strict payload caps (<= 2 MB strings, <= 2,000 URLs)
 * - Prototype-pollution-safe null-prototype dictionaries
 * - Deterministic scoring, grading, and finding sorting
 * - O(n) linear-time HTML/XML tag scanner and Shopify Liquid/Klaviyo tokenizer (zero ReDoS)
 */

export const MAX_INPUT_BYTES = 2 * 1024 * 1024; // 2,097,152 bytes (2 MB)
export const MAX_URLS_BATCH = 2_000;

export const SEVERITY_RANK = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

const BLOCKED_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class DomainError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'DomainError';
    this.code = code;
    this.details = details;
  }
}

/**
 * Create a prototype-less dictionary safe for arbitrary untrusted keys.
 */
export function safeDict() {
  return Object.create(null);
}

/**
 * Safely assign a property on a null-prototype dictionary using defineProperty.
 */
export function safeDictSet(dict, key, value) {
  Object.defineProperty(dict, String(key), {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return dict;
}

export function safeDictHas(dict, key) {
  return dict !== null && dict !== undefined && Object.prototype.hasOwnProperty.call(dict, String(key));
}

export function safeDictGet(dict, key, fallback = undefined) {
  const k = String(key);
  return safeDictHas(dict, k) ? dict[k] : fallback;
}

export function safeDictInc(dict, key, delta = 1) {
  const k = String(key);
  const current = safeDictHas(dict, k) ? dict[k] : 0;
  safeDictSet(dict, k, current + delta);
  return current + delta;
}

export function isBlockedProtoKey(key) {
  return BLOCKED_PROTO_KEYS.has(String(key));
}

/**
 * Validate a UTF-8 string input against type, emptiness, and the 2 MB payload cap.
 */
export function assertTextInput(value, fieldName, { required = true, maxBytes = MAX_INPUT_BYTES } = {}) {
  if (value === undefined || value === null) {
    if (required) {
      throw new DomainError('EMPTY_INPUT', `Field "${fieldName}" is required and must be a non-empty string.`);
    }
    return { text: '', byteSize: 0, provided: false };
  }
  if (typeof value !== 'string') {
    throw new DomainError('INVALID_INPUT', `Field "${fieldName}" must be a UTF-8 string.`);
  }
  const byteSize = Buffer.byteLength(value, 'utf8');
  if (byteSize > maxBytes) {
    throw new DomainError(
      'PAYLOAD_TOO_LARGE',
      `Field "${fieldName}" (${byteSize} bytes) exceeds the ${maxBytes} byte (2 MB) safety limit.`,
      { field: fieldName, byteSize, maxBytes },
    );
  }
  if (required && value.trim().length === 0) {
    throw new DomainError('EMPTY_INPUT', `Field "${fieldName}" cannot be empty or whitespace-only.`);
  }
  return { text: value, byteSize, provided: value.trim().length > 0 };
}

/**
 * Precompute 0-based byte/code-unit start offsets for every 1-based line.
 */
export function computeLineOffsets(text) {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

/**
 * Binary-search 1-based line number from a character offset.
 */
export function offsetToLine(lineOffsets, offset) {
  let lo = 0;
  let hi = lineOffsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (lineOffsets[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

export function clampScore(score) {
  if (!Number.isFinite(score)) return 0;
  return Math.max(0, Math.min(100, Math.round(score)));
}

export function scoreToGrade(score) {
  const s = clampScore(score);
  if (s >= 90) return 'A';
  if (s >= 80) return 'B';
  if (s >= 70) return 'C';
  if (s >= 60) return 'D';
  return 'F';
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevA = SEVERITY_RANK[a.severity] ?? 99;
    const sevB = SEVERITY_RANK[b.severity] ?? 99;
    if (sevA !== sevB) return sevA - sevB;
    const lineA = typeof a.line === 'number' ? a.line : Number.MAX_SAFE_INTEGER;
    const lineB = typeof b.line === 'number' ? b.line : Number.MAX_SAFE_INTEGER;
    if (lineA !== lineB) return lineA - lineB;
    const ruleCmp = String(a.ruleId || '').localeCompare(String(b.ruleId || ''));
    if (ruleCmp !== 0) return ruleCmp;
    return String(a.message || '').localeCompare(String(b.message || ''));
  });
}

export function roundTo(num, decimals = 2) {
  const factor = 10 ** decimals;
  return Math.round((num + Number.EPSILON) * factor) / factor;
}

function isEmailLocalChar(code) {
  return (
    (code >= 97 && code <= 122) || // a-z
    (code >= 65 && code <= 90) || // A-Z
    (code >= 48 && code <= 57) || // 0-9
    code === 46 || // .
    code === 95 || // _
    code === 37 || // %
    code === 43 || // +
    code === 45 // -
  );
}

function isEmailDomainChar(code) {
  return (
    (code >= 97 && code <= 122) ||
    (code >= 65 && code <= 90) ||
    (code >= 48 && code <= 57) ||
    code === 46 || // .
    code === 45 // -
  );
}

/**
 * Strictly O(n) ReDoS-proof email finder anchored on '@' with RFC-5321 length bounds.
 */
export function findEmailsLinear(text, maxMatches = 100) {
  if (!text || !text.includes('@')) return [];
  const results = [];
  const len = text.length;
  let pos = 0;

  while (pos < len && results.length < maxMatches) {
    const at = text.indexOf('@', pos);
    if (at === -1) break;
    pos = at + 1;

    // Scan local part backwards (at most 64 chars)
    let localStart = at;
    const minLocal = Math.max(0, at - 64);
    while (localStart > minLocal && isEmailLocalChar(text.charCodeAt(localStart - 1))) {
      localStart--;
    }
    const local = text.slice(localStart, at);
    if (!local || local.startsWith('.') || local.endsWith('.')) continue;

    // Scan domain part forwards (at most 255 chars)
    let domainEnd = at + 1;
    const maxDomain = Math.min(len, at + 1 + 255);
    while (domainEnd < maxDomain && isEmailDomainChar(text.charCodeAt(domainEnd))) {
      domainEnd++;
    }
    const domain = text.slice(at + 1, domainEnd).replace(/\.+$/, '');
    const lastDot = domain.lastIndexOf('.');
    if (lastDot <= 0 || domain.startsWith('.') || domain.includes('..')) continue;
    const tld = domain.slice(lastDot + 1);
    if (tld.length < 2 || tld.length > 24 || !/^[A-Za-z]+$/.test(tld)) continue;

    results.push(`${local}@${domain}`);
    pos = at + 1 + domain.length;
  }

  return results;
}

/**
 * Decode common HTML entities without complex regex backtracking.
 */
export function decodeBasicEntities(input) {
  if (!input || !input.includes('&')) return input || '';
  return input.replace(/&(?:#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z]{2,10});/g, (entity) => {
    const lower = entity.toLowerCase();
    switch (lower) {
      case '&amp;': return '&';
      case '&lt;': return '<';
      case '&gt;': return '>';
      case '&quot;': return '"';
      case '&#39;':
      case '&apos;': return "'";
      case '&nbsp;': return ' ';
      case '&mdash;': return '—';
      case '&ndash;': return '–';
      case '&copy;': return '©';
      default: {
        if (lower.startsWith('&#x')) {
          const cp = Number.parseInt(lower.slice(3, -1), 16);
          return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : entity;
        }
        if (lower.startsWith('&#')) {
          const cp = Number.parseInt(lower.slice(2, -1), 10);
          return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : entity;
        }
        return entity;
      }
    }
  });
}

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isTagNameChar(code) {
  return (
    isAsciiLetter(code) ||
    (code >= 48 && code <= 57) ||
    code === 45 || // -
    code === 95 || // _
    code === 58 // :
  );
}

function isWhitespace(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

/**
 * Parse attributes inside an opening HTML/XML tag in linear time O(k).
 * Returns a null-prototype dictionary mapping lowercased attr names to string values.
 */
export function parseTagAttributes(attrSlice) {
  const attrs = safeDict();
  const len = attrSlice.length;
  let i = 0;

  while (i < len) {
    while (i < len && (isWhitespace(attrSlice.charCodeAt(i)) || attrSlice[i] === '/')) {
      i++;
    }
    if (i >= len) break;

    // Skip standalone Liquid blocks inside tag headers: {% if cond %}attr="1"{% endif %}
    if (attrSlice[i] === '{' && (attrSlice[i + 1] === '%' || attrSlice[i + 1] === '{')) {
      const closer = attrSlice[i + 1] === '%' ? '%}' : '}}';
      const end = attrSlice.indexOf(closer, i + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }

    const nameStart = i;
    while (
      i < len &&
      !isWhitespace(attrSlice.charCodeAt(i)) &&
      attrSlice[i] !== '=' &&
      attrSlice[i] !== '/' &&
      attrSlice[i] !== '>'
    ) {
      i++;
    }
    const rawName = attrSlice.slice(nameStart, i).toLowerCase();
    if (!rawName) {
      i++;
      continue;
    }

    while (i < len && isWhitespace(attrSlice.charCodeAt(i))) i++;

    let value = '';
    if (i < len && attrSlice[i] === '=') {
      i++;
      while (i < len && isWhitespace(attrSlice.charCodeAt(i))) i++;
      if (i < len && (attrSlice[i] === '"' || attrSlice[i] === "'")) {
        const quote = attrSlice[i];
        i++;
        const valStart = i;
        while (i < len && attrSlice[i] !== quote) {
          i++;
        }
        value = attrSlice.slice(valStart, i);
        if (i < len && attrSlice[i] === quote) i++;
      } else {
        const valStart = i;
        while (i < len && !isWhitespace(attrSlice.charCodeAt(i)) && attrSlice[i] !== '>') {
          i++;
        }
        value = attrSlice.slice(valStart, i);
      }
    }

    if (!safeDictHas(attrs, rawName)) {
      safeDictSet(attrs, rawName, value);
    }
  }

  return attrs;
}

/**
 * Find the closing '>' of an HTML tag starting after '<tagName', respecting
 * quoted strings and Liquid {{ ... }} / {% ... %} delimiters. O(k) linear scan.
 */
function findTagClose(source, startIdx) {
  const len = source.length;
  let i = startIdx;
  let quote = 0;

  while (i < len) {
    const ch = source.charCodeAt(i);
    if (quote !== 0) {
      if (ch === quote) quote = 0;
      i++;
      continue;
    }
    if (ch === 34 || ch === 39) {
      // " or '
      quote = ch;
      i++;
      continue;
    }
    if (ch === 123 && i + 1 < len) {
      // '{'
      const next = source.charCodeAt(i + 1);
      if (next === 37 || next === 123) {
        // {% or {{
        const closer = next === 37 ? '%}' : '}}';
        const closePos = source.indexOf(closer, i + 2);
        if (closePos !== -1) {
          i = closePos + 2;
          continue;
        }
      }
    }
    if (ch === 62) {
      // '>'
      return i;
    }
    i++;
  }
  return -1;
}

/**
 * Single-pass linear-time HTML scanner (zero ReDoS risk).
 * Extracts:
 * - tags: all start/end/self-closing tags with attributes & line numbers
 * - scripts: { attrs, body, line, startOffset, endOffset }
 * - styles: { attrs, body, line, startOffset, endOffset }
 * - visibleText: concatenated text outside script/style/comments/head-metadata
 * - rawText: concatenated text outside script/style/comments (including title/head)
 */
export function scanHtmlDocument(html, { respectLiquid = false } = {}) {
  const lineOffsets = computeLineOffsets(html);
  const len = html.length;
  const tags = [];
  const scripts = [];
  const styles = [];
  const visibleParts = [];

  let i = 0;
  let inHead = false;
  let inTitle = false;
  let inNoScript = false;

  while (i < len) {
    // Skip Liquid comment blocks when scanning Shopify Liquid
    if (respectLiquid && html[i] === '{' && html[i + 1] === '%') {
      const endTag = html.indexOf('%}', i + 2);
      if (endTag !== -1) {
        const inner = html.slice(i + 2, endTag).replace(/^-|-$/g, '').trim();
        if (/^comment\b/.test(inner)) {
          const endCommentRe = /\{%-?\s*endcomment\s*-?%\}/g;
          endCommentRe.lastIndex = endTag + 2;
          const m = endCommentRe.exec(html);
          i = m ? m.index + m[0].length : len;
          continue;
        }
        i = endTag + 2;
        continue;
      }
    }

    const lt = html.indexOf('<', i);
    if (lt === -1) {
      if (!inHead && !inTitle && !inNoScript) {
        visibleParts.push(html.slice(i));
      }
      break;
    }

    if (lt > i && !inHead && !inTitle && !inNoScript) {
      visibleParts.push(html.slice(i, lt));
    }

    // HTML comment <!-- ... -->
    if (html.startsWith('<!--', lt)) {
      const endComment = html.indexOf('-->', lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }

    // CDATA or DOCTYPE / declaration
    if (html[lt + 1] === '!' || html[lt + 1] === '?') {
      const endDecl = html.indexOf('>', lt + 2);
      i = endDecl === -1 ? len : endDecl + 1;
      continue;
    }

    // Closing tag </name>
    if (html[lt + 1] === '/') {
      let nameStart = lt + 2;
      let nameEnd = nameStart;
      while (nameEnd < len && isTagNameChar(html.charCodeAt(nameEnd))) nameEnd++;
      const closeGt = html.indexOf('>', nameEnd);
      if (nameEnd > nameStart && closeGt !== -1) {
        const name = html.slice(nameStart, nameEnd).toLowerCase();
        const line = offsetToLine(lineOffsets, lt);
        tags.push({
          name,
          isClosing: true,
          isSelfClosing: false,
          attrs: safeDict(),
          startOffset: lt,
          endOffset: closeGt + 1,
          line,
        });
        if (name === 'head') inHead = false;
        if (name === 'title') inTitle = false;
        if (name === 'noscript') inNoScript = false;
        i = closeGt + 1;
        continue;
      }
      i = lt + 1;
      continue;
    }

    // Opening tag <name ...>
    if (lt + 1 < len && isAsciiLetter(html.charCodeAt(lt + 1))) {
      let nameEnd = lt + 2;
      while (nameEnd < len && isTagNameChar(html.charCodeAt(nameEnd))) nameEnd++;
      const name = html.slice(lt + 1, nameEnd).toLowerCase();
      const closeGt = findTagClose(html, nameEnd);
      if (closeGt === -1) {
        i = lt + 1;
        continue;
      }

      const rawAttrSlice = html.slice(nameEnd, closeGt);
      const trimmedAttr = rawAttrSlice.trimEnd();
      const isSelfClosing = trimmedAttr.endsWith('/');
      const attrs = parseTagAttributes(isSelfClosing ? trimmedAttr.slice(0, -1) : rawAttrSlice);
      const line = offsetToLine(lineOffsets, lt);

      const tagObj = {
        name,
        isClosing: false,
        isSelfClosing,
        attrs,
        startOffset: lt,
        endOffset: closeGt + 1,
        line,
      };
      tags.push(tagObj);

      if (name === 'head' && !isSelfClosing) inHead = true;
      if (name === 'title' && !isSelfClosing) inTitle = true;
      if (name === 'noscript' && !isSelfClosing) inNoScript = true;

      // Raw text blocks: <script> and <style>
      if ((name === 'script' || name === 'style') && !isSelfClosing) {
        const bodyStart = closeGt + 1;
        const lowerSlice = html.slice(bodyStart).toLowerCase();
        const closeMarker = `</${name}`;
        let searchPos = 0;
        let closeRel = -1;
        while (searchPos < lowerSlice.length) {
          const idx = lowerSlice.indexOf(closeMarker, searchPos);
          if (idx === -1) break;
          const after = lowerSlice.charCodeAt(idx + closeMarker.length);
          if (Number.isNaN(after) || after === 62 || isWhitespace(after) || after === 47) {
            closeRel = idx;
            break;
          }
          searchPos = idx + closeMarker.length;
        }

        if (closeRel !== -1) {
          const closeTagStart = bodyStart + closeRel;
          const closeTagGt = html.indexOf('>', closeTagStart + closeMarker.length);
          const body = html.slice(bodyStart, closeTagStart);
          const endOffset = closeTagGt === -1 ? len : closeTagGt + 1;
          const block = {
            name,
            attrs,
            body,
            line,
            startOffset: lt,
            endOffset,
          };
          if (name === 'script') scripts.push(block);
          else styles.push(block);

          tags.push({
            name,
            isClosing: true,
            isSelfClosing: false,
            attrs: safeDict(),
            startOffset: closeTagStart,
            endOffset,
            line: offsetToLine(lineOffsets, closeTagStart),
          });
          i = endOffset;
          continue;
        } else {
          // Unclosed script/style reaches EOF safely
          const body = html.slice(bodyStart);
          const block = { name, attrs, body, line, startOffset: lt, endOffset: len, unclosed: true };
          if (name === 'script') scripts.push(block);
          else styles.push(block);
          i = len;
          continue;
        }
      }

      i = closeGt + 1;
      continue;
    }

    // Bare '<' character (not a tag)
    if (!inHead && !inTitle && !inNoScript) {
      visibleParts.push('<');
    }
    i = lt + 1;
  }

  const visibleText = decodeBasicEntities(visibleParts.join(' '))
    .replace(/\s+/g, ' ')
    .trim();

  return {
    lineOffsets,
    lineCount: lineOffsets.length,
    tags,
    scripts,
    styles,
    visibleText,
  };
}

/**
 * Extract inner text of all non-nested elements matching a tag name (e.g. 'h1', 'button', 'a', 'title').
 */
export function extractElementsWithText(html, tags, targetTagName) {
  const target = targetTagName.toLowerCase();
  const elements = [];
  const stack = [];

  for (const tag of tags) {
    if (tag.name !== target) continue;
    if (!tag.isClosing) {
      if (tag.isSelfClosing) {
        elements.push({ tag, innerHtml: '', innerText: '' });
      } else {
        stack.push(tag);
      }
    } else if (stack.length > 0) {
      const openTag = stack.pop();
      const innerHtml = html.slice(openTag.endOffset, tag.startOffset);
      const innerText = stripTagsToText(innerHtml);
      elements.push({ tag: openTag, closeTag: tag, innerHtml, innerText });
    }
  }

  return elements;
}

/**
 * Strip HTML/XML tags from a string cleanly in O(n) time without catastrophic regexes.
 */
export function stripTagsToText(input) {
  if (!input) return '';
  let out = '';
  let i = 0;
  const len = input.length;
  while (i < len) {
    const ch = input[i];
    if (ch === '<') {
      const gt = input.indexOf('>', i + 1);
      if (gt === -1) break;
      out += ' ';
      i = gt + 1;
      continue;
    }
    out += ch;
    i++;
  }
  return decodeBasicEntities(out).replace(/\s+/g, ' ').trim();
}

/**
 * Linear-time Shopify Liquid / Klaviyo template tokenizer.
 * Tracks balanced/unbalanced `{{ ... }}` and `{% ... %}` delimiters,
 * handles `{% comment %}`, `{% raw %}`, and multi-line `{% liquid %}` tags.
 */
export function scanLiquidTokens(source) {
  const lineOffsets = computeLineOffsets(source);
  const tokens = [];
  const delimiterErrors = [];
  const len = source.length;

  let i = 0;
  let inRaw = false;
  let inComment = false;
  let rawStartLine = 0;
  let commentStartLine = 0;
  let singleBraceDepth = 0;

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    // Check for stray closing delimiters outside any open Liquid tag
    if (!inRaw && !inComment) {
      if (ch === '{' && next !== '{' && next !== '%') {
        singleBraceDepth++;
        i++;
        continue;
      }
      if (ch === '}' && singleBraceDepth > 0) {
        singleBraceDepth--;
        i++;
        continue;
      }
      if (ch === '}' && next === '}') {
        delimiterErrors.push({
          kind: 'unmatched_output_close',
          line: offsetToLine(lineOffsets, i),
          message: 'Unexpected closing Liquid output delimiter "}}" without a matching "{{".',
        });
        i += 2;
        continue;
      }
      if (ch === '%' && next === '}') {
        delimiterErrors.push({
          kind: 'unmatched_tag_close',
          line: offsetToLine(lineOffsets, i),
          message: 'Unexpected closing Liquid tag delimiter "%}" without a matching "{%".',
        });
        i += 2;
        continue;
      }
    }

    if (ch === '{' && (next === '%' || next === '{')) {
      const isTag = next === '%';
      const openLine = offsetToLine(lineOffsets, i);
      const closer = isTag ? '%}' : '}}';

      // Scan forward for closer while ignoring quotes and detecting nested unclosed opener
      let j = i + 2;
      let quote = 0;
      let closePos = -1;
      let nestedOpenPos = -1;

      while (j < len) {
        const c = source.charCodeAt(j);
        if (quote !== 0) {
          if (c === quote) quote = 0;
          j++;
          continue;
        }
        if (c === 34 || c === 39) {
          quote = c;
          j++;
          continue;
        }
        if (source[j] === closer[0] && source[j + 1] === closer[1]) {
          closePos = j;
          break;
        }
        // Detect nested opener indicating missing closer on previous delimiter
        if (
          !inRaw &&
          !inComment &&
          source[j] === '{' &&
          (source[j + 1] === '{' || source[j + 1] === '%')
        ) {
          nestedOpenPos = j;
          break;
        }
        j++;
      }

      if (closePos === -1) {
        if (!inRaw && !inComment) {
          delimiterErrors.push({
            kind: isTag ? 'unclosed_tag_delimiter' : 'unclosed_output_delimiter',
            line: openLine,
            message: isTag
              ? 'Unclosed Liquid tag delimiter "{%" (missing "%}").'
              : 'Unclosed Liquid output delimiter "{{" (missing "}}").',
          });
        }
        if (nestedOpenPos !== -1) {
          i = nestedOpenPos;
          continue;
        }
        break;
      }

      const rawInner = source.slice(i + 2, closePos);
      const content = rawInner.replace(/^-/, '').replace(/-$/, '').trim();

      if (inRaw) {
        if (isTag && /^endraw\b/.test(content)) {
          inRaw = false;
          tokens.push({ kind: 'tag', name: 'endraw', content, line: openLine, startOffset: i, endOffset: closePos + 2 });
        }
        i = closePos + 2;
        continue;
      }

      if (inComment) {
        if (isTag && /^endcomment\b/.test(content)) {
          inComment = false;
          tokens.push({ kind: 'tag', name: 'endcomment', content, line: openLine, startOffset: i, endOffset: closePos + 2 });
        }
        i = closePos + 2;
        continue;
      }

      if (isTag) {
        const nameMatch = content.match(/^([a-zA-Z_][a-zA-Z0-9_-]*)/);
        const tagName = nameMatch ? nameMatch[1].toLowerCase() : '';

        if (tagName === 'raw') {
          inRaw = true;
          rawStartLine = openLine;
          tokens.push({ kind: 'tag', name: 'raw', content, line: openLine, startOffset: i, endOffset: closePos + 2 });
        } else if (tagName === 'comment') {
          inComment = true;
          commentStartLine = openLine;
          tokens.push({ kind: 'tag', name: 'comment', content, line: openLine, startOffset: i, endOffset: closePos + 2 });
        } else if (tagName === 'liquid') {
          // Expand multi-line {% liquid ... %} statements
          const bodyAfterKeyword = content.slice('liquid'.length);
          const stmtLines = bodyAfterKeyword.split(/\r?\n/);
          let lineDelta = 0;
          for (const rawStmt of stmtLines) {
            const stmt = rawStmt.trim();
            if (stmt && !stmt.startsWith('#')) {
              const m = stmt.match(/^([a-zA-Z_][a-zA-Z0-9_-]*)/);
              const subName = m ? m[1].toLowerCase() : '';
              if (subName) {
                tokens.push({
                  kind: 'tag',
                  name: subName,
                  content: stmt,
                  line: openLine + lineDelta,
                  startOffset: i,
                  endOffset: closePos + 2,
                  fromLiquidTag: true,
                });
              }
            }
            lineDelta++;
          }
        } else {
          tokens.push({
            kind: 'tag',
            name: tagName,
            content,
            line: openLine,
            startOffset: i,
            endOffset: closePos + 2,
          });
        }
      } else {
        tokens.push({
          kind: 'output',
          name: 'output',
          content,
          line: openLine,
          startOffset: i,
          endOffset: closePos + 2,
        });
      }

      i = closePos + 2;
      continue;
    }

    i++;
  }

  if (inRaw) {
    delimiterErrors.push({
      kind: 'unclosed_block_tag',
      tag: 'raw',
      line: rawStartLine,
      message: 'Unclosed {% raw %} block (missing {% endraw %}).',
    });
  }
  if (inComment) {
    delimiterErrors.push({
      kind: 'unclosed_block_tag',
      tag: 'comment',
      line: commentStartLine,
      message: 'Unclosed {% comment %} block (missing {% endcomment %}).',
    });
  }

  return { lineOffsets, tokens, delimiterErrors };
}

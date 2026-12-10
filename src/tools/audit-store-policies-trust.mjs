/**
 * Tool 5: audit_store_policies_trust
 * Static Google Merchant Center (GMC) & buyer-trust completeness auditor for store policies.
 * 100% offline, deterministic, emits copy-ready recommended clauses for every gap.
 */

import {
  DomainError,
  assertTextInput,
  clampScore,
  findEmailsLinear,
  scoreToGrade,
  sortFindings,
  stripTagsToText,
} from '../lib/common.mjs';

const PLACEHOLDER_EMAIL_DOMAIN_RE = /(?:^|\.)(?:example\.com|example\.org|example\.net|yourdomain\.com|yourstore\.com|yourcompany\.com|store\.com|domain\.com|test\.com|changeme\.com|placeholder\.com|email\.com)$/i;
const PLACEHOLDER_TEXT_RE = /(?:\[\s*(?:insert|your|store|company|email|address|phone)[^\]]{0,100}\]|\{\{\s*(?:shop|store|company|email|address)[^}]{0,100}\}\}|123\s+main\s+st(?:reet)?\b|555[-.\s]?555[-.\s]?\d{4}|xxx[-.\s]?xxx[-.\s]?xxxx|lorem\s+ipsum)/i;

const HANDLING_TIME_RE = /\b(?:handling\s+time|processing\s+time|order\s+processing|processed\s+(?:within|in)\s+\d|ships?\s+(?:within|in)\s+\d|dispatched?\s+(?:within|in)\s+\d|fulfill(?:ed|ment)\s+(?:within|in)\s+\d|cut-?off\s+time)\b/i;
const TRANSIT_WINDOW_RE = /\b(?:transit\s+time|delivery\s+(?:time|window|takes|estimate|within)|arrives?\s+(?:within|in)\s+\d|standard\s+shipping(?:\s*[:\-–]|\s+takes|\s+is)?\s+\d|express\s+shipping(?:\s*[:\-–]|\s+takes|\s+is)?\s+\d|\d{1,3}[ \t]{0,3}(?:-|–|to)[ \t]{0,3}\d{1,3}\s+(?:business|working|calendar)?\s*days?\s+(?:delivery|transit|shipping)|delivered\s+(?:within|in)\s+\d)\b/i;
const SHIPPING_COST_RE = /\b(?:free\s+(?:standard\s+|express\s+)?shipping|shipping\s+(?:rate|cost|fee|is\s+\$|\$\d)|flat[- ]rate\s+shipping|calculated\s+at\s+checkout|\$\d+(?:\.\d{2})?\s+(?:flat|shipping))\b/i;
const INTL_CUSTOMS_RE = /\b(?:customs|duties|import\s+(?:tax|taxes|duties|fees)|tariffs?|vat\b|ddp\b|ddu\b|delivered\s+duty|international\s+(?:shipping|orders|customers))\b/i;

const RETURN_WINDOW_DAYS_RE = /\b(\d{1,3})\s*[- ]?(?:calendar\s+|business\s+)?days?\b/i;
const RETURN_WINDOW_CONTEXT_RE = /\b(?:within\s+\d{1,3}\s*(?:calendar\s+|business\s+)?days?|\d{1,3}[- ]day\s+(?:return|refund|exchange|guarantee)|final\s+sale|no\s+returns?\s+accepted|returns?\s+are\s+not\s+accepted)\b/i;
const RETURN_SHIPPING_FEE_RE = /\b(?:free\s+returns?|prepaid\s+return\s+label|return\s+shipping\s+(?:is\s+free|costs?|fees?|will\s+be\s+deducted)|customer\s+(?:is\s+responsible|pays)\s+for\s+return\s+shipping|buyer\s+(?:is\s+responsible|pays)\s+for\s+return|we\s+cover\s+return\s+shipping|restocking\s+fee)\b/i;
const REFUND_TIMELINE_RE = /\b(?:refund(?:s|ed)?\s+(?:are\s+|will\s+be\s+)?(?:processed|issued|credited|returned)\s+(?:within|in)\s+\d|within\s+\d+(?:\s*(?:-|–|to)\s*\d+)?\s+(?:business|working|calendar)?\s*days?\s+(?:of\s+receiving|to\s+your\s+original\s+payment|for\s+refund)|original\s+payment\s+method\s+within\s+\d)\b/i;

const PRIVACY_RIGHTS_RE = /\b(?:gdpr|ccpa|cpra|right\s+to\s+(?:delete|deletion|erasure|access|opt[- ]?out|be\s+forgotten)|do\s+not\s+sell|opt[- ]?out\s+of|request\s+(?:deletion|removal|access)\s+of\s+(?:your\s+)?(?:personal\s+)?data|data\s+subject\s+rights|delete\s+your\s+(?:personal\s+)?(?:data|information))\b/i;
const PRIVACY_COLLECTION_RE = /\b(?:cookies?|personal\s+information|collect\s+(?:information|data)|third[- ]?party|analytics|payment\s+processor|how\s+we\s+use)\b/i;

const PHONE_RE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/;
const ADDRESS_RE = /\b\d{1,6}\s+[A-Za-z0-9.\s]{2,40}\s+(?:St(?:reet)?|Ave(?:nue)?|Blvd|Boulevard|Rd|Road|Dr(?:ive)?|Ln|Lane|Way|Suite|Ste|Pkwy|Parkway|Court|Ct|Floor|Fl)\b/i;
const SUPPORT_HOURS_RE = /\b(?:mon(?:day)?\s*[-–to]+\s*fri(?:day)?|business\s+hours|support\s+hours|\d{1,2}\s*(?:am|pm)\s*[-–to]+\s*\d{1,2}\s*(?:am|pm))\b/i;

function normalizePolicyText(raw) {
  if (!raw) return '';
  return raw.includes('<') && raw.includes('>') ? stripTagsToText(raw) : raw.replace(/\s+/g, ' ').trim();
}

export function auditStorePoliciesTrust(args = {}) {
  const shippingIn = assertTextInput(args.shippingPolicy, 'shippingPolicy', { required: false });
  const returnIn = assertTextInput(args.returnPolicy, 'returnPolicy', { required: false });
  const privacyIn = assertTextInput(args.privacyPolicy, 'privacyPolicy', { required: false });
  const contactIn = assertTextInput(args.contactPage, 'contactPage', { required: false });

  if (!shippingIn.provided && !returnIn.provided && !privacyIn.provided && !contactIn.provided) {
    throw new DomainError(
      'EMPTY_INPUT',
      'Provide at least one non-empty policy string (shippingPolicy, returnPolicy, privacyPolicy, or contactPage).',
    );
  }

  const sellsInternationally = Boolean(args.sellsInternationally);

  const shippingText = normalizePolicyText(shippingIn.text);
  const returnText = normalizePolicyText(returnIn.text);
  const privacyText = normalizePolicyText(privacyIn.text);
  const contactText = normalizePolicyText(contactIn.text);
  const allCombinedText = [contactText, shippingText, returnText, privacyText].filter(Boolean).join('\n');

  const findings = [];
  const recommendedClauses = [];

  // 1. Shipping policy checks
  const hasHandlingTime = shippingIn.provided && HANDLING_TIME_RE.test(shippingText);
  const hasTransitWindow = shippingIn.provided && TRANSIT_WINDOW_RE.test(shippingText);
  const hasShippingCosts = shippingIn.provided && SHIPPING_COST_RE.test(shippingText);
  const hasIntlCustomsDisclosure = shippingIn.provided && INTL_CUSTOMS_RE.test(shippingText);

  if (!shippingIn.provided) {
    findings.push({
      severity: 'high',
      ruleId: 'POLICY_MISSING_SHIPPING',
      policy: 'shippingPolicy',
      message: 'Shipping policy text was not provided; Google Merchant Center requires transparent handling and delivery timelines.',
      fix: 'Publish a dedicated Shipping Policy page linked in the footer with processing times, carrier transit windows, and shipping fees.',
    });
    recommendedClauses.push({
      id: 'CLAUSE_SHIPPING_FULL',
      policy: 'shippingPolicy',
      title: 'Complete Shipping & Delivery Disclosure',
      clause:
        'Order Processing: In-stock orders are processed and dispatched within 1–2 business days (Monday–Friday, excluding holidays). Domestic Delivery: Standard shipping arrives in 3–5 business days ($5.95 flat rate, or free on orders over $50); Express shipping arrives in 1–2 business days ($14.95). Tracking numbers are emailed automatically upon dispatch.',
    });
  } else {
    if (!hasHandlingTime) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_SHIPPING_MISSING_HANDLING_TIME',
        policy: 'shippingPolicy',
        message: 'Shipping policy does not clearly specify order handling / processing time (e.g. 1–2 business days).',
        fix: 'State exact order processing/handling time and daily fulfillment cutoff so GMC shipping settings match storefront copy.',
      });
      recommendedClauses.push({
        id: 'CLAUSE_HANDLING_TIME',
        policy: 'shippingPolicy',
        title: 'Order Handling & Processing Time',
        clause:
          'Handling Time: All orders are processed within 1–2 business days (orders placed before 2:00 PM EST Monday–Friday ship the same business day).',
      });
    }
    if (!hasTransitWindow) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_SHIPPING_MISSING_TRANSIT_WINDOW',
        policy: 'shippingPolicy',
        message: 'Shipping policy is missing an explicit carrier transit / delivery window in days.',
        fix: 'Specify estimated transit days for each shipping tier (e.g. Standard: 3–5 business days, Express: 1–2 business days).',
      });
      recommendedClauses.push({
        id: 'CLAUSE_TRANSIT_WINDOW',
        policy: 'shippingPolicy',
        title: 'Estimated Transit Delivery Window',
        clause:
          'Estimated Transit Time: Standard domestic delivery takes 3–5 business days after dispatch; Express delivery takes 1–2 business days.',
      });
    }
    if (!hasShippingCosts) {
      findings.push({
        severity: 'low',
        ruleId: 'POLICY_SHIPPING_MISSING_COST_INFO',
        policy: 'shippingPolicy',
        message: 'Shipping policy does not state shipping rates, flat fees, or a free-shipping threshold.',
        fix: 'Publish clear shipping rates (or free-shipping minimum order value) before checkout to reduce cart abandonment and GMC disapprovals.',
      });
    }
    if (sellsInternationally && !hasIntlCustomsDisclosure) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_MISSING_INTL_CUSTOMS_DISCLOSURE',
        policy: 'shippingPolicy',
        message: 'Store sells internationally, but shipping policy lacks customs, duties, VAT, or import-tax responsibility disclosure.',
        fix: 'Explicitly clarify whether international orders ship DDP (duties & taxes included at checkout) or DDU (recipient pays import duties/VAT on delivery).',
      });
      recommendedClauses.push({
        id: 'CLAUSE_INTL_CUSTOMS',
        policy: 'shippingPolicy',
        title: 'International Customs, Duties & Import Taxes',
        clause:
          'International Shipping & Customs: International orders typically arrive within 7–14 business days. Applicable import duties, customs fees, and local VAT are either calculated transparently at checkout (DDP) or are the responsibility of the recipient upon delivery depending on destination country.',
      });
    }
  }

  // 2. Return & Refund policy checks
  const hasReturnWindow = returnIn.provided && RETURN_WINDOW_CONTEXT_RE.test(returnText);
  let returnWindowDays = null;
  if (hasReturnWindow) {
    const dayMatch = returnText.match(RETURN_WINDOW_DAYS_RE);
    if (dayMatch) {
      returnWindowDays = Number(dayMatch[1]);
    }
  }
  const hasReturnShippingResponsibility = returnIn.provided && RETURN_SHIPPING_FEE_RE.test(returnText);
  const hasRefundTimeline = returnIn.provided && REFUND_TIMELINE_RE.test(returnText);

  if (!returnIn.provided) {
    findings.push({
      severity: 'critical',
      ruleId: 'POLICY_MISSING_RETURN',
      policy: 'returnPolicy',
      message: 'Return & refund policy was not provided; this is a mandatory Google Merchant Center approval requirement.',
      fix: 'Publish a visible Return & Refund Policy specifying eligibility window (days), return shipping fee responsibility, and refund processing timeline.',
    });
    recommendedClauses.push({
      id: 'CLAUSE_RETURN_FULL',
      policy: 'returnPolicy',
      title: 'GMC-Compliant 30-Day Return & Refund Policy',
      clause:
        '30-Day Return Window: Unused items in original packaging may be returned within 30 days of delivery. Return Shipping: We provide a prepaid return label for defective/damaged items; standard change-of-mind returns deduct a $6.95 return label fee (or are free for exchanges). Refunds: Approved refunds are issued to your original payment method within 5–7 business days of receiving the return.',
    });
  } else {
    if (!hasReturnWindow) {
      findings.push({
        severity: 'critical',
        ruleId: 'POLICY_RETURN_MISSING_WINDOW',
        policy: 'returnPolicy',
        message: 'Return policy does not specify an explicit return window length (e.g. 30 days from delivery) or final-sale rule.',
        fix: 'State the exact number of calendar days buyers have to initiate a return after delivery.',
      });
      recommendedClauses.push({
        id: 'CLAUSE_RETURN_WINDOW',
        policy: 'returnPolicy',
        title: 'Explicit Return Window',
        clause:
          'Return Window: You may request a return or exchange within 30 calendar days of order delivery for unused items in original condition and packaging.',
      });
    }
    if (!hasReturnShippingResponsibility) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_RETURN_MISSING_FEE_RESPONSIBILITY',
        policy: 'returnPolicy',
        message: 'Return policy does not clearly specify who pays return shipping fees (free prepaid label vs buyer-paid / restocking fee).',
        fix: 'Explicitly disclose whether return shipping is free or paid by the customer (including any restocking fee) to meet GMC return policy requirements.',
      });
      recommendedClauses.push({
        id: 'CLAUSE_RETURN_SHIPPING_FEE',
        policy: 'returnPolicy',
        title: 'Return Shipping Fee Responsibility',
        clause:
          'Return Shipping Fees: Return shipping is free via a prepaid label for damaged, defective, or incorrect items. For buyer-remorse returns, customers are responsible for return shipping costs (no restocking fee applies).',
      });
    }
    if (!hasRefundTimeline) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_RETURN_MISSING_REFUND_TIMELINE',
        policy: 'returnPolicy',
        message: 'Return policy does not specify how many business days refunds take to process after receipt.',
        fix: 'Add a concrete refund turnaround commitment (e.g. "within 5–7 business days to your original payment method").',
      });
      recommendedClauses.push({
        id: 'CLAUSE_REFUND_TIMELINE',
        policy: 'returnPolicy',
        title: 'Refund Turnaround Timeframe',
        clause:
          'Refund Processing: Once your returned item is received and inspected, your refund will be issued to your original payment method within 5–7 business days.',
      });
    }
  }

  // 3. Contact & Merchant Identity checks (anti-Misrepresentation)
  const rawEmailMatches = findEmailsLinear(allCombinedText, 200).map((e) => e.toLowerCase());
  const uniqueEmails = [...new Set(rawEmailMatches)];
  const placeholderEmails = uniqueEmails.filter((email) => {
    const domain = email.split('@')[1] || '';
    return PLACEHOLDER_EMAIL_DOMAIN_RE.test(domain) || email.startsWith('placeholder@') || email.startsWith('yourname@');
  });
  const realEmails = uniqueEmails.filter((e) => !placeholderEmails.includes(e));

  const hasPlaceholderText = PLACEHOLDER_TEXT_RE.test(allCombinedText);
  const hasPlaceholderContact = placeholderEmails.length > 0 || hasPlaceholderText;
  const hasSupportEmail = realEmails.length > 0;
  const hasPhone = PHONE_RE.test(allCombinedText) && !/555[-.\s]?555[-.\s]?\d{4}/.test(allCombinedText);
  const hasPhysicalAddress = ADDRESS_RE.test(allCombinedText) && !/123\s+main\s+st/i.test(allCombinedText);
  const hasSupportHours = SUPPORT_HOURS_RE.test(allCombinedText);
  const hasPhoneOrAddress = hasPhone || hasPhysicalAddress;

  if (hasPlaceholderContact) {
    findings.push({
      severity: 'critical',
      ruleId: 'POLICY_PLACEHOLDER_CONTACT_DETECTED',
      policy: 'contactPage',
      message: `Placeholder contact details detected (${placeholderEmails.length > 0 ? placeholderEmails.join(', ') : 'template bracket / dummy phone or address'}), which triggers automatic Google Merchant Center Misrepresentation suspensions.`,
      fix: 'Replace all template placeholders (example.com, [Insert ...], 555-555-xxxx, 123 Main St) with verified business contact details matching your GMC Business Information.',
    });
  }

  if (!hasSupportEmail) {
    findings.push({
      severity: 'critical',
      ruleId: 'POLICY_MISSING_SUPPORT_EMAIL',
      policy: 'contactPage',
      message: 'No valid, non-placeholder customer support email address detected across contact or policy pages.',
      fix: 'Publish a monitored domain-branded support email (e.g. support@yourbrand.com) on your Contact page and inside Shipping/Return policies.',
    });
    recommendedClauses.push({
      id: 'CLAUSE_CONTACT_BLOCK',
      policy: 'contactPage',
      title: 'GMC-Compliant Merchant Contact Block',
      clause:
        'Customer Support: Email support@yourbrand.com (average response within 1 business day) or call +1 (XXX) XXX-XXXX, Monday–Friday 9:00 AM–5:00 PM EST. Business Address: [Registered Legal Entity Name], [Street Address, Suite, City, State, ZIP, Country].',
    });
  } else if (!contactIn.provided || !hasPhoneOrAddress) {
    findings.push({
      severity: 'medium',
      ruleId: 'POLICY_MISSING_PHYSICAL_OR_PHONE_CONTACT',
      policy: 'contactPage',
      message: 'Merchant contact details lack a verified physical business address or customer support phone number (GMC requires at least two contact channels).',
      fix: 'Add your registered business mailing address, support hours, and/or customer service phone number on your Contact page and footer.',
    });
    if (!recommendedClauses.some((c) => c.id === 'CLAUSE_CONTACT_BLOCK')) {
      recommendedClauses.push({
        id: 'CLAUSE_CONTACT_ADDRESS_PHONE',
        policy: 'contactPage',
        title: 'Business Address & Support Hours',
        clause:
          'Business Address & Hours: [Registered Business Name], [Street Address, City, State, Postal Code]. Customer support is available Monday–Friday, 9:00 AM–5:00 PM EST via email or phone.',
      });
    }
  }

  // 4. Privacy Policy (GDPR / CCPA)
  const hasGdprCcpaRights = privacyIn.provided && PRIVACY_RIGHTS_RE.test(privacyText);
  const hasCollectionDisclosure = privacyIn.provided && PRIVACY_COLLECTION_RE.test(privacyText);

  if (!privacyIn.provided) {
    findings.push({
      severity: 'high',
      ruleId: 'POLICY_MISSING_PRIVACY',
      policy: 'privacyPolicy',
      message: 'Privacy policy text was not provided.',
      fix: 'Publish a Privacy Policy detailing data collection, cookies/ad pixels, and GDPR/CCPA data access, deletion, and opt-out rights.',
    });
    recommendedClauses.push({
      id: 'CLAUSE_PRIVACY_RIGHTS',
      policy: 'privacyPolicy',
      title: 'GDPR & CCPA/CPRA Privacy Rights Clause',
      clause:
        'Your Privacy Rights (GDPR & CCPA/CPRA): Depending on your jurisdiction, you have the right to request access to, correction of, or deletion of your personal data, and to opt out of targeted advertising or the sale/sharing of personal information. Submit requests at any time by emailing our privacy team or using our "Your Privacy Choices" footer link.',
    });
  } else {
    if (!hasGdprCcpaRights) {
      findings.push({
        severity: 'high',
        ruleId: 'POLICY_PRIVACY_MISSING_RIGHTS_MARKERS',
        policy: 'privacyPolicy',
        message: 'Privacy policy is missing explicit GDPR/CCPA consumer rights markers (opt-out, deletion/erasure, or data access requests).',
        fix: 'Add a dedicated "Your Privacy Rights" section describing how shoppers can request data deletion or opt out of targeted advertising.',
      });
      recommendedClauses.push({
        id: 'CLAUSE_PRIVACY_RIGHTS',
        policy: 'privacyPolicy',
        title: 'GDPR & CCPA/CPRA Data Rights & Opt-Out Clause',
        clause:
          'Your Privacy Rights: You may request access to, correction of, or deletion of your personal information, or opt out of marketing and targeted advertising ("Do Not Sell or Share My Personal Information"), by emailing our support team. We verify and fulfill requests within statutory timelines.',
      });
    }
    if (!hasCollectionDisclosure) {
      findings.push({
        severity: 'low',
        ruleId: 'POLICY_PRIVACY_MISSING_COLLECTION_DISCLOSURE',
        policy: 'privacyPolicy',
        message: 'Privacy policy does not clearly explain cookies, analytics, or third-party payment/fulfillment data sharing.',
        fix: 'Disclose what personal information is collected at checkout and which categories of third-party providers (payments, shipping carriers, analytics) process it.',
      });
    }
  }

  // Deterministic score calculation
  const penaltyByRule = {
    POLICY_PLACEHOLDER_CONTACT_DETECTED: 25,
    POLICY_MISSING_SUPPORT_EMAIL: 20,
    POLICY_MISSING_RETURN: 22,
    POLICY_RETURN_MISSING_WINDOW: 18,
    POLICY_MISSING_SHIPPING: 18,
    POLICY_SHIPPING_MISSING_HANDLING_TIME: 10,
    POLICY_SHIPPING_MISSING_TRANSIT_WINDOW: 10,
    POLICY_MISSING_INTL_CUSTOMS_DISCLOSURE: 10,
    POLICY_RETURN_MISSING_FEE_RESPONSIBILITY: 10,
    POLICY_RETURN_MISSING_REFUND_TIMELINE: 10,
    POLICY_MISSING_PRIVACY: 14,
    POLICY_PRIVACY_MISSING_RIGHTS_MARKERS: 10,
    POLICY_MISSING_PHYSICAL_OR_PHONE_CONTACT: 6,
    POLICY_SHIPPING_MISSING_COST_INFO: 3,
    POLICY_PRIVACY_MISSING_COLLECTION_DISCLOSURE: 3,
  };

  let totalPenalty = 0;
  for (const f of findings) {
    totalPenalty += penaltyByRule[f.ruleId] ?? 5;
  }

  const score = clampScore(100 - totalPenalty);
  const grade = scoreToGrade(score);
  const sortedFindings = sortFindings(findings);

  const hasCriticalBlocker = sortedFindings.some((f) => f.severity === 'critical');
  const hasHighGmcBlocker = sortedFindings.some(
    (f) =>
      f.severity === 'high' &&
      [
        'POLICY_MISSING_SHIPPING',
        'POLICY_SHIPPING_MISSING_HANDLING_TIME',
        'POLICY_SHIPPING_MISSING_TRANSIT_WINDOW',
        'POLICY_MISSING_INTL_CUSTOMS_DISCLOSURE',
        'POLICY_RETURN_MISSING_FEE_RESPONSIBILITY',
        'POLICY_RETURN_MISSING_REFUND_TIMELINE',
      ].includes(f.ruleId),
  );

  let gmcReadiness = 'incomplete';
  if (!hasCriticalBlocker && !hasHighGmcBlocker && score >= 85) {
    gmcReadiness = 'ready';
  } else if (score >= 50 && !hasPlaceholderContact && (shippingIn.provided || returnIn.provided)) {
    gmcReadiness = 'needs_fixes';
  }

  const coverage = {
    shipping: {
      provided: shippingIn.provided,
      hasHandlingTime,
      hasTransitWindow,
      hasShippingCosts,
      hasIntlCustomsDisclosure: sellsInternationally ? hasIntlCustomsDisclosure : null,
    },
    returns: {
      provided: returnIn.provided,
      hasReturnWindow,
      returnWindowDays,
      hasReturnShippingResponsibility,
      hasRefundTimeline,
    },
    privacy: {
      provided: privacyIn.provided,
      hasGdprCcpaRights,
      hasCollectionDisclosure,
    },
    contact: {
      provided: contactIn.provided,
      hasSupportEmail,
      hasPlaceholderContact,
      hasPhone,
      hasPhysicalAddress,
      hasSupportHours,
      detectedEmails: realEmails,
      placeholderEmails,
    },
  };

  const structured = {
    score,
    grade,
    gmcReadiness,
    sellsInternationally,
    coverage,
    findings: sortedFindings,
    recommendedClauses,
  };

  const topFindingsText =
    sortedFindings.length === 0
      ? 'All GMC and buyer-trust policy checks passed.'
      : sortedFindings
          .slice(0, 6)
          .map((f) => `- [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`)
          .join('\n');

  const summaryText = [
    `Store Policies & GMC Trust Audit: Score ${score}/100 (Grade ${grade}) · GMC Readiness: ${gmcReadiness.toUpperCase()}`,
    `Coverage: Shipping=${shippingIn.provided} (handling=${hasHandlingTime}, transit=${hasTransitWindow}), Returns=${returnIn.provided} (window=${returnWindowDays ?? hasReturnWindow}, feeRule=${hasReturnShippingResponsibility}, refundTime=${hasRefundTimeline}), Privacy=${privacyIn.provided} (rights=${hasGdprCcpaRights}), ContactEmail=${hasSupportEmail} (placeholder=${hasPlaceholderContact}).`,
    `Findings (${sortedFindings.length}) · Recommended Clauses (${recommendedClauses.length}):\n${topFindingsText}`,
  ].join('\n');

  return { summaryText, structured };
}

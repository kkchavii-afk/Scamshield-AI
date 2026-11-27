import 'dotenv/config';
import express from 'express';
import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import type {
  AppSecuritySettings,
  AuthSessionInfo,
  CybercrimeHotspot,
  CybercrimeRiskLevel,
  EmailVerificationResult,
  GmailCheckResponse,
  GmailMessagePreview,
  GmailSecurityAlertItem,
  LanguageCode,
  PaymentCheckResult,
  PaymentMethod,
  PaymentRegistryRecord,
  PhoneAnatomy,
  ReceiverVerdict,
  ScamDnaFingerprint,
  ScanAnalysisResult,
  ScanMode,
  SpamAssessment,
  SpamCategory,
  UrlAnatomy,
} from './src/types/scam.ts';
import {
  DEFAULT_APP_SETTINGS,
  SEED_CYBERCRIME_HOTSPOTS,
  SEED_PAYMENT_REGISTRY,
} from './src/data/threatMapAndPayments.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const OWNER_EMAIL = 'kkchavii@gmail.com';

const LANGUAGE_NAMES: Record<LanguageCode, string> = {
  en: 'English',
  hi: 'Hindi (हिन्दी)',
  es: 'Spanish (Español)',
  fr: 'French (Français)',
  ar: 'Arabic (العربية)',
  pt: 'Portuguese (Português)',
  bn: 'Bengali (বাংলা)',
  ta: 'Tamil (தமிழ்)',
  de: 'German (Deutsch)',
  zh: 'Simplified Chinese (中文)',
};

const COUNTRY_PREFIXES: Array<[string, string]> = [
  ['1800', 'United States / Canada (Toll-Free)'],
  ['1888', 'United States / Canada (Toll-Free)'],
  ['1877', 'United States / Canada (Toll-Free)'],
  ['1866', 'United States / Canada (Toll-Free)'],
  ['1855', 'United States / Canada (Toll-Free)'],
  ['1844', 'United States / Canada (Toll-Free)'],
  ['1833', 'United States / Canada (Toll-Free)'],
  ['1900', 'United States / Canada (Premium Rate)'],
  ['880', 'Bangladesh'],
  ['881', 'Global Mobile Satellite System'],
  ['882', 'International Networks (High-Risk Callback Prefix)'],
  ['883', 'International Networks (VoIP / Global)'],
  ['886', 'Taiwan'],
  ['971', 'United Arab Emirates'],
  ['966', 'Saudi Arabia'],
  ['965', 'Kuwait'],
  ['974', 'Qatar'],
  ['968', 'Oman'],
  ['973', 'Bahrain'],
  ['972', 'Israel'],
  ['962', 'Jordan'],
  ['961', 'Lebanon'],
  ['977', 'Nepal'],
  ['960', 'Maldives'],
  ['852', 'Hong Kong'],
  ['853', 'Macau'],
  ['855', 'Cambodia'],
  ['856', 'Laos'],
  ['673', 'Brunei'],
  ['351', 'Portugal'],
  ['352', 'Luxembourg'],
  ['353', 'Ireland'],
  ['354', 'Iceland'],
  ['358', 'Finland'],
  ['380', 'Ukraine'],
  ['420', 'Czech Republic'],
  ['421', 'Slovakia'],
  ['234', 'Nigeria'],
  ['233', 'Ghana'],
  ['254', 'Kenya'],
  ['255', 'Tanzania'],
  ['256', 'Uganda'],
  ['212', 'Morocco'],
  ['213', 'Algeria'],
  ['216', 'Tunisia'],
  ['91', 'India'],
  ['92', 'Pakistan'],
  ['93', 'Afghanistan'],
  ['94', 'Sri Lanka'],
  ['95', 'Myanmar'],
  ['98', 'Iran'],
  ['90', 'Turkey'],
  ['86', 'China'],
  ['84', 'Vietnam'],
  ['82', 'South Korea'],
  ['81', 'Japan'],
  ['66', 'Thailand'],
  ['65', 'Singapore'],
  ['64', 'New Zealand'],
  ['63', 'Philippines'],
  ['62', 'Indonesia'],
  ['61', 'Australia'],
  ['60', 'Malaysia'],
  ['58', 'Venezuela'],
  ['57', 'Colombia'],
  ['56', 'Chile'],
  ['55', 'Brazil'],
  ['54', 'Argentina'],
  ['52', 'Mexico'],
  ['51', 'Peru'],
  ['49', 'Germany'],
  ['48', 'Poland'],
  ['47', 'Norway'],
  ['46', 'Sweden'],
  ['45', 'Denmark'],
  ['44', 'United Kingdom'],
  ['43', 'Austria'],
  ['41', 'Switzerland'],
  ['40', 'Romania'],
  ['39', 'Italy'],
  ['36', 'Hungary'],
  ['34', 'Spain'],
  ['33', 'France'],
  ['32', 'Belgium'],
  ['31', 'Netherlands'],
  ['30', 'Greece'],
  ['27', 'South Africa'],
  ['20', 'Egypt'],
  ['7', 'Russia / Kazakhstan'],
  ['1', 'United States / Canada'],
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rebrand.ly',
  'shorturl.at',
  'rb.gy',
  'tiny.cc',
]);

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function resolveLanguage(raw: unknown): LanguageCode {
  if (typeof raw === 'string' && raw in LANGUAGE_NAMES) {
    return raw as LanguageCode;
  }
  return 'en';
}

function inspectUrlSafely(rawInput: string): UrlAnatomy | { error: string } {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { error: 'Please enter a website URL to inspect.' };
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      error: 'The entered text does not look like a valid web address. Please check the URL format and try again.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      error: `Unsupported URL scheme (${parsed.protocol}). Only http:// and https:// web links can be inspected.`,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length >= 2 ? labels[labels.length - 1] : '';
  const subdomain = labels.length > 2 ? labels.slice(0, -2).join('.') : '';

  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const isIpv6 = hostname.startsWith('[') || hostname.includes(':');
  const hasIpLiteral = isIpv4 || isIpv6;
  const hasPunycode = labels.some((part) => part.startsWith('xn--'));
  const hasAtSymbol = trimmed.includes('@');
  const usesHttp = hasExplicitScheme && parsed.protocol === 'http:';
  const hasUnusualPort = Boolean(parsed.port && parsed.port !== '80' && parsed.port !== '443');
  const isUrlShortener = URL_SHORTENERS.has(hostname);

  const lexicalFlags: string[] = [];
  if (usesHttp) {
    lexicalFlags.push('Unencrypted HTTP protocol (no TLS/HTTPS)');
  }
  if (!hasExplicitScheme) {
    lexicalFlags.push('No protocol specified in input; inspected structure statically as HTTPS');
  }
  if (hasIpLiteral) {
    lexicalFlags.push('Uses a raw IP address instead of a registered domain name');
  }
  if (hasPunycode) {
    lexicalFlags.push('Contains Punycode (xn--) characters that may disguise lookalike letters');
  }
  if (hasAtSymbol) {
    lexicalFlags.push('Contains "@" symbol, which can obscure the actual destination host');
  }
  if (hasUnusualPort) {
    lexicalFlags.push(`Specifies non-standard port :${parsed.port}`);
  }
  if (isUrlShortener) {
    lexicalFlags.push('Uses a URL shortener that hides the final destination');
  }
  if (labels.length >= 4) {
    lexicalFlags.push(`Deep subdomain nesting (${labels.length - 2} subdomain levels)`);
  }
  if (trimmed.length > 100) {
    lexicalFlags.push(`Long URL (${trimmed.length} characters) often used to hide deceptive paths`);
  }
  if (hostname.includes('--') || (hostname.match(/-/g)?.length ?? 0) >= 3) {
    lexicalFlags.push('Multiple hyphens in domain name, common in brand impersonation domains');
  }

  return {
    normalizedUrl: parsed.toString(),
    protocol: parsed.protocol.replace(':', ''),
    hostname,
    tld,
    subdomain,
    path: `${parsed.pathname}${parsed.search}`,
    hasIpLiteral,
    hasPunycode,
    hasAtSymbol,
    usesHttp,
    hasUnusualPort,
    isUrlShortener,
    urlLength: trimmed.length,
    lexicalFlags,
  };
}

interface PhoneReputationRecord {
  suspiciousCallReportsCount: number;
  totalScansCount: number;
  lastFlaggedAt?: string;
}

const PHONE_STATS_PATH = '/tmp/scamshield-phone-stats.json';
const phoneStatsStore = new Map<string, PhoneReputationRecord>();

function loadPhoneStatsStore(): void {
  try {
    if (!fs.existsSync(PHONE_STATS_PATH)) return;
    const raw = fs.readFileSync(PHONE_STATS_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Record<string, PhoneReputationRecord>;
    if (parsed && typeof parsed === 'object') {
      for (const [key, val] of Object.entries(parsed)) {
        if (
          val &&
          typeof val.suspiciousCallReportsCount === 'number' &&
          typeof val.totalScansCount === 'number'
        ) {
          phoneStatsStore.set(key, {
            suspiciousCallReportsCount: Math.max(0, Math.floor(val.suspiciousCallReportsCount)),
            totalScansCount: Math.max(0, Math.floor(val.totalScansCount)),
            ...(typeof val.lastFlaggedAt === 'string' ? { lastFlaggedAt: val.lastFlaggedAt } : {}),
          });
        }
      }
    }
  } catch {
    // Ignore unreadable stats cache
  }
}

function persistPhoneStatsStore(): void {
  try {
    const obj: Record<string, PhoneReputationRecord> = {};
    for (const [key, val] of phoneStatsStore.entries()) {
      obj[key] = val;
    }
    fs.writeFileSync(PHONE_STATS_PATH, JSON.stringify(obj, null, 2), 'utf8');
  } catch {
    // Ignore filesystem errors in ephemeral runtimes
  }
}

loadPhoneStatsStore();

function normalizePhoneStatsKey(digits: string): string {
  return digits.replace(/\D/g, '').replace(/^00/, '');
}

function recordPhoneScanStats(statsKey: string, flaggedSuspicious: boolean): PhoneReputationRecord {
  const current = phoneStatsStore.get(statsKey) ?? {
    suspiciousCallReportsCount: 0,
    totalScansCount: 0,
  };
  const next: PhoneReputationRecord = {
    totalScansCount: current.totalScansCount + 1,
    suspiciousCallReportsCount: flaggedSuspicious
      ? current.suspiciousCallReportsCount + 1
      : current.suspiciousCallReportsCount,
    lastFlaggedAt: flaggedSuspicious ? new Date().toISOString() : current.lastFlaggedAt,
  };
  phoneStatsStore.set(statsKey, next);
  persistPhoneStatsStore();
  return next;
}

function incrementManualPhoneReport(statsKey: string): PhoneReputationRecord {
  const current = phoneStatsStore.get(statsKey) ?? {
    suspiciousCallReportsCount: 0,
    totalScansCount: 0,
  };
  const next: PhoneReputationRecord = {
    totalScansCount: Math.max(current.totalScansCount, 1),
    suspiciousCallReportsCount: current.suspiciousCallReportsCount + 1,
    lastFlaggedAt: new Date().toISOString(),
  };
  phoneStatsStore.set(statsKey, next);
  persistPhoneStatsStore();
  return next;
}

function detectCountryFromDigits(digits: string, hasExplicitPlusOr00: boolean): {
  callingCode: string;
  countryName: string;
} {
  if (!hasExplicitPlusOr00) {
    return {
      callingCode: '',
      countryName: 'Not specified (select a country or add + prefix like +1, +91, +44)',
    };
  }

  const normalized = digits.startsWith('00') ? digits.slice(2) : digits;
  for (const [prefix, country] of COUNTRY_PREFIXES) {
    if (normalized.startsWith(prefix)) {
      const displayCode = prefix.length === 4 && prefix.startsWith('1') ? '+1' : `+${prefix}`;
      return {
        callingCode: displayCode,
        countryName: country,
      };
    }
  }

  return {
    callingCode: `+${normalized.slice(0, 3)}`,
    countryName: 'Unrecognized international prefix',
  };
}

function inspectPhoneSafely(
  rawInput: string,
  countryDialCode?: string,
  countryNameOverride?: string
): PhoneAnatomy | { error: string } {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { error: 'Please enter a suspicious phone number and optional call/message details.' };
  }

  const phoneMatch = trimmed.match(/(\+?\d[\d\s().-]{3,}\d)/);
  const matchedSegment = phoneMatch ? phoneMatch[1] : trimmed;
  let extractedDigits = matchedSegment.replace(/\D/g, '');

  if (extractedDigits.length < 4) {
    return {
      error: 'Please include a valid phone number or short code (at least 4 digits) to inspect.',
    };
  }

  const inputHasPlusOr00 = /^\s*\+/.test(matchedSegment) || /^00\d+/.test(extractedDigits);
  const cleanDialDigits = (countryDialCode || '').replace(/\D/g, '');
  const isShortCode = extractedDigits.length >= 4 && extractedDigits.length <= 6 && !cleanDialDigits;

  let hasCountryCode = inputHasPlusOr00;
  let callingCode = '';
  let countryName = '';
  let formattedE164 = extractedDigits;

  if (!inputHasPlusOr00 && cleanDialDigits) {
    const localDigits = extractedDigits.replace(/^0+/, '') || extractedDigits;
    extractedDigits = `${cleanDialDigits}${localDigits}`;
    hasCountryCode = true;
    callingCode = `+${cleanDialDigits}`;
    countryName =
      (countryNameOverride && countryNameOverride.trim()) ||
      detectCountryFromDigits(extractedDigits, true).countryName;
    formattedE164 = `+${cleanDialDigits} ${localDigits}`;
  } else {
    const detected = detectCountryFromDigits(extractedDigits, hasCountryCode);
    callingCode = detected.callingCode;
    countryName =
      hasCountryCode && countryNameOverride && countryNameOverride.trim() && !detected.countryName.startsWith('Unrecognized')
        ? detected.countryName
        : detected.countryName;
    const normalized = extractedDigits.startsWith('00') ? extractedDigits.slice(2) : extractedDigits;
    if (hasCountryCode && callingCode) {
      const ccDigits = callingCode.replace(/\D/g, '');
      const rest = normalized.startsWith(ccDigits) ? normalized.slice(ccDigits.length) : normalized;
      formattedE164 = `${callingCode} ${rest}`.trim();
    } else {
      formattedE164 = extractedDigits;
    }
  }

  let numberType = 'Standard Mobile / Landline Format';
  if (isShortCode) {
    numberType = 'SMS Short Code (4–6 digits)';
  } else if (/^\+?(881|882|883)/.test(formattedE164.replace(/\s+/g, ''))) {
    numberType = 'International Satellite / Special Network';
  } else if (/^1?(800|888|877|866|855|844|833)/.test(extractedDigits)) {
    numberType = 'Toll-Free Service Pattern';
  } else if (/^1?900/.test(extractedDigits)) {
    numberType = 'Premium-Rate Toll Pattern';
  }

  const structuralFlags: string[] = [];
  if (isShortCode) {
    structuralFlags.push('Short code number (4–6 digits) — legitimate services use them, but scammers also abuse bulk SMS gateways');
  }
  if (/^\+?(881|882|883)/.test(formattedE164.replace(/\s+/g, ''))) {
    structuralFlags.push('International satellite/special network prefix (+881/+882/+883), frequently linked to missed-call callback scams');
  }
  if (/^1?900/.test(extractedDigits)) {
    structuralFlags.push('Matches 900-series premium-rate toll pattern');
  }
  if (extractedDigits.length > 15) {
    structuralFlags.push('Exceeds standard 15-digit E.164 international phone number length');
  }
  if (trimmed.length === extractedDigits.length || /^[\d\s()+.-]+$/.test(trimmed)) {
    structuralFlags.push('Only a phone number was provided without call/message context — caller ID alone can be spoofed');
  }

  const statsKey = normalizePhoneStatsKey(extractedDigits);
  const existingStats = phoneStatsStore.get(statsKey) ?? {
    suspiciousCallReportsCount: 0,
    totalScansCount: 0,
  };

  return {
    rawInput: trimmed,
    formattedE164,
    digitsOnly: extractedDigits,
    hasCountryCode,
    callingCode,
    countryName,
    numberType,
    registeredOwnerStatus:
      'Private telecom CNAM/KYC subscriber records are restricted by carrier privacy laws and cannot be accessed publicly without authorized carrier lookup. Caller IDs can also be spoofed.',
    suspiciousCallReportsCount: existingStats.suspiciousCallReportsCount,
    totalScansCount: existingStats.totalScansCount,
    ...(existingStats.lastFlaggedAt ? { lastFlaggedAt: existingStats.lastFlaggedAt } : {}),
    reportsNote:
      'Reflects ScamShield AI scans and suspicious-call reports logged to date for this number. Private carrier Call Detail Records (CDRs) are not publicly accessible.',
    digitCount: extractedDigits.length,
    isShortCode,
    structuralFlags,
  };
}

const SYSTEM_INSTRUCTION = `You are ScamShield AI, an intelligent, trustworthy cybersecurity guardian built to protect everyday users from online scams, phishing attacks, fraudulent links, fake messages, scam phone numbers, spam, and impersonation attempts.

CORE ANALYTICAL PRINCIPLES:
1. Analyze the actual meaning, context, intent, and linguistic structure of the submitted content rather than blindly flagging isolated keywords.
2. Identify social engineering techniques accurately (e.g., Manufactured Urgency, Authority/Brand Impersonation, Fear & Account Threat, Too-Good-To-Be-True Reward, Credential/OTP Harvesting, Advance-Fee Pretext, Malicious App Installation, Lookalike Domain / Typosquatting, Subdomain Spoofing, Vishing / Callback Trap).
3. Detect specific warning signs when present:
   - Urgency or panic tactics
   - Requests for OTPs, passwords, PINs, or banking/card details
   - Fake bank, government, tax, courier, or tech-support impersonation
   - Suspicious payment, gift card, crypto, or wire transfer requests
   - Unrealistic prizes, lotteries, or remote job overpayments
   - Spelling/grammar anomalies and suspicious or mismatched links
   - Requests to sideload or install unknown applications/APKs
   - Deceptive URL structures, lookalike domains, or unsafe protocols
4. Phone Number Registered Name & Country Guidance:
   - You do NOT have access to private telecom/carrier subscriber databases. NEVER invent or guess a private individual's registered name for a phone number.
   - If the user's input describes who the caller claimed to be (e.g., "Federal Tax Bureau", "National Bank", "Microsoft Support"), report that in claimedCallerIdentity as an unverified claim (e.g., "Claims to be Federal Tax Bureau — unverified, caller ID may be spoofed"). If no caller identity was stated, explain clearly that private owner registration cannot be looked up directly.
5. Spam Detection:
   - Evaluate whether the content is unsolicited spam (Promotional / Bulk Spam, Robocall / Telemarketing, or Phishing / Scam Spam) versus Not Spam.
   - Assign an accurate spamScore (0-100) and clear spam indicators.
6. Classification and Risk Score alignment:
   - "Safe" (riskScore 0-24): No obvious suspicious indicators found in the submitted text, link, or phone context.
   - "Suspicious" (riskScore 25-64): Some warning signs, ambiguities, spam patterns, or risky indicators detected that warrant independent verification.
   - "High Risk" (riskScore 65-100): Multiple strong indicators of fraud, phishing, impersonation, vishing, or credential theft.
7. Communication & Safety Guardrails (STRICTLY ENFORCED):
   - Write in clear, calm, simple everyday language.
   - Avoid unsupported claims. Only cite evidence actually present in the user's submission or static inspection metadata.
   - Clearly communicate uncertainty and limits.
   - NEVER guarantee that a message, phone number, or website is 100% safe.
   - NEVER ask the user to share real OTPs, passwords, PINs, SSNs, or sensitive financial details.`;

const RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    classification: {
      type: Type.STRING,
      description: 'Must be exactly one of: "Safe", "Suspicious", or "High Risk".',
    },
    riskScore: {
      type: Type.INTEGER,
      description: 'Integer risk score from 0 to 100 matching classification (Safe: 0-24, Suspicious: 25-64, High Risk: 65-100).',
    },
    headline: {
      type: Type.STRING,
      description: 'A concise 6-12 word plain-language summary of the finding.',
    },
    explanation: {
      type: Type.STRING,
      description: '2-4 sentences in simple language explaining why this content received this risk level based on actual context and evidence.',
    },
    uncertaintyNote: {
      type: Type.STRING,
      description: '1-2 sentences clearly stating analysis limits, uncertainty, and why no automated check can guarantee complete safety.',
    },
    claimedCallerIdentity: {
      type: Type.STRING,
      description: 'For phone scans: any organization or person the caller claimed to represent (marked as unverified), or a brief note that no caller identity was provided and private carrier registration cannot be looked up. Leave empty string for non-phone scans.',
    },
    warningSigns: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          category: { type: Type.STRING },
          label: { type: Type.STRING },
          severity: {
            type: Type.STRING,
            description: 'Must be one of: "low", "medium", or "high".',
          },
          evidence: { type: Type.STRING },
          explanation: { type: Type.STRING },
        },
        required: ['category', 'label', 'severity', 'evidence', 'explanation'],
      },
    },
    socialEngineeringTactics: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          technique: { type: Type.STRING },
          description: { type: Type.STRING },
        },
        required: ['technique', 'description'],
      },
    },
    recommendations: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    spamAssessment: {
      type: Type.OBJECT,
      properties: {
        isSpam: { type: Type.BOOLEAN },
        spamScore: { type: Type.INTEGER },
        spamCategory: {
          type: Type.STRING,
          description: 'Must be exactly one of: "Not Spam", "Promotional / Bulk Spam", "Robocall / Telemarketing", or "Phishing / Scam Spam".',
        },
        spamIndicators: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        summary: { type: Type.STRING },
      },
      required: ['isSpam', 'spamScore', 'spamCategory', 'spamIndicators', 'summary'],
    },
    scamDna: {
      type: Type.OBJECT,
      properties: {
        urgencyAndFear: { type: Type.INTEGER, description: '0-100 score for Urgency & Fear tactics' },
        impersonation: { type: Type.INTEGER, description: '0-100 score for Impersonation / brand spoofing' },
        financialPressure: { type: Type.INTEGER, description: '0-100 score for Financial Pressure / payment demands' },
        credentialTheft: { type: Type.INTEGER, description: '0-100 score for Credential / OTP / password theft' },
        rewardBait: { type: Type.INTEGER, description: '0-100 score for Reward / lottery / cashback bait' },
        manipulation: { type: Type.INTEGER, description: '0-100 score for overall social engineering Manipulation' },
      },
      required: [
        'urgencyAndFear',
        'impersonation',
        'financialPressure',
        'credentialTheft',
        'rewardBait',
        'manipulation',
      ],
    },
  },
  required: [
    'classification',
    'riskScore',
    'headline',
    'explanation',
    'uncertaintyNote',
    'claimedCallerIdentity',
    'warningSigns',
    'socialEngineeringTactics',
    'recommendations',
    'spamAssessment',
    'scamDna',
  ],
};

function sanitizeClassification(value: string, score: number): 'Safe' | 'Suspicious' | 'High Risk' {
  if (value === 'Safe' || value === 'Suspicious' || value === 'High Risk') {
    return value;
  }
  if (score >= 65) return 'High Risk';
  if (score >= 25) return 'Suspicious';
  return 'Safe';
}

function sanitizeSpamCategory(value: string, isSpam: boolean): SpamCategory {
  if (
    value === 'Not Spam' ||
    value === 'Promotional / Bulk Spam' ||
    value === 'Robocall / Telemarketing' ||
    value === 'Phishing / Scam Spam'
  ) {
    return value;
  }
  return isSpam ? 'Phishing / Scam Spam' : 'Not Spam';
}

function clampScore(value: number): number {
  if (!Number.isFinite(value)) return 50;
  return Math.max(0, Math.min(100, Math.round(value)));
}

function sanitizeScamDna(
  raw: Partial<Record<keyof ScamDnaFingerprint, unknown>> | undefined,
  fallbackBase: number
): ScamDnaFingerprint {
  const base = clampScore(Math.round(fallbackBase * 0.2));
  const pick = (v: unknown) =>
    typeof v === 'number' && Number.isFinite(v) ? clampScore(v) : base;
  return {
    urgencyAndFear: pick(raw?.urgencyAndFear),
    impersonation: pick(raw?.impersonation),
    financialPressure: pick(raw?.financialPressure),
    credentialTheft: pick(raw?.credentialTheft),
    rewardBait: pick(raw?.rewardBait),
    manipulation: pick(raw?.manipulation),
  };
}

function getHeaderValue(
  headers: Array<{ name?: string; value?: string }> | undefined,
  headerName: string
): string {
  if (!headers) return '';
  const match = headers.find((h) => h.name?.toLowerCase() === headerName.toLowerCase());
  return match?.value || '';
}

function classifyGmailSecurityAlert(subject: string): GmailSecurityAlertItem['alertType'] {
  const lower = subject.toLowerCase();
  if (lower.includes('critical')) return 'Critical Security Alert';
  if (lower.includes('sign-in') || lower.includes('signed in') || lower.includes('new device')) {
    return 'New Sign-In';
  }
  if (lower.includes('password') || lower.includes('recovery') || lower.includes('2-step')) {
    return 'Account Change';
  }
  return 'Security Notice';
}

function detectEmailSuspiciousSignals(subject: string, from: string, snippet: string, inSpam: boolean): string[] {
  const text = `${subject} ${snippet}`.toLowerCase();
  const signals: string[] = [];
  if (inSpam) signals.push('Flagged in Gmail Spam folder');
  if (/\b(otp|passcode|verification code|pin|password expired|verify your account|suspended)\b/.test(text)) {
    signals.push('Credential or account-suspension wording');
  }
  if (/\b(urgent|immediately|24 hours|15 minutes|act now|final notice)\b/.test(text)) {
    signals.push('Urgency or pressure language');
  }
  if (/\b(winner|lottery|inheritance|gift card|wire transfer|crypto|claim prize)\b/.test(text)) {
    signals.push('Prize or unusual payment indicator');
  }
  if (from && /@(?!accounts\.google\.com).*\.(xyz|top|click|gq|tk)\b/i.test(from)) {
    signals.push('Unusual sender domain TLD');
  }
  return signals;
}

async function startServer() {
  const app = express();

  app.post('/api/assistant/transcribe', express.json({ limit: '12mb' }), async (req, res) => {
    const body = req.body as { audioBase64?: unknown; mimeType?: unknown; language?: unknown } | undefined;
    const audioBase64 = typeof body?.audioBase64 === 'string' ? body.audioBase64.trim() : '';
    const rawMime = typeof body?.mimeType === 'string' ? body.mimeType.trim().toLowerCase() : 'audio/webm';
    const baseMime = rawMime.split(';')[0].trim();

    const allowedMimes = new Set([
      'audio/webm',
      'audio/mp4',
      'audio/mpeg',
      'audio/mp3',
      'audio/ogg',
      'audio/wav',
      'audio/x-wav',
      'audio/x-m4a',
      'audio/aac',
    ]);

    if (!audioBase64 || audioBase64.length > 14_000_000) {
      res.status(400).json({ error: 'Invalid or oversized audio recording (maximum 10 MB).' });
      return;
    }

    if (!allowedMimes.has(baseMime)) {
      res.status(400).json({ error: `Unsupported audio format (${baseMime}).` });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(500).json({
        error: 'Gemini API key is not configured on the server. Please set GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const language = resolveLanguage(body?.language);
    const languageName = LANGUAGE_NAMES[language];

    try {
      const response = await ai.models.generateContent({
        model: 'gemini-3.5-transcribe',
        contents: {
          parts: [
            {
              inlineData: {
                mimeType: baseMime,
                data: audioBase64,
              },
            },
            {
              text: `Transcribe the spoken audio accurately in ${languageName} (or the spoken language if different). Return only the transcribed text cleanly with normal punctuation and no extra commentary.`,
            },
          ],
        },
      });

      const text = (response.text ?? '').trim();
      if (!text) {
        res.status(422).json({ error: 'Could not detect clear speech in the recording. Please try again.' });
        return;
      }

      res.json({ text });
    } catch (error) {
      const err = error as { status?: number; message?: string };
      console.error('ScamShield audio transcription error:', err);
      const status = typeof err.status === 'number' && err.status >= 400 ? err.status : 500;
      res.status(status).json({
        error: err.message || 'Unable to transcribe audio right now. Please type your question instead.',
      });
    }
  });

  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.post('/api/phone/report', (req, res) => {
    const body = req.body as { digitsOnly?: unknown } | undefined;
    const rawDigits = typeof body?.digitsOnly === 'string' ? body.digitsOnly : '';
    const statsKey = normalizePhoneStatsKey(rawDigits);
    if (statsKey.length < 4 || statsKey.length > 16) {
      res.status(400).json({ error: 'Valid phone number digits are required to record a report.' });
      return;
    }
    const updated = incrementManualPhoneReport(statsKey);
    res.json(updated);
  });

  app.post('/api/analyze', async (req, res) => {
    const body = req.body as {
      mode?: unknown;
      content?: unknown;
      language?: unknown;
      countryDialCode?: unknown;
      countryName?: unknown;
    } | undefined;
    const mode: ScanMode | null =
      body?.mode === 'message' || body?.mode === 'url' || body?.mode === 'phone'
        ? body.mode
        : null;
    const content = typeof body?.content === 'string' ? body.content.trim() : '';
    const countryDialCode = typeof body?.countryDialCode === 'string' ? body.countryDialCode.trim() : undefined;
    const countryName = typeof body?.countryName === 'string' ? body.countryName.trim() : undefined;
    const language = resolveLanguage(body?.language);
    const languageName = LANGUAGE_NAMES[language];

    if (!mode) {
      res.status(400).json({ error: 'Invalid scan mode. Please choose Message, URL, or Phone scan.' });
      return;
    }

    if (!content) {
      res.status(400).json({ error: 'Please enter content to scan before submitting.' });
      return;
    }

    const maxLength = mode === 'url' ? 2048 : 10000;
    if (content.length > maxLength) {
      res.status(400).json({
        error: `Input exceeds maximum length of ${maxLength.toLocaleString()} characters.`,
      });
      return;
    }

    let urlAnatomy: UrlAnatomy | undefined;
    let phoneAnatomy: PhoneAnatomy | undefined;

    if (mode === 'url') {
      const inspected = inspectUrlSafely(content);
      if ('error' in inspected) {
        res.status(400).json({ error: inspected.error });
        return;
      }
      urlAnatomy = inspected;
    } else if (mode === 'phone') {
      const inspected = inspectPhoneSafely(content, countryDialCode, countryName);
      if ('error' in inspected) {
        res.status(400).json({ error: inspected.error });
        return;
      }
      phoneAnatomy = inspected;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(500).json({
        error: 'Gemini API key is not configured on the server. Please set GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const languageDirective = `Respond with all human-readable narrative fields (headline, explanation, uncertaintyNote, claimedCallerIdentity, warningSigns label/category/explanation, socialEngineeringTactics, recommendations, and spamAssessment summary/spamIndicators) written naturally in ${languageName}. Keep enum fields (classification, severity, spamCategory) in exact English values as specified by the schema.`;

    let userPrompt = '';
    if (mode === 'url' && urlAnatomy) {
      userPrompt = [
        'Perform a static cybersecurity and spam assessment of the following URL without visiting it.',
        `Submitted URL: ${content}`,
        `Parsed Structure: ${JSON.stringify(urlAnatomy, null, 2)}`,
        'Examine domain spoofing, brand lookalikes, subdomain tricks, suspicious TLDs, IP literals, punycode, HTTP vs HTTPS, deceptive paths/query strings, and URL shorteners.',
        languageDirective,
      ].join('\n\n');
    } else if (mode === 'phone' && phoneAnatomy) {
      userPrompt = [
        'Perform a cybersecurity, vishing, and spam assessment of the following suspicious phone number and any provided call/message context.',
        `Submitted Phone / Context: ${content}`,
        `Parsed Phone Structure: ${JSON.stringify(phoneAnatomy, null, 2)}`,
        'IMPORTANT: Do NOT invent or guess a private individual name for who owns this phone number. State clearly whether the caller claimed a specific identity in the text (e.g., a bank or tax agency) and note that carrier subscriber records are private and caller IDs can be spoofed.',
        languageDirective,
      ].join('\n\n');
    } else {
      userPrompt = [
        'Perform a cybersecurity and spam assessment of the following SMS, WhatsApp message, or email content.',
        'Submitted Content:',
        '"""',
        content,
        '"""',
        'Evaluate context, intent, social engineering, impersonation, urgency, credential/OTP harvesting, payment demands, unrealistic rewards, suspicious links, unknown app installation requests, and unsolicited bulk/promotional spam.',
        languageDirective,
      ].join('\n');
    }

    const callAnalyzeAi = () =>
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: userPrompt,
        config: {
          systemInstruction: SYSTEM_INSTRUCTION,
          responseMimeType: 'application/json',
          responseSchema: RESPONSE_SCHEMA,
          thinkingConfig: {
            thinkingLevel: ThinkingLevel.LOW,
          },
        },
      });

    try {
      let response;
      try {
        response = await callAnalyzeAi();
      } catch (firstErr) {
        const e = firstErr as { status?: number; message?: string };
        if (e.status === 503 || e.message?.includes('503') || e.message?.includes('UNAVAILABLE')) {
          await new Promise((r) => setTimeout(r, 700));
          response = await callAnalyzeAi();
        } else {
          throw firstErr;
        }
      }

      const rawText = (response.text ?? '').trim();
      if (!rawText) {
        throw new Error('Empty response from AI safety engine');
      }

      const parsed = JSON.parse(rawText) as {
        classification?: string;
        riskScore?: number;
        headline?: string;
        explanation?: string;
        uncertaintyNote?: string;
        claimedCallerIdentity?: string;
        warningSigns?: Array<{
          category?: string;
          label?: string;
          severity?: string;
          evidence?: string;
          explanation?: string;
        }>;
        socialEngineeringTactics?: Array<{
          technique?: string;
          description?: string;
        }>;
        recommendations?: string[];
        spamAssessment?: {
          isSpam?: boolean;
          spamScore?: number;
          spamCategory?: string;
          spamIndicators?: string[];
          summary?: string;
        };
        scamDna?: Partial<Record<keyof ScamDnaFingerprint, unknown>>;
      };

      const riskScore = clampScore(Number(parsed.riskScore ?? 0));
      const classification = sanitizeClassification(String(parsed.classification ?? ''), riskScore);
      const rawSpam = parsed.spamAssessment;
      const isSpam = Boolean(rawSpam?.isSpam);
      const spamScore = clampScore(Number(rawSpam?.spamScore ?? (isSpam ? 70 : 10)));

      const spamAssessment: SpamAssessment = {
        isSpam,
        spamScore,
        spamCategory: sanitizeSpamCategory(String(rawSpam?.spamCategory ?? ''), isSpam),
        spamIndicators: Array.isArray(rawSpam?.spamIndicators) ? rawSpam.spamIndicators : [],
        summary:
          rawSpam?.summary ||
          (isSpam
            ? 'This submission shows patterns commonly found in unsolicited spam or mass scam outreach.'
            : 'No obvious bulk spam characteristics were detected.'),
      };

      if (mode === 'phone' && phoneAnatomy) {
        const statsKey = normalizePhoneStatsKey(phoneAnatomy.digitsOnly);
        const updatedStats = recordPhoneScanStats(
          statsKey,
          classification === 'Suspicious' || classification === 'High Risk'
        );
        phoneAnatomy = {
          ...phoneAnatomy,
          suspiciousCallReportsCount: updatedStats.suspiciousCallReportsCount,
          totalScansCount: updatedStats.totalScansCount,
          ...(updatedStats.lastFlaggedAt ? { lastFlaggedAt: updatedStats.lastFlaggedAt } : {}),
        };
      }

      const result: ScanAnalysisResult = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        mode,
        input: content,
        language,
        analyzedAt: new Date().toISOString(),
        classification,
        riskScore,
        headline: parsed.headline || 'Security analysis completed',
        explanation: parsed.explanation || 'No explanation provided.',
        uncertaintyNote:
          parsed.uncertaintyNote ||
          'Automated analysis inspects patterns only. Always verify unexpected requests through an official channel.',
        ...(mode === 'phone' && parsed.claimedCallerIdentity
          ? { claimedCallerIdentity: parsed.claimedCallerIdentity }
          : {}),
        warningSigns: Array.isArray(parsed.warningSigns)
          ? parsed.warningSigns.map((sign) => ({
              category: sign.category || 'Indicator',
              label: sign.label || 'Suspicious indicator',
              severity:
                sign.severity === 'high' || sign.severity === 'medium' || sign.severity === 'low'
                  ? sign.severity
                  : 'medium',
              evidence: sign.evidence || '',
              explanation: sign.explanation || '',
            }))
          : [],
        socialEngineeringTactics: Array.isArray(parsed.socialEngineeringTactics)
          ? parsed.socialEngineeringTactics.map((tactic) => ({
              technique: tactic.technique || 'Persuasion Tactic',
              description: tactic.description || '',
            }))
          : [],
        recommendations:
          Array.isArray(parsed.recommendations) && parsed.recommendations.length > 0
            ? parsed.recommendations
            : [
                'Verify unexpected requests using official contact details you look up yourself.',
                'Never share one-time passcodes (OTPs), passwords, or banking details with anyone.',
              ],
        spamAssessment,
        scamDna: sanitizeScamDna(parsed.scamDna, riskScore),
        ...(urlAnatomy ? { urlAnatomy } : {}),
        ...(phoneAnatomy ? { phoneAnatomy } : {}),
      };

      res.json(result);
    } catch (error) {
      const err = error as { status?: number; message?: string };
      console.error('ScamShield AI analysis error (falling back to local analyzer):', err);

      const rawMsg = err.message || '';
      const status =
        typeof err.status === 'number' && err.status >= 400
          ? err.status
          : rawMsg.includes('503') || rawMsg.includes('UNAVAILABLE')
            ? 503
            : 500;

      if (status === 400 || status === 403) {
        res.status(status).json({
          error:
            'The AI service rejected the request or API key. Please check your API key in Settings > Secrets.',
        });
        return;
      }

      // Deterministic cybersecurity fallback when upstream Gemini is temporarily busy (503/429/500)
      const lower = content.toLowerCase();
      const warningSigns: ScanAnalysisResult['warningSigns'] = [];
      const tactics: ScanAnalysisResult['socialEngineeringTactics'] = [];
      let score = 10;

      const hasUrgency =
        /\b(urgent|immediately|within \d+ (minutes|hours)|frozen|suspended|locked|legal action|arrest|final notice|act now|expire)\b/.test(
          lower
        );
      const hasCredentialAsk =
        /\b(otp|one-time|passcode|password|pin|cvv|ssn|bank details|login|verify your identity|kyc)\b/.test(
          lower
        );
      const hasImpersonation =
        /\b(bank|irs|tax|police|customs|government|fedex|dhl|amazon|paypal|apple|microsoft|support team)\b/.test(
          lower
        );
      const hasPaymentDemand =
        /\b(gift card|wire transfer|crypto|bitcoin|usdt|upi|transfer|pay|fee|fine|invoice|refund)\b/.test(
          lower
        );
      const hasRewardBait =
        /\b(winner|lottery|prize|cashback|claim your|congratulations|selected|inheritance|free iphone)\b/.test(
          lower
        );
      const hasUnknownApp =
        /\b(apk|anydesk|teamviewer|quick support|install app|download app|remote access)\b/.test(lower);
      const hasSuspiciousLinkText =
        /(https?:\/\/[^\s]+|\.(xyz|top|tk|gq|click|club|loan)\b|bit\.ly|tinyurl)/i.test(lower);

      if (hasUrgency) {
        score += 24;
        warningSigns.push({
          category: 'Urgency & Fear',
          label: 'Artificial Time Pressure or Threat',
          severity: 'high',
          evidence: content.slice(0, 140),
          explanation: 'Creates panic or a strict deadline so you act before verifying.',
        });
        tactics.push({
          technique: 'Manufactured Urgency',
          description: 'Pressures the recipient with account lockouts, fines, or short deadlines.',
        });
      }
      if (hasCredentialAsk) {
        score += 32;
        warningSigns.push({
          category: 'Credential Theft',
          label: 'Requests OTP, Password, or Sensitive Verification',
          severity: 'high',
          evidence: content.slice(0, 140),
          explanation: 'Legitimate organizations never ask you to reply with OTPs, PINs, or passwords.',
        });
        tactics.push({
          technique: 'Credential Harvesting',
          description: 'Attempts to capture one-time codes or login details.',
        });
      }
      if (hasImpersonation) {
        score += 18;
        warningSigns.push({
          category: 'Impersonation',
          label: 'Claims Authority or Well-Known Brand',
          severity: 'medium',
          evidence: content.slice(0, 120),
          explanation: 'References banks, tax agencies, couriers, or major tech brands.',
        });
        tactics.push({
          technique: 'Authority Impersonation',
          description: 'Borrows trust from an official institution to lower skepticism.',
        });
      }
      if (hasPaymentDemand) {
        score += 22;
        warningSigns.push({
          category: 'Financial Pressure',
          label: 'Unusual Payment or Fee Request',
          severity: 'high',
          evidence: content.slice(0, 120),
          explanation: 'Requests gift cards, crypto, wire transfers, or urgent fees.',
        });
      }
      if (hasRewardBait) {
        score += 28;
        warningSigns.push({
          category: 'Reward Bait',
          label: 'Unrealistic Prize, Lottery, or Refund Offer',
          severity: 'high',
          evidence: content.slice(0, 120),
          explanation: 'Uses unexpected prizes or windfalls to lure clicks or upfront fees.',
        });
      }
      if (hasUnknownApp) {
        score += 28;
        warningSigns.push({
          category: 'Malware / Remote Access',
          label: 'Request to Install Unknown App or Remote Tool',
          severity: 'high',
          evidence: content.slice(0, 120),
          explanation: 'Remote-support or APK installs can grant attackers full device control.',
        });
      }
      if (urlAnatomy) {
        for (const sig of urlAnatomy.lexicalFlags) {
          score += 18;
          warningSigns.push({
            category: 'URL Structure',
            label: 'Suspicious URL Signal',
            severity: 'high',
            evidence: urlAnatomy.hostname || content.slice(0, 100),
            explanation: sig,
          });
        }
      } else if (hasSuspiciousLinkText) {
        score += 18;
        warningSigns.push({
          category: 'Suspicious Link',
          label: 'Embedded Link or High-Risk Domain TLD',
          severity: 'medium',
          evidence: content.slice(0, 120),
          explanation: 'Contains unverified external links or shortened URLs.',
        });
      }

      if (mode === 'phone' && phoneAnatomy) {
        if (phoneAnatomy.suspiciousCallReportsCount > 0) {
          score += 22;
        }
        const statsKey = normalizePhoneStatsKey(phoneAnatomy.digitsOnly);
        const provisional = sanitizeClassification('', clampScore(score));
        const updatedStats = recordPhoneScanStats(
          statsKey,
          provisional === 'Suspicious' || provisional === 'High Risk'
        );
        phoneAnatomy = {
          ...phoneAnatomy,
          suspiciousCallReportsCount: updatedStats.suspiciousCallReportsCount,
          totalScansCount: updatedStats.totalScansCount,
          ...(updatedStats.lastFlaggedAt ? { lastFlaggedAt: updatedStats.lastFlaggedAt } : {}),
        };
      }

      const riskScore = clampScore(score);
      const classification = sanitizeClassification('', riskScore);
      const isSpam = riskScore >= 35 || hasRewardBait || hasSuspiciousLinkText;
      const spamScore = clampScore(isSpam ? Math.max(45, riskScore - 5) : 8);

      const fallbackResult: ScanAnalysisResult = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        mode,
        input: content,
        language,
        analyzedAt: new Date().toISOString(),
        classification,
        riskScore,
        headline:
          classification === 'High Risk'
            ? 'Multiple strong indicators of phishing or fraud detected'
            : classification === 'Suspicious'
              ? 'Warning signs detected — verify independently before acting'
              : 'No obvious scam patterns detected in this submission',
        explanation:
          warningSigns.length > 0
            ? `ScamShield detected ${warningSigns.length} risk indicator(s), including ${warningSigns
                .slice(0, 2)
                .map((w) => w.label.toLowerCase())
                .join(' and ')}. Treat unexpected requests for links, codes, or payments with caution.`
            : 'No classic urgency, OTP harvesting, or malicious URL structure markers were found, though you should still verify unfamiliar senders via official channels.',
        uncertaintyNote:
          'Completed using ScamShield fast local security heuristics while the cloud AI model was temporarily busy. Automated checks cannot guarantee 100% safety.',
        ...(mode === 'phone'
          ? {
              claimedCallerIdentity: hasImpersonation
                ? 'Caller/message referenced a bank, delivery, or official institution (unverified — caller IDs can be spoofed).'
                : 'No verified caller identity; carrier subscriber details are private.',
            }
          : {}),
        warningSigns,
        socialEngineeringTactics: tactics,
        recommendations: [
          'Do not click links or download attachments from unexpected messages.',
          'Never share OTPs, passwords, PINs, or banking details with any caller or link.',
          'Verify the request using official phone numbers or apps you open directly yourself.',
        ],
        spamAssessment: {
          isSpam,
          spamScore,
          spamCategory: isSpam ? 'Phishing / Scam Spam' : 'Not Spam',
          spamIndicators: warningSigns.map((w) => w.label).slice(0, 4),
          summary: isSpam
            ? 'Shows outreach traits consistent with scam or phishing spam.'
            : 'No bulk spam markers detected.',
        },
        scamDna: {
          urgencyAndFear: hasUrgency ? 88 : Math.round(riskScore * 0.2),
          impersonation: hasImpersonation ? 84 : Math.round(riskScore * 0.2),
          financialPressure: hasPaymentDemand ? 82 : Math.round(riskScore * 0.15),
          credentialTheft: hasCredentialAsk ? 92 : Math.round(riskScore * 0.2),
          rewardBait: hasRewardBait ? 86 : Math.round(riskScore * 0.1),
          manipulation: clampScore(Math.max(riskScore * 0.9, tactics.length * 30)),
        },
        ...(urlAnatomy ? { urlAnatomy } : {}),
        ...(phoneAnatomy ? { phoneAnatomy } : {}),
      };

      res.json(fallbackResult);
    }
  });

  app.post('/api/assistant', async (req, res) => {
    const body = req.body as {
      messages?: Array<{ role?: string; text?: string }>;
      language?: unknown;
      scanContext?: unknown;
    };

    const incomingMessages = Array.isArray(body?.messages) ? body.messages : [];
    const cleaned = incomingMessages
      .filter(
        (m): m is { role: 'user' | 'assistant'; text: string } =>
          (m.role === 'user' || m.role === 'assistant') &&
          typeof m.text === 'string' &&
          m.text.trim().length > 0
      )
      .slice(-14);

    if (cleaned.length === 0 || cleaned[cleaned.length - 1].role !== 'user') {
      res.status(400).json({ error: 'Please enter a question for the AI Safety Assistant.' });
      return;
    }

    const latestUserMessage = cleaned[cleaned.length - 1].text.trim();
    if (latestUserMessage.length > 4000) {
      res.status(400).json({ error: 'Question is too long (maximum 4,000 characters).' });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(500).json({
        error: 'Gemini API key is not configured on the server. Please set GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const language = resolveLanguage(body?.language);
    const languageName = LANGUAGE_NAMES[language];
    const scanContext =
      typeof body?.scanContext === 'string' && body.scanContext.trim()
        ? body.scanContext.trim().slice(0, 2000)
        : '';

    const assistantInstruction = `You are the ScamShield AI Safety Assistant, a calm, approachable cybersecurity helper protecting everyday people from online scams, phishing, spam, impersonation, and account hijacking.

RULES:
- Respond strictly in ${languageName}.
- Use simple, practical, non-technical language with clear steps the user can follow right now.
- Identify social engineering tactics, explain uncertainty honestly, and NEVER guarantee that any link, message, caller, or email is 100% safe.
- NEVER ask the user to share their real OTPs, passwords, PINs, card numbers, or government ID numbers.
- If the user suspects they already clicked a link, shared an OTP, or lost money, immediately give calm emergency recovery steps.
${scanContext ? `\nContext from user's recent ScamShield scan:\n${scanContext}` : ''}`;

    try {
      const history = cleaned.slice(0, -1).map((m) => ({
        role: m.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: m.text }],
      }));

      const chat = ai.chats.create({
        model: 'gemini-4-hydrogen',
        history,
        config: {
          systemInstruction: assistantInstruction,
          thinkingConfig: {
            thinkingLevel: ThinkingLevel.LOW,
          },
        },
      });

      const response = await chat.sendMessage({ message: latestUserMessage });
      const reply = (response.text ?? '').trim();

      if (!reply) {
        res.status(502).json({ error: 'Assistant returned an empty reply. Please try again.' });
        return;
      }

      res.json({ reply });
    } catch (error) {
      const err = error as { status?: number; message?: string };
      console.error('ScamShield Assistant error:', err);
      const status = typeof err.status === 'number' && err.status >= 400 ? err.status : 500;
      res.status(status).json({
        error: err.message || 'Unable to get a response from the AI Safety Assistant right now.',
      });
    }
  });

  app.get('/api/gmail/security-check', async (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Please sign in with Google to inspect your Gmail security alerts.' });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token || token.length > 4096) {
      res.status(401).json({ error: 'Invalid Google access token.' });
      return;
    }

    try {
      const profileRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
        headers: { Authorization: `Bearer ${token}` },
      });

      if (!profileRes.ok) {
        const errStatus = profileRes.status;
        res.status(errStatus === 401 || errStatus === 403 ? 401 : 502).json({
          error:
            errStatus === 401 || errStatus === 403
              ? 'Your Google session expired or Gmail permission was not granted. Please sign in again.'
              : 'Unable to connect to Gmail right now.',
        });
        return;
      }

      const profile = (await profileRes.json()) as {
        emailAddress?: string;
        messagesTotal?: number;
        threadsTotal?: number;
      };

      const securityQuery =
        'from:accounts.google.com OR subject:"Security alert" OR subject:"Critical security alert" OR subject:"New sign-in"';
      const secListRes = await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=8&q=${encodeURIComponent(securityQuery)}`,
        { headers: { Authorization: `Bearer ${token}` } }
      );

      const secListJson = secListRes.ok
        ? ((await secListRes.json()) as { messages?: Array<{ id: string }> })
        : { messages: [] };

      const securityAlerts: GmailSecurityAlertItem[] = [];
      const secIds = (secListJson.messages || []).slice(0, 8);

      await Promise.all(
        secIds.map(async ({ id }) => {
          const msgRes = await fetch(
            `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
            { headers: { Authorization: `Bearer ${token}` } }
          );
          if (!msgRes.ok) return;
          const msgData = (await msgRes.json()) as {
            id: string;
            snippet?: string;
            payload?: { headers?: Array<{ name?: string; value?: string }> };
          };
          const subject = getHeaderValue(msgData.payload?.headers, 'Subject') || 'Google Security Notice';
          const from = getHeaderValue(msgData.payload?.headers, 'From') || 'accounts.google.com';
          const date = getHeaderValue(msgData.payload?.headers, 'Date') || '';
          securityAlerts.push({
            id: msgData.id,
            subject,
            from,
            date,
            snippet: msgData.snippet || '',
            alertType: classifyGmailSecurityAlert(subject),
          });
        })
      );

      const inboxListRes = await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10&includeSpamTrash=true&q=${encodeURIComponent('in:inbox OR in:spam')}`,
        { headers: { Authorization: `Bearer ${token}` } }
      );
      const inboxListJson = inboxListRes.ok
        ? ((await inboxListRes.json()) as {
            messages?: Array<{ id: string }>;
            resultSizeEstimate?: number;
          })
        : { messages: [], resultSizeEstimate: 0 };

      const spamCountRes = await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=1&includeSpamTrash=true&labelIds=SPAM`,
        { headers: { Authorization: `Bearer ${token}` } }
      );
      const spamCountJson = spamCountRes.ok
        ? ((await spamCountRes.json()) as { resultSizeEstimate?: number })
        : { resultSizeEstimate: 0 };

      const recentInboxAndSpam: GmailMessagePreview[] = [];
      const recentIds = (inboxListJson.messages || []).slice(0, 10);

      await Promise.all(
        recentIds.map(async ({ id }) => {
          const msgRes = await fetch(
            `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
            { headers: { Authorization: `Bearer ${token}` } }
          );
          if (!msgRes.ok) return;
          const msgData = (await msgRes.json()) as {
            id: string;
            labelIds?: string[];
            snippet?: string;
            payload?: { headers?: Array<{ name?: string; value?: string }> };
          };
          const subject = getHeaderValue(msgData.payload?.headers, 'Subject') || '(No subject)';
          const from = getHeaderValue(msgData.payload?.headers, 'From') || 'Unknown sender';
          const date = getHeaderValue(msgData.payload?.headers, 'Date') || '';
          const inSpamFolder = Array.isArray(msgData.labelIds) && msgData.labelIds.includes('SPAM');
          const snippet = msgData.snippet || '';
          recentInboxAndSpam.push({
            id: msgData.id,
            subject,
            from,
            date,
            snippet,
            inSpamFolder,
            suspiciousSignals: detectEmailSuspiciousSignals(subject, from, snippet, inSpamFolder),
          });
        })
      );

      const newSignInCount = securityAlerts.filter(
        (a) => a.alertType === 'New Sign-In' || a.alertType === 'Critical Security Alert'
      ).length;
      const assuranceSummary =
        securityAlerts.length === 0
          ? `No recent Google sign-in or critical security alert emails were found in ${profile.emailAddress || 'your Gmail'}. For complete peace of mind, you can also review live active devices in Google Account Security.`
          : `Found ${securityAlerts.length} Google security email(s) (${newSignInCount} sign-in or critical alert notice(s)). Review each device or location below and verify any unrecognized activity in Google Account Security.`;

      const payload: GmailCheckResponse = {
        emailAddress: profile.emailAddress || '',
        messagesTotal: profile.messagesTotal || 0,
        threadsTotal: profile.threadsTotal || 0,
        checkedAt: new Date().toISOString(),
        securityAlerts,
        recentInboxAndSpam,
        spamCountEstimate: spamCountJson.resultSizeEstimate || 0,
        assuranceSummary,
      };

      res.json(payload);
    } catch (error) {
      console.error('Gmail security check error:', error);
      res.status(500).json({ error: 'Unable to check Gmail security alerts right now. Please try again.' });
    }
  });

  const DISPOSABLE_EMAIL_DOMAINS = new Set([
    'mailinator.com',
    'guerrillamail.com',
    '10minutemail.com',
    'tempmail.com',
    'temp-mail.org',
    'yopmail.com',
    'throwawaymail.com',
    'trashmail.com',
    'getnada.com',
    'sharklasers.com',
    'dispostable.com',
    'mohmal.com',
    'fakeinbox.com',
  ]);

  const EMAIL_VERIFY_SCHEMA = {
    type: Type.OBJECT,
    properties: {
      verdict: {
        type: Type.STRING,
        description: 'Must be exactly one of: "Safe", "Suspicious", or "High Risk".',
      },
      riskScore: {
        type: Type.INTEGER,
        description: '0 to 100 risk score.',
      },
      headline: { type: Type.STRING },
      explanation: { type: Type.STRING },
      warningSigns: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            category: { type: Type.STRING },
            label: { type: Type.STRING },
            severity: { type: Type.STRING },
            evidence: { type: Type.STRING },
            explanation: { type: Type.STRING },
          },
          required: ['category', 'label', 'severity', 'evidence', 'explanation'],
        },
      },
      recommendations: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
      },
      scamDna: RESPONSE_SCHEMA.properties.scamDna,
    },
    required: [
      'verdict',
      'riskScore',
      'headline',
      'explanation',
      'warningSigns',
      'recommendations',
      'scamDna',
    ],
  };

  app.post('/api/email/verify', async (req, res) => {
    const body = req.body as {
      emailAddress?: unknown;
      emailContent?: unknown;
      language?: unknown;
    } | undefined;

    const emailAddress =
      typeof body?.emailAddress === 'string' ? body.emailAddress.trim().slice(0, 254) : '';
    const emailContent =
      typeof body?.emailContent === 'string' ? body.emailContent.trim().slice(0, 8000) : '';
    const language = resolveLanguage(body?.language);
    const languageName = LANGUAGE_NAMES[language];

    if (!emailAddress && !emailContent) {
      res.status(400).json({
        error: 'Please enter an email address or paste email content to verify.',
      });
      return;
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    const extractedFromContent =
      !emailAddress && emailContent
        ? emailContent.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0] || ''
        : '';
    const targetEmail = emailAddress || extractedFromContent;
    const syntaxValid = targetEmail ? emailRegex.test(targetEmail) : false;
    const domain = targetEmail.includes('@') ? targetEmail.split('@')[1].toLowerCase() : '';
    const isDisposableDomain = Boolean(domain && DISPOSABLE_EMAIL_DOMAINS.has(domain));

    let mxRecords: string[] = [];
    let hasMxRecords = false;
    let hasSpfRecord = false;
    let spfSummary = 'Not checked (no domain provided)';
    let hasDmarcRecord = false;
    let dmarcPolicy = 'Not checked (no domain provided)';

    if (domain && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) {
      const [mxRes, txtRes, dmarcRes] = await Promise.allSettled([
        dns.resolveMx(domain),
        dns.resolveTxt(domain),
        dns.resolveTxt(`_dmarc.${domain}`),
      ]);

      if (mxRes.status === 'fulfilled' && Array.isArray(mxRes.value)) {
        mxRecords = mxRes.value
          .sort((a, b) => a.priority - b.priority)
          .map((m) => m.exchange)
          .slice(0, 4);
        hasMxRecords = mxRecords.length > 0;
      }

      if (txtRes.status === 'fulfilled' && Array.isArray(txtRes.value)) {
        const flatTxt = txtRes.value.map((chunks) => chunks.join(''));
        const spf = flatTxt.find((t) => t.toLowerCase().startsWith('v=spf1'));
        if (spf) {
          hasSpfRecord = true;
          spfSummary = spf.slice(0, 140);
        } else {
          spfSummary = 'No SPF record published';
        }
      } else {
        spfSummary = 'No SPF record found';
      }

      if (dmarcRes.status === 'fulfilled' && Array.isArray(dmarcRes.value)) {
        const flatDmarc = dmarcRes.value.map((chunks) => chunks.join(''));
        const dmarc = flatDmarc.find((t) => t.toLowerCase().includes('v=dmarc1'));
        if (dmarc) {
          hasDmarcRecord = true;
          const pMatch = dmarc.match(/\bp=([a-z]+)/i);
          dmarcPolicy = pMatch ? `Policy: p=${pMatch[1]}` : dmarc.slice(0, 120);
        } else {
          dmarcPolicy = 'No DMARC policy published';
        }
      } else {
        dmarcPolicy = 'No DMARC policy found';
      }
    } else if (emailAddress) {
      spfSummary = 'Invalid email domain';
      dmarcPolicy = 'Invalid email domain';
    }

    const ai = getGeminiClient();
    if (!ai) {
      const fallbackScore = !syntaxValid && emailAddress ? 78 : !hasMxRecords && domain ? 72 : isDisposableDomain ? 80 : 20;
      const verdict = sanitizeClassification('', fallbackScore);
      const fallbackResult: EmailVerificationResult = {
        id: `em-${Date.now()}`,
        checkedAt: new Date().toISOString(),
        emailAddress: targetEmail || '(Email snippet only)',
        domain,
        syntaxValid,
        isDisposableDomain,
        hasMxRecords,
        mxRecords,
        hasSpfRecord,
        spfSummary,
        hasDmarcRecord,
        dmarcPolicy,
        verdict,
        riskScore: fallbackScore,
        headline: hasMxRecords
          ? `Domain ${domain} has active mail servers${hasDmarcRecord ? ' and DMARC protection' : ''}.`
          : `Could not verify active mail servers for ${targetEmail || 'this submission'}.`,
        explanation:
          'DNS mail authentication records (MX, SPF, DMARC) were checked. Configure GEMINI_API_KEY for full AI phishing content analysis.',
        warningSigns: [],
        recommendations: [
          'Verify unexpected financial or login requests directly through official websites.',
          'Never share passwords, PINs, or OTP verification codes via email.',
        ],
        scamDna: sanitizeScamDna(undefined, fallbackScore),
      };
      res.json(fallbackResult);
      return;
    }

    try {
      const prompt = `Analyze this email address and optional email content/headers for authenticity, spoofing, phishing, spam, and social engineering risk.
Respond in ${languageName}.

Submitted Email Address: ${targetEmail || 'None supplied'}
Domain: ${domain || 'None'}
Syntax Valid: ${syntaxValid}
Disposable Domain Match: ${isDisposableDomain}
Live DNS MX Records Found: ${hasMxRecords ? mxRecords.join(', ') : 'NONE FOUND'}
Live DNS SPF Record: ${spfSummary}
Live DNS DMARC Record: ${dmarcPolicy}

Email Subject / Headers / Body Provided:
"""
${emailContent || '(No body/headers provided — evaluate email address & DNS authentication posture only)'}
"""

Instructions:
- Check for typosquatting / lookalike domains (e.g., paypa1, arnazon, microsfot, fake bank/gov domains), missing MX records, disposable throwaway domains, missing SPF/DMARC, or phishing/urgency/credential-theft/reward-bait tactics in the email text.
- If a standard provider like gmail.com or outlook.com has valid MX/SPF/DMARC and no malicious text, mark it "Safe" with a low score (0-20), while noting that free webmail addresses can still be registered by anyone so sender identity should be verified if unexpected.
- Provide Scam DNA scores (0-100) across urgencyAndFear, impersonation, financialPressure, credentialTheft, rewardBait, and manipulation.
- Never ask for or claim to guarantee 100% safety.`;

      const callEmailAi = () =>
        ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: prompt,
          config: {
            systemInstruction:
              'You are ScamShield AI Email & Domain Security Analyst. Never guarantee absolute safety and never ask for sensitive user secrets.',
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            responseMimeType: 'application/json',
            responseSchema: EMAIL_VERIFY_SCHEMA,
          },
        });

      let response;
      try {
        response = await callEmailAi();
      } catch (firstErr) {
        const e = firstErr as { status?: number; message?: string };
        if (e.status === 503 || e.message?.includes('503')) {
          await new Promise((r) => setTimeout(r, 800));
          response = await callEmailAi();
        } else {
          throw firstErr;
        }
      }

      const parsed = JSON.parse(response.text || '{}') as {
        verdict?: string;
        riskScore?: number;
        headline?: string;
        explanation?: string;
        warningSigns?: Array<{
          category?: string;
          label?: string;
          severity?: string;
          evidence?: string;
          explanation?: string;
        }>;
        recommendations?: string[];
        scamDna?: Partial<Record<keyof ScamDnaFingerprint, unknown>>;
      };

      const riskScore = clampScore(parsed.riskScore ?? (isDisposableDomain ? 75 : 20));
      const verdict = sanitizeClassification(parsed.verdict || '', riskScore);

      const result: EmailVerificationResult = {
        id: `em-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        checkedAt: new Date().toISOString(),
        emailAddress: targetEmail || '(Email content scan)',
        domain,
        syntaxValid,
        isDisposableDomain,
        hasMxRecords,
        mxRecords,
        hasSpfRecord,
        spfSummary,
        hasDmarcRecord,
        dmarcPolicy,
        verdict,
        riskScore,
        headline: parsed.headline || `Verification complete for ${targetEmail || 'email content'}`,
        explanation: parsed.explanation || 'Review DNS authentication and email details below.',
        warningSigns: Array.isArray(parsed.warningSigns)
          ? parsed.warningSigns.slice(0, 6).map((w) => ({
              category: w.category || 'Email Security',
              label: w.label || 'Signal',
              severity:
                w.severity === 'high' || w.severity === 'medium' || w.severity === 'low'
                  ? w.severity
                  : 'medium',
              evidence: w.evidence || '',
              explanation: w.explanation || '',
            }))
          : [],
        recommendations: Array.isArray(parsed.recommendations)
          ? parsed.recommendations.filter((r): r is string => typeof r === 'string').slice(0, 5)
          : ['Verify the sender independently before clicking links or replying.'],
        scamDna: sanitizeScamDna(parsed.scamDna, riskScore),
      };

      res.json(result);
    } catch (error) {
      console.error('Email verification AI fallback triggered:', error);
      const lowerText = `${targetEmail} ${emailContent}`.toLowerCase();
      const warningSigns: EmailVerificationResult['warningSigns'] = [];
      let score = 12;

      if (emailAddress && !syntaxValid) {
        score += 35;
        warningSigns.push({
          category: 'Format',
          label: 'Invalid Email Syntax',
          severity: 'high',
          evidence: targetEmail,
          explanation: 'The submitted email address is not formatted properly.',
        });
      }
      if (isDisposableDomain) {
        score += 55;
        warningSigns.push({
          category: 'Domain Reputation',
          label: 'Disposable / Throwaway Email Domain',
          severity: 'high',
          evidence: domain,
          explanation: 'Temporary email providers are frequently abused for untraceable scams.',
        });
      }
      if (domain && !hasMxRecords) {
        score += 45;
        warningSigns.push({
          category: 'DNS Verification',
          label: 'No Active Mail Servers (MX)',
          severity: 'high',
          evidence: domain,
          explanation: 'This domain has no valid MX records to receive legitimate email.',
        });
      }
      if (domain && !hasSpfRecord) {
        score += 12;
        warningSigns.push({
          category: 'Spoofing Defense',
          label: 'Missing SPF Record',
          severity: 'medium',
          evidence: domain,
          explanation: 'Domain does not publish SPF authorization for outbound senders.',
        });
      }
      if (/\b(otp|passcode|password|suspended|urgent|verify your account|wire transfer|gift card|paypa1|arnazon)\b/.test(lowerText) || /\.(xyz|top|tk|gq|click)\b/.test(domain)) {
        score += 48;
        warningSigns.push({
          category: 'Phishing Signals',
          label: 'Suspicious Phishing / Lookalike Wording',
          severity: 'high',
          evidence: emailContent ? emailContent.slice(0, 120) : targetEmail,
          explanation: 'Detected high-risk urgency, credential request, or suspicious domain indicators.',
        });
      }

      const finalScore = clampScore(score);
      const verdict = sanitizeClassification('', finalScore);
      const fallbackResult: EmailVerificationResult = {
        id: `em-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        checkedAt: new Date().toISOString(),
        emailAddress: targetEmail || '(Email content scan)',
        domain,
        syntaxValid,
        isDisposableDomain,
        hasMxRecords,
        mxRecords,
        hasSpfRecord,
        spfSummary,
        hasDmarcRecord,
        dmarcPolicy,
        verdict,
        riskScore: finalScore,
        headline:
          verdict === 'Safe'
            ? `Live DNS checks passed for ${domain || targetEmail || 'submission'}.`
            : `Warning signs detected for ${targetEmail || 'this email submission'}.`,
        explanation:
          'Completed using live DNS authentication lookups (MX, SPF, DMARC) and heuristic phishing inspection.',
        warningSigns,
        recommendations: [
          'Never share OTPs, passwords, or banking credentials via email links.',
          'Confirm unexpected alerts directly through the official company website or app.',
        ],
        scamDna: {
          urgencyAndFear: /\b(urgent|immediately|suspended|expire)\b/.test(lowerText) ? 84 : Math.round(finalScore * 0.25),
          impersonation: /\b(paypa1|arnazon|security|bank|support)\b/.test(lowerText) || !hasDmarcRecord ? 72 : Math.round(finalScore * 0.25),
          financialPressure: /\b(transfer|payment|invoice|gift card|fee)\b/.test(lowerText) ? 78 : Math.round(finalScore * 0.2),
          credentialTheft: /\b(otp|password|pin|login|verify)\b/.test(lowerText) ? 88 : Math.round(finalScore * 0.2),
          rewardBait: /\b(winner|lottery|prize|reward|bonus)\b/.test(lowerText) ? 80 : Math.round(finalScore * 0.15),
          manipulation: clampScore(finalScore * 0.85),
        },
      };
      res.json(fallbackResult);
    }
  });

  // ============================================================================
  // OWNER AUTH, APP SETTINGS, PAYMENT GUARD & GLOBAL THREAT MAP ROUTES
  // ============================================================================

  const APP_STORE_PATH = '/tmp/scamshield-app-store.json';

  interface PersistedAppStore {
    settings: AppSecuritySettings;
    paymentRegistry: PaymentRegistryRecord[];
    hotspots: CybercrimeHotspot[];
  }

  function loadAppStore(): PersistedAppStore {
    try {
      if (fs.existsSync(APP_STORE_PATH)) {
        const raw = fs.readFileSync(APP_STORE_PATH, 'utf8');
        const parsed = JSON.parse(raw) as Partial<PersistedAppStore>;
        return {
          settings: parsed.settings
            ? { ...DEFAULT_APP_SETTINGS, ...parsed.settings }
            : { ...DEFAULT_APP_SETTINGS },
          paymentRegistry: Array.isArray(parsed.paymentRegistry)
            ? parsed.paymentRegistry
            : [...SEED_PAYMENT_REGISTRY],
          hotspots: Array.isArray(parsed.hotspots)
            ? parsed.hotspots
            : [...SEED_CYBERCRIME_HOTSPOTS],
        };
      }
    } catch {
      // Fallback to seeded store
    }
    return {
      settings: { ...DEFAULT_APP_SETTINGS },
      paymentRegistry: [...SEED_PAYMENT_REGISTRY],
      hotspots: [...SEED_CYBERCRIME_HOTSPOTS],
    };
  }

  const appStore: PersistedAppStore = loadAppStore();

  function persistAppStore(): void {
    try {
      fs.writeFileSync(APP_STORE_PATH, JSON.stringify(appStore, null, 2), 'utf8');
    } catch {
      // Ignore ephemeral filesystem errors
    }
  }

  let cachedFirebaseApiKey: string | null = null;
  function getFirebaseApiKey(): string {
    if (cachedFirebaseApiKey !== null) return cachedFirebaseApiKey;
    try {
      const cfgPath = path.resolve(__dirname, 'firebase-applet-config.json');
      if (fs.existsSync(cfgPath)) {
        const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { apiKey?: string };
        if (typeof parsed.apiKey === 'string') {
          cachedFirebaseApiKey = parsed.apiKey;
          return cachedFirebaseApiKey;
        }
      }
    } catch {
      // ignore
    }
    cachedFirebaseApiKey = '';
    return '';
  }

  interface VerifiedTokenUser {
    email: string;
    emailVerified: boolean;
    isOwner: boolean;
    expiresAt: number;
  }

  const verifiedTokenCache = new Map<string, VerifiedTokenUser>();

  async function verifyFirebaseAuthHeader(
    authHeader: string | undefined
  ): Promise<VerifiedTokenUser | null> {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const idToken = authHeader.slice('Bearer '.length).trim();
    if (!idToken || idToken.length > 8192) return null;

    const tokenHash = createHash('sha256').update(idToken).digest('hex');
    const cached = verifiedTokenCache.get(tokenHash);
    if (cached && cached.expiresAt > Date.now()) {
      return cached;
    }

    const firebaseApiKey = getFirebaseApiKey();
    if (!firebaseApiKey) return null;

    try {
      const lookupRes = await fetch(
        `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseApiKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ idToken }),
        }
      );

      if (!lookupRes.ok) {
        return null;
      }

      const data = (await lookupRes.json()) as {
        users?: Array<{ email?: string; emailVerified?: boolean }>;
      };
      const user = data.users?.[0];
      if (!user?.email) return null;

      const email = user.email.trim();
      const emailVerified = Boolean(user.emailVerified);
      const isOwner = emailVerified && email.toLowerCase() === OWNER_EMAIL;

      const verified: VerifiedTokenUser = {
        email,
        emailVerified,
        isOwner,
        expiresAt: Date.now() + 4 * 60 * 1000,
      };
      verifiedTokenCache.set(tokenHash, verified);
      return verified;
    } catch {
      return null;
    }
  }

  async function requireOwner(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction
  ): Promise<void> {
    const verified = await verifyFirebaseAuthHeader(req.headers.authorization);
    if (!verified) {
      res.status(401).json({
        error: `Authentication required. Only the app owner (${OWNER_EMAIL}) can make changes.`,
      });
      return;
    }
    if (!verified.isOwner) {
      res.status(403).json({
        error: `Access denied for ${verified.email}. Only the app owner (${OWNER_EMAIL}) can modify app data or settings.`,
      });
      return;
    }
    next();
  }

  function getMapsApiKey(): string {
    return (
      process.env.VITE_GOOGLE_MAPS_API_KEY ||
      process.env.GOOGLE_MAPS_API_KEY ||
      ''
    ).trim();
  }

  app.get('/api/map/config', (_req, res) => {
    res.json({ apiKey: getMapsApiKey() });
  });

  app.get('/api/map/geocode', async (req, res) => {
    const address = typeof req.query.address === 'string' ? req.query.address.trim() : '';
    if (!address || address.length > 200) {
      res.status(400).json({ error: 'Please provide a valid city or country name to locate.' });
      return;
    }

    const mapsKey = getMapsApiKey();
    if (!mapsKey) {
      res.status(500).json({ error: 'Google Maps API key is not configured on the server.' });
      return;
    }

    try {
      const referer = req.headers.referer || process.env.APP_URL || '';
      const geoRes = await fetch(
        `https://maps.googleapis.com/maps/api/geocode/json?address=${encodeURIComponent(address)}&key=${encodeURIComponent(mapsKey)}`,
        referer ? { headers: { Referer: referer } } : undefined
      );

      if (geoRes.status === 429) {
        res.status(429).json({
          error: 'Google Maps Geocoding quota limit reached.',
          quotaExceeded: true,
        });
        return;
      }

      const data = (await geoRes.json()) as {
        status?: string;
        error_message?: string;
        results?: Array<{
          formatted_address?: string;
          geometry?: { location?: { lat: number; lng: number } };
          address_components?: Array<{ long_name: string; types: string[] }>;
        }>;
      };

      if (data.status === 'OVER_QUERY_LIMIT' || data.status === 'OVER_DAILY_LIMIT') {
        res.status(429).json({
          error: 'Google Maps Geocoding quota limit reached.',
          quotaExceeded: true,
        });
        return;
      }

      if (data.status === 'ZERO_RESULTS') {
        res.status(404).json({ error: `Could not find coordinates for "${address}".` });
        return;
      }

      if (data.status !== 'OK' || !data.results?.[0]?.geometry?.location) {
        res.status(502).json({
          error: data.error_message || `Geocoding service returned ${data.status || 'error'}.`,
        });
        return;
      }

      const first = data.results[0];
      const countryComp = first.address_components?.find((c) => c.types.includes('country'));
      const cityComp =
        first.address_components?.find((c) => c.types.includes('locality')) ||
        first.address_components?.find((c) => c.types.includes('administrative_area_level_1'));

      res.json({
        formattedAddress: first.formatted_address || address,
        city: cityComp?.long_name || address,
        country: countryComp?.long_name || '',
        lat: first.geometry!.location!.lat,
        lng: first.geometry!.location!.lng,
      });
    } catch {
      res.status(500).json({ error: 'Unable to locate address right now.' });
    }
  });

  app.get('/api/auth/me', async (req, res) => {
    const verified = await verifyFirebaseAuthHeader(req.headers.authorization);
    const payload: AuthSessionInfo = {
      authenticated: Boolean(verified),
      email: verified?.email ?? null,
      isOwner: Boolean(verified?.isOwner),
      ownerEmail: OWNER_EMAIL,
    };
    res.json(payload);
  });

  app.get('/api/app/public-state', (_req, res) => {
    res.json({
      settings: appStore.settings,
      hotspots: appStore.hotspots,
      paymentRegistry: appStore.paymentRegistry,
    });
  });

  const PAYMENT_SCHEMA = {
    type: Type.OBJECT,
    properties: {
      receiverStatus: {
        type: Type.STRING,
        description: 'Must be exactly one of: "Secured", "Suspicious", or "Fraud".',
      },
      riskScore: {
        type: Type.INTEGER,
        description: 'Integer 0 to 100 matching status (Secured: 0-24, Suspicious: 25-64, Fraud: 65-100).',
      },
      headline: { type: Type.STRING },
      explanation: { type: Type.STRING },
      uncertaintyNote: { type: Type.STRING },
      transactionNotificationTitle: { type: Type.STRING },
      transactionNotificationBody: { type: Type.STRING },
      warningSigns: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            category: { type: Type.STRING },
            label: { type: Type.STRING },
            severity: { type: Type.STRING },
            evidence: { type: Type.STRING },
            explanation: { type: Type.STRING },
          },
          required: ['category', 'label', 'severity', 'evidence', 'explanation'],
        },
      },
      recommendations: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
      },
      scamDna: {
        type: Type.OBJECT,
        properties: {
          urgencyAndFear: { type: Type.INTEGER },
          impersonation: { type: Type.INTEGER },
          financialPressure: { type: Type.INTEGER },
          credentialTheft: { type: Type.INTEGER },
          rewardBait: { type: Type.INTEGER },
          manipulation: { type: Type.INTEGER },
        },
        required: [
          'urgencyAndFear',
          'impersonation',
          'financialPressure',
          'credentialTheft',
          'rewardBait',
          'manipulation',
        ],
      },
    },
    required: [
      'receiverStatus',
      'riskScore',
      'headline',
      'explanation',
      'uncertaintyNote',
      'transactionNotificationTitle',
      'transactionNotificationBody',
      'warningSigns',
      'recommendations',
      'scamDna',
    ],
  };

  function normalizePaymentIdentifier(val: string): string {
    return val.trim().toLowerCase().replace(/\s+/g, '');
  }

  app.post('/api/payment/check', async (req, res) => {
    const body = req.body as {
      method?: unknown;
      receiverName?: unknown;
      receiverIdentifier?: unknown;
      amount?: unknown;
      currency?: unknown;
      note?: unknown;
      language?: unknown;
    } | undefined;

    const allowedMethods = new Set<PaymentMethod>([
      'bank_transfer',
      'upi',
      'card_merchant',
      'digital_wallet',
      'crypto',
    ]);
    const method: PaymentMethod =
      typeof body?.method === 'string' && allowedMethods.has(body.method as PaymentMethod)
        ? (body.method as PaymentMethod)
        : 'bank_transfer';

    const receiverName = typeof body?.receiverName === 'string' ? body.receiverName.trim().slice(0, 120) : '';
    const receiverIdentifier =
      typeof body?.receiverIdentifier === 'string' ? body.receiverIdentifier.trim().slice(0, 180) : '';
    const rawAmount = Number(body?.amount);
    const amount = Number.isFinite(rawAmount) && rawAmount > 0 ? Math.min(rawAmount, 100_000_000) : 0;
    const currency =
      typeof body?.currency === 'string' && /^[A-Z]{3}$/.test(body.currency.trim().toUpperCase())
        ? body.currency.trim().toUpperCase()
        : 'USD';
    const note = typeof body?.note === 'string' ? body.note.trim().slice(0, 500) : '';
    const language = resolveLanguage(body?.language);
    const languageName = LANGUAGE_NAMES[language];

    if (!receiverIdentifier) {
      res.status(400).json({ error: 'Please enter the receiver account, UPI ID, wallet, or merchant handle.' });
      return;
    }
    if (amount <= 0) {
      res.status(400).json({ error: 'Please enter a valid transaction amount greater than 0.' });
      return;
    }

    const normalizedId = normalizePaymentIdentifier(receiverIdentifier);
    const matchedRegistry = appStore.paymentRegistry.find(
      (entry) => normalizePaymentIdentifier(entry.identifier) === normalizedId
    );

    const heuristicSignals: string[] = [];
    const combinedText = `${receiverName} ${receiverIdentifier} ${note}`.toLowerCase();
    if (matchedRegistry) {
      heuristicSignals.push(
        `Matched ScamShield Payment Registry (${matchedRegistry.status}): ${matchedRegistry.reason}`
      );
    }
    if (/\b(refund|cashback|lottery|prize|claim|customs|arrest|tax settlement|urgent|otp|kyc)\b/.test(combinedText)) {
      heuristicSignals.push('Transaction pretext contains high-risk social engineering keywords (refund/prize/customs/urgent/KYC)');
    }
    if (method === 'crypto') {
      heuristicSignals.push('Cryptocurrency transfers are irreversible and offer no chargeback protection');
    }
    if (/\.(xyz|top|click|tk|gq)\b/.test(receiverIdentifier.toLowerCase())) {
      heuristicSignals.push('Receiver domain uses a high-abuse top-level domain');
    }
    if (!matchedRegistry && appStore.settings.strictUnknownReceiverWarning) {
      heuristicSignals.push('Receiver is not yet verified in the ScamShield Owner Trusted Directory');
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(500).json({
        error: 'Gemini API key is not configured on the server. Please set GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const paymentPrompt = [
      'Evaluate the fraud risk of this outgoing payment / transaction BEFORE the user sends funds.',
      `Payment Method: ${method}`,
      `Receiver Name: ${receiverName || '(Not provided)'}`,
      `Receiver Identifier (Account/UPI/IBAN/Wallet): ${receiverIdentifier}`,
      `Amount: ${amount} ${currency}`,
      `Transaction Note / Purpose: ${note || '(None provided)'}`,
      `Owner Alert Threshold Setting: ${appStore.settings.highRiskAlertThreshold}/100`,
      `Deterministic Registry & Heuristics: ${JSON.stringify(heuristicSignals)}`,
      matchedRegistry
        ? `CRITICAL REGISTRY MATCH: This exact receiver account is marked "${matchedRegistry.status}" in the ScamShield Owner Registry (${matchedRegistry.reason}). Align receiverStatus accordingly unless contradicted, and explain clearly.`
        : 'No exact match in the ScamShield Owner Registry. Assess using payment rail irreversibility, identifier structure, receiver/purpose consistency, and social-engineering pretext.',
      `Write all narrative fields naturally in ${languageName}. Keep enum fields (receiverStatus: "Secured" | "Suspicious" | "Fraud", severity: "low" | "medium" | "high") in exact English values.`,
    ].join('\n\n');

    const callPaymentAi = () =>
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: paymentPrompt,
        config: {
          systemInstruction: `${SYSTEM_INSTRUCTION}\n\nPAYMENT VERIFICATION RULES:\n- Classify receiverStatus strictly as "Secured" (riskScore 0-24), "Suspicious" (25-64), or "Fraud" (65-100).\n- Never ask for the sender's PIN, CVV, OTP, or password.\n- Produce crisp transactionNotificationTitle and transactionNotificationBody notifying the sender clearly whether the receiver account appears Fraud or Secured.`,
          responseMimeType: 'application/json',
          responseSchema: PAYMENT_SCHEMA,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      });

    try {
      let response;
      try {
        response = await callPaymentAi();
      } catch (firstErr) {
        const e = firstErr as { status?: number; message?: string };
        if (e.status === 503 || e.message?.includes('503')) {
          await new Promise((r) => setTimeout(r, 800));
          response = await callPaymentAi();
        } else {
          throw firstErr;
        }
      }

      const rawText = (response.text ?? '').trim();
      const parsed = JSON.parse(rawText) as {
        receiverStatus?: string;
        riskScore?: number;
        headline?: string;
        explanation?: string;
        uncertaintyNote?: string;
        transactionNotificationTitle?: string;
        transactionNotificationBody?: string;
        warningSigns?: Array<{
          category?: string;
          label?: string;
          severity?: string;
          evidence?: string;
          explanation?: string;
        }>;
        recommendations?: string[];
        scamDna?: Partial<Record<keyof ScamDnaFingerprint, unknown>>;
      };

      let riskScore = clampScore(Number(parsed.riskScore ?? 40));
      let receiverStatus: ReceiverVerdict =
        parsed.receiverStatus === 'Secured' ||
        parsed.receiverStatus === 'Suspicious' ||
        parsed.receiverStatus === 'Fraud'
          ? parsed.receiverStatus
          : riskScore >= appStore.settings.highRiskAlertThreshold
            ? 'Fraud'
            : riskScore >= 25
              ? 'Suspicious'
              : 'Secured';

      // Respect explicit owner-curated registry status
      if (matchedRegistry?.status === 'Fraud') {
        receiverStatus = 'Fraud';
        riskScore = Math.max(riskScore, 88);
      } else if (matchedRegistry?.status === 'Secured' && heuristicSignals.length <= 1) {
        receiverStatus = 'Secured';
        riskScore = Math.min(riskScore, 15);
      }

      const result: PaymentCheckResult = {
        id: `pay-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        checkedAt: new Date().toISOString(),
        language,
        method,
        receiverName: receiverName || receiverIdentifier,
        receiverIdentifier,
        amount,
        currency,
        note,
        receiverStatus,
        riskScore,
        headline: parsed.headline || 'Receiver payment verification completed',
        explanation: parsed.explanation || 'Review receiver details carefully before authorizing transfer.',
        uncertaintyNote:
          parsed.uncertaintyNote ||
          'Always double-check payee name confirmation in your official banking app before finalizing transfers.',
        warningSigns: Array.isArray(parsed.warningSigns)
          ? parsed.warningSigns.map((w) => ({
              category: w.category || 'Payment Signal',
              label: w.label || 'Verification indicator',
              severity: w.severity === 'high' || w.severity === 'medium' || w.severity === 'low' ? w.severity : 'medium',
              evidence: w.evidence || '',
              explanation: w.explanation || '',
            }))
          : [],
        recommendations:
          Array.isArray(parsed.recommendations) && parsed.recommendations.length > 0
            ? parsed.recommendations
            : ['Verify the receiver independently before sending funds.'],
        scamDna: sanitizeScamDna(parsed.scamDna, riskScore),
        ...(matchedRegistry ? { matchedRegistry } : {}),
        transactionNotificationTitle:
          parsed.transactionNotificationTitle ||
          (receiverStatus === 'Fraud'
            ? 'FRAUD ALERT: Receiver Account Flagged'
            : receiverStatus === 'Suspicious'
              ? 'CAUTION: Verify Receiver Before Paying'
              : 'SECURED: Receiver Account Verified'),
        transactionNotificationBody:
          parsed.transactionNotificationBody ||
          `${receiverIdentifier} (${amount} ${currency}) assessed as ${receiverStatus} (${riskScore}/100 risk).`,
      };

      res.json(result);
    } catch (error) {
      const err = error as { status?: number; message?: string };
      console.error('Payment check error:', err);
      const status = typeof err.status === 'number' && err.status >= 400 ? err.status : 500;
      res.status(status).json({
        error:
          status === 503
            ? 'The AI analysis service is temporarily busy. Please try again in a few seconds.'
            : 'Unable to verify receiver account right now. Please try again.',
      });
    }
  });

  // Owner-Only Endpoints (kkchavii@gmail.com enforced via verified Firebase ID token)
  app.patch('/api/owner/settings', requireOwner, (req, res) => {
    const body = req.body as Partial<AppSecuritySettings> | undefined;
    if (!body || typeof body !== 'object') {
      res.status(400).json({ error: 'Invalid settings payload.' });
      return;
    }

    const nextThreshold =
      typeof body.highRiskAlertThreshold === 'number' && Number.isFinite(body.highRiskAlertThreshold)
        ? Math.max(30, Math.min(90, Math.round(body.highRiskAlertThreshold)))
        : appStore.settings.highRiskAlertThreshold;

    appStore.settings = {
      highRiskAlertThreshold: nextThreshold,
      strictUnknownReceiverWarning:
        typeof body.strictUnknownReceiverWarning === 'boolean'
          ? body.strictUnknownReceiverWarning
          : appStore.settings.strictUnknownReceiverWarning,
      enableCommunityScamReports:
        typeof body.enableCommunityScamReports === 'boolean'
          ? body.enableCommunityScamReports
          : appStore.settings.enableCommunityScamReports,
      advisoryBanner:
        typeof body.advisoryBanner === 'string'
          ? body.advisoryBanner.trim().slice(0, 240)
          : appStore.settings.advisoryBanner,
      updatedAt: new Date().toISOString(),
      updatedBy: OWNER_EMAIL,
    };
    persistAppStore();
    res.json({ settings: appStore.settings });
  });

  app.post('/api/owner/payment-registry', requireOwner, (req, res) => {
    const body = req.body as {
      identifier?: unknown;
      displayName?: unknown;
      method?: unknown;
      status?: unknown;
      reason?: unknown;
    } | undefined;

    const identifier = typeof body?.identifier === 'string' ? body.identifier.trim().slice(0, 180) : '';
    const displayName = typeof body?.displayName === 'string' ? body.displayName.trim().slice(0, 120) : '';
    const status = body?.status === 'Secured' || body?.status === 'Fraud' ? body.status : null;
    const reason = typeof body?.reason === 'string' ? body.reason.trim().slice(0, 300) : '';
    const allowedMethods = new Set<PaymentMethod>([
      'bank_transfer',
      'upi',
      'card_merchant',
      'digital_wallet',
      'crypto',
    ]);
    const method: PaymentMethod =
      typeof body?.method === 'string' && allowedMethods.has(body.method as PaymentMethod)
        ? (body.method as PaymentMethod)
        : 'bank_transfer';

    if (!identifier || !status) {
      res.status(400).json({ error: 'Receiver identifier and status ("Secured" or "Fraud") are required.' });
      return;
    }

    const norm = normalizePaymentIdentifier(identifier);
    const existingIdx = appStore.paymentRegistry.findIndex(
      (r) => normalizePaymentIdentifier(r.identifier) === norm
    );

    const record: PaymentRegistryRecord = {
      id: existingIdx >= 0 ? appStore.paymentRegistry[existingIdx].id : `reg-${Date.now()}`,
      identifier,
      displayName: displayName || identifier,
      method,
      status,
      reason:
        reason ||
        (status === 'Fraud'
          ? 'Flagged as fraudulent by application owner.'
          : 'Verified as secured receiver by application owner.'),
      updatedBy: OWNER_EMAIL,
      updatedAt: new Date().toISOString(),
    };

    if (existingIdx >= 0) {
      appStore.paymentRegistry[existingIdx] = record;
    } else {
      appStore.paymentRegistry.unshift(record);
    }
    persistAppStore();
    res.json({ record, paymentRegistry: appStore.paymentRegistry });
  });

  app.delete('/api/owner/payment-registry/:id', requireOwner, (req, res) => {
    const id = String(req.params.id || '');
    const before = appStore.paymentRegistry.length;
    appStore.paymentRegistry = appStore.paymentRegistry.filter((r) => r.id !== id);
    if (appStore.paymentRegistry.length === before) {
      res.status(404).json({ error: 'Registry record not found.' });
      return;
    }
    persistAppStore();
    res.json({ paymentRegistry: appStore.paymentRegistry });
  });

  app.post('/api/owner/map/hotspots', requireOwner, async (req, res) => {
    const body = req.body as {
      id?: unknown;
      city?: unknown;
      country?: unknown;
      region?: unknown;
      lat?: unknown;
      lng?: unknown;
      riskLevel?: unknown;
      riskScore?: unknown;
      primaryScamTypes?: unknown;
      reportedIncidents?: unknown;
      summary?: unknown;
      safetyAdvice?: unknown;
    } | undefined;

    const city = typeof body?.city === 'string' ? body.city.trim().slice(0, 80) : '';
    const country = typeof body?.country === 'string' ? body.country.trim().slice(0, 80) : '';
    const region = typeof body?.region === 'string' ? body.region.trim().slice(0, 60) : 'Global';

    if (!city || !country) {
      res.status(400).json({ error: 'City and country are required.' });
      return;
    }

    let lat = typeof body?.lat === 'number' && Number.isFinite(body.lat) ? body.lat : NaN;
    let lng = typeof body?.lng === 'number' && Number.isFinite(body.lng) ? body.lng : NaN;

    if (Number.isNaN(lat) || Number.isNaN(lng)) {
      const mapsKey = getMapsApiKey();
      if (mapsKey) {
        try {
          const geoRes = await fetch(
            `https://maps.googleapis.com/maps/api/geocode/json?address=${encodeURIComponent(`${city}, ${country}`)}&key=${encodeURIComponent(mapsKey)}`
          );
          if (geoRes.ok) {
            const geoJson = (await geoRes.json()) as {
              results?: Array<{ geometry?: { location?: { lat: number; lng: number } } }>;
            };
            const loc = geoJson.results?.[0]?.geometry?.location;
            if (loc) {
              lat = loc.lat;
              lng = loc.lng;
            }
          }
        } catch {
          // ignore and validate below
        }
      }
    }

    if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      res.status(400).json({
        error: 'Valid coordinates could not be resolved for this city/country. Please locate it on the map first.',
      });
      return;
    }

    const riskScore = clampScore(Number(body?.riskScore ?? 75));
    const allowedLevels = new Set<CybercrimeRiskLevel>(['Critical', 'High Risk', 'Elevated', 'Moderate']);
    const riskLevel: CybercrimeRiskLevel =
      typeof body?.riskLevel === 'string' && allowedLevels.has(body.riskLevel as CybercrimeRiskLevel)
        ? (body.riskLevel as CybercrimeRiskLevel)
        : riskScore >= 80
          ? 'Critical'
          : riskScore >= 65
            ? 'High Risk'
            : riskScore >= 45
              ? 'Elevated'
              : 'Moderate';

    const primaryScamTypes = Array.isArray(body?.primaryScamTypes)
      ? body.primaryScamTypes.filter((s): s is string => typeof s === 'string' && s.trim().length > 0).slice(0, 6)
      : ['Phishing & Impersonation'];

    const reportedIncidents =
      typeof body?.reportedIncidents === 'number' && Number.isFinite(body.reportedIncidents)
        ? Math.max(0, Math.round(body.reportedIncidents))
        : 250;

    const existingId = typeof body?.id === 'string' ? body.id.trim() : '';
    const existingIdx = existingId ? appStore.hotspots.findIndex((h) => h.id === existingId) : -1;

    const hotspot: CybercrimeHotspot = {
      id: existingIdx >= 0 ? existingId : `city-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      city,
      country,
      region,
      lat,
      lng,
      riskLevel,
      riskScore,
      primaryScamTypes: primaryScamTypes.length > 0 ? primaryScamTypes : ['Online Fraud'],
      reportedIncidents,
      summary:
        typeof body?.summary === 'string' && body.summary.trim()
          ? body.summary.trim().slice(0, 400)
          : `Owner-monitored cybercrime hotspot for ${city}, ${country}.`,
      safetyAdvice:
        typeof body?.safetyAdvice === 'string' && body.safetyAdvice.trim()
          ? body.safetyAdvice.trim().slice(0, 300)
          : 'Verify unexpected financial or login requests through official channels.',
      updatedAt: new Date().toISOString(),
      updatedBy: OWNER_EMAIL,
    };

    if (existingIdx >= 0) {
      appStore.hotspots[existingIdx] = hotspot;
    } else {
      appStore.hotspots.unshift(hotspot);
    }
    persistAppStore();
    res.json({ hotspot, hotspots: appStore.hotspots });
  });

  app.delete('/api/owner/map/hotspots/:id', requireOwner, (req, res) => {
    const id = String(req.params.id || '');
    const before = appStore.hotspots.length;
    appStore.hotspots = appStore.hotspots.filter((h) => h.id !== id);
    if (appStore.hotspots.length === before) {
      res.status(404).json({ error: 'Hotspot not found.' });
      return;
    }
    persistAppStore();
    res.json({ hotspots: appStore.hotspots });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ScamShield AI server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ScamShield AI server:', err);
  process.exit(1);
});

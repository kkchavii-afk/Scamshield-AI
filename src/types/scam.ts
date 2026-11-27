export type ScanMode = 'message' | 'url' | 'phone';

export type ThreatClassification = 'Safe' | 'Suspicious' | 'High Risk';

export type WarningSeverity = 'low' | 'medium' | 'high';

export type LanguageCode =
  | 'en'
  | 'hi'
  | 'es'
  | 'fr'
  | 'ar'
  | 'pt'
  | 'bn'
  | 'ta'
  | 'de'
  | 'zh';

export interface WarningSign {
  category: string;
  label: string;
  severity: WarningSeverity;
  evidence: string;
  explanation: string;
}

export interface SocialEngineeringTactic {
  technique: string;
  description: string;
}

export type SpamCategory =
  | 'Not Spam'
  | 'Promotional / Bulk Spam'
  | 'Robocall / Telemarketing'
  | 'Phishing / Scam Spam';

export interface SpamAssessment {
  isSpam: boolean;
  spamScore: number;
  spamCategory: SpamCategory;
  spamIndicators: string[];
  summary: string;
}

export interface UrlAnatomy {
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  tld: string;
  subdomain: string;
  path: string;
  hasIpLiteral: boolean;
  hasPunycode: boolean;
  hasAtSymbol: boolean;
  usesHttp: boolean;
  hasUnusualPort: boolean;
  isUrlShortener: boolean;
  urlLength: number;
  lexicalFlags: string[];
}

export interface PhoneAnatomy {
  rawInput: string;
  formattedE164: string;
  digitsOnly: string;
  hasCountryCode: boolean;
  callingCode: string;
  countryName: string;
  numberType: string;
  registeredOwnerStatus: string;
  suspiciousCallReportsCount: number;
  totalScansCount: number;
  lastFlaggedAt?: string;
  reportsNote: string;
  digitCount: number;
  isShortCode: boolean;
  structuralFlags: string[];
}

export interface ScamDnaFingerprint {
  urgencyAndFear: number;
  impersonation: number;
  financialPressure: number;
  credentialTheft: number;
  rewardBait: number;
  manipulation: number;
}

export interface ScanAnalysisResult {
  id: string;
  mode: ScanMode;
  input: string;
  language?: LanguageCode;
  analyzedAt: string;
  classification: ThreatClassification;
  riskScore: number;
  headline: string;
  explanation: string;
  uncertaintyNote: string;
  claimedCallerIdentity?: string;
  warningSigns: WarningSign[];
  socialEngineeringTactics: SocialEngineeringTactic[];
  recommendations: string[];
  spamAssessment: SpamAssessment;
  scamDna?: ScamDnaFingerprint;
  urlAnatomy?: UrlAnatomy;
  phoneAnatomy?: PhoneAnatomy;
}

export interface SampleScenario {
  id: string;
  mode: ScanMode;
  title: string;
  category: string;
  content: string;
}

export interface SafetyTip {
  id: string;
  title: string;
  category: string;
  summary: string;
  actionableRule: string;
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  timestamp: string;
}

export interface LinkedPhoneProfile {
  countryIso: string;
  dialCode: string;
  countryName: string;
  phoneNumber: string;
  verified: boolean;
  linkedAt: string;
  notifyOnHighRisk: boolean;
  notifyOnSpam: boolean;
  browserAlertsEnabled: boolean;
}

export interface PhoneAlertItem {
  id: string;
  targetLinkedNumber?: string;
  senderOrSource: string;
  preview: string;
  classification: ThreatClassification;
  riskScore: number;
  isSpam: boolean;
  reason: string;
  deliveryChannel: string;
  receivedAt: string;
}

export interface GmailSecurityAlertItem {
  id: string;
  subject: string;
  from: string;
  date: string;
  snippet: string;
  alertType: 'New Sign-In' | 'Critical Security Alert' | 'Account Change' | 'Security Notice';
}

export interface GmailMessagePreview {
  id: string;
  subject: string;
  from: string;
  date: string;
  snippet: string;
  inSpamFolder: boolean;
  suspiciousSignals: string[];
}

export interface GmailCheckResponse {
  emailAddress: string;
  messagesTotal: number;
  threadsTotal: number;
  checkedAt: string;
  securityAlerts: GmailSecurityAlertItem[];
  recentInboxAndSpam: GmailMessagePreview[];
  spamCountEstimate: number;
  assuranceSummary: string;
}

export type PaymentMethod =
  | 'bank_transfer'
  | 'upi'
  | 'card_merchant'
  | 'digital_wallet'
  | 'crypto';

export type ReceiverVerdict = 'Secured' | 'Suspicious' | 'Fraud';

export interface PaymentRegistryRecord {
  id: string;
  identifier: string;
  displayName: string;
  method: PaymentMethod;
  status: 'Secured' | 'Fraud';
  reason: string;
  updatedBy: string;
  updatedAt: string;
}

export interface PaymentCheckResult {
  id: string;
  checkedAt: string;
  language: LanguageCode;
  method: PaymentMethod;
  receiverName: string;
  receiverIdentifier: string;
  amount: number;
  currency: string;
  note: string;
  receiverStatus: ReceiverVerdict;
  riskScore: number;
  headline: string;
  explanation: string;
  uncertaintyNote: string;
  warningSigns: WarningSign[];
  recommendations: string[];
  scamDna?: ScamDnaFingerprint;
  matchedRegistry?: PaymentRegistryRecord;
  transactionNotificationTitle: string;
  transactionNotificationBody: string;
}

export type CybercrimeRiskLevel = 'Critical' | 'High Risk' | 'Elevated' | 'Moderate';

export interface CybercrimeHotspot {
  id: string;
  city: string;
  country: string;
  region: string;
  lat: number;
  lng: number;
  riskLevel: CybercrimeRiskLevel;
  riskScore: number;
  primaryScamTypes: string[];
  reportedIncidents: number;
  summary: string;
  safetyAdvice: string;
  updatedAt: string;
  updatedBy?: string;
}

export interface AppSecuritySettings {
  highRiskAlertThreshold: number;
  strictUnknownReceiverWarning: boolean;
  enableCommunityScamReports: boolean;
  advisoryBanner: string;
  updatedAt: string;
  updatedBy: string;
}

export interface AuthSessionInfo {
  authenticated: boolean;
  email: string | null;
  isOwner: boolean;
  ownerEmail: string;
}

export interface EmailVerificationResult {
  id: string;
  checkedAt: string;
  emailAddress: string;
  domain: string;
  syntaxValid: boolean;
  isDisposableDomain: boolean;
  hasMxRecords: boolean;
  mxRecords: string[];
  hasSpfRecord: boolean;
  spfSummary: string;
  hasDmarcRecord: boolean;
  dmarcPolicy: string;
  verdict: ThreatClassification;
  riskScore: number;
  headline: string;
  explanation: string;
  warningSigns: WarningSign[];
  recommendations: string[];
  scamDna?: ScamDnaFingerprint;
}

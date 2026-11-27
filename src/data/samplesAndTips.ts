import type { SafetyTip, SampleScenario } from '../types/scam';

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: 'msg-bank-otp',
    mode: 'message',
    title: 'Bank Alert + OTP Request',
    category: 'High Risk Impersonation',
    content:
      'URGENT SECURITY ALERT: Your National Bank checking account has been temporarily locked due to an unauthorized transfer of $1,480.00. To cancel this transaction immediately, verify your identity at http://nationalbank-secure-check.com/verify and reply to this SMS with your 6-digit OTP code within 15 minutes or your funds will be frozen.',
  },
  {
    id: 'msg-prize-lottery',
    mode: 'message',
    title: 'Fake Prize & Fee Offer',
    category: 'Lottery Scam',
    content:
      'CONGRATULATIONS!! Your mobile number was randomly selected as the Grand Winner of the 2026 Global Digital Rewards Sweepstakes ($25,000 USD cash prize). Claim your winnings today before 6:00 PM by paying a refundable $49 processing fee via gift card or instant transfer to our payout agent on WhatsApp.',
  },
  {
    id: 'msg-parcel-apk',
    mode: 'message',
    title: 'Delivery + Unknown App Install',
    category: 'Malware Smishing',
    content:
      'PostExpress Notice: Your package #PE-90481 could not be delivered because of an incomplete street number. Download and install our updated Tracking Helper app (PostExpress_Tracker_v2.apk) from http://track-parcel-update.xyz/app to confirm your address and pay the $2.50 redelivery fee.',
  },
  {
    id: 'msg-promo-spam',
    mode: 'message',
    title: 'Bulk Promotional Spam',
    category: 'Unsolicited Spam',
    content:
      'FLASH SALE 90% OFF!! Best luxury watches & crypto trading signals guaranteed 500% ROI!! Click bit.ly/3xPromoDeal NOW!! Reply STOP2END to opt out. Limited stock today only!!!',
  },
  {
    id: 'msg-safe-dentist',
    mode: 'message',
    title: 'Routine Appointment Reminder',
    category: 'Low-Risk Message',
    content:
      'Hi Alex, this is a friendly reminder from Oakridge Dental Care about your cleaning appointment tomorrow, Friday at 10:30 AM. Please call our front desk at the number listed on our clinic card if you need to reschedule. See you soon!',
  },
  {
    id: 'url-lookalike-bank',
    mode: 'url',
    title: 'Lookalike Banking Portal',
    category: 'Typosquatting',
    content: 'https://secure-chase-verify-login.com/auth/otp-confirm',
  },
  {
    id: 'url-subdomain-spoof',
    mode: 'url',
    title: 'Subdomain Brand Spoofing',
    category: 'Deceptive Hostname',
    content: 'https://login.microsoftonline.com.account-security-check.xyz/signin',
  },
  {
    id: 'url-ip-port',
    mode: 'url',
    title: 'IP Address & Non-Standard Port',
    category: 'Suspicious Structure',
    content: 'http://198.51.100.42:8080/paypa1-support/billing?session=99412',
  },
  {
    id: 'url-official-gov',
    mode: 'url',
    title: 'Official Public Portal',
    category: 'Standard Domain',
    content: 'https://www.usa.gov/scams-and-fraud',
  },
  {
    id: 'phone-irs-scam',
    mode: 'phone',
    title: 'Tax / Arrest Threat Caller',
    category: 'Impersonation Call',
    content:
      '+1 (800) 555-0194 — Caller claimed to be from the Federal Tax Bureau saying there is a warrant for unpaid taxes and demanded immediate payment via Apple gift cards within 30 minutes.',
  },
  {
    id: 'phone-intl-wangiri',
    mode: 'phone',
    title: 'Unknown International Missed Call',
    category: 'Callback / Spam Trap',
    content:
      '+882 16 9004 1122 — Missed call that rang once at 2:15 AM followed by a WhatsApp message offering remote part-time data entry pay of $400/day.',
  },
  {
    id: 'phone-bank-spoof',
    mode: 'phone',
    title: 'Caller Asking for Card PIN / OTP',
    category: 'Vishing Attempt',
    content:
      '+44 20 7946 0921 — Caller said they are my bank fraud desk and asked me to read back the 6-digit SMS code just sent to my phone to block a charge.',
  },
];

export const DAILY_SAFETY_TIPS: SafetyTip[] = [
  {
    id: 'tip-otp',
    title: 'One-Time Passcodes Are Strictly For You',
    category: 'Credential Protection',
    summary:
      'Legitimate banks, delivery couriers, and tech support teams will never call, text, or email asking you to read back an OTP or 2FA code.',
    actionableRule:
      'Treat every 6-digit verification code like your physical house key—never share it with anyone, even if they claim to be stopping fraud.',
  },
  {
    id: 'tip-domain-read',
    title: 'Read Domains From Right to Left',
    category: 'Link Hygiene',
    summary:
      'Scammers hide fake sites inside long subdomains like login.bank.com.verify-user.xyz. The real owner is always the part right before the first single slash.',
    actionableRule:
      'Identify the root domain immediately before the first "/" (such as verify-user.xyz) before trusting any brand name earlier in the link.',
  },
  {
    id: 'tip-out-of-band',
    title: 'Verify Urgent Alerts Independently',
    category: 'Impersonation Defense',
    summary:
      'Fraudsters manufacture panic—claiming your account will close in 15 minutes—so you act before thinking.',
    actionableRule:
      'Close the message and open your bank or service using its official app, a saved bookmark, or the phone number on the back of your card.',
  },
  {
    id: 'tip-apk',
    title: 'Never Install Apps From Text Links',
    category: 'Device Security',
    summary:
      'Messages asking you to download an .apk file or remote-support tool to fix a delivery or refund issue often install spyware that steals banking credentials.',
    actionableRule:
      'Only install software from official device app stores and decline requests from strangers to install screen-sharing tools.',
  },
  {
    id: 'tip-payment-methods',
    title: 'Watch For Irreversible Payment Demands',
    category: 'Financial Safety',
    summary:
      'Requests to pay fees, fines, or prize taxes via gift cards, cryptocurrency, or wire transfer are classic signs of fraud because those payments cannot be reversed.',
    actionableRule:
      'Pause immediately if anyone demands gift cards, crypto transfers, or instant peer-to-peer payments to unlock a prize or resolve a penalty.',
  },
  {
    id: 'tip-shorteners',
    title: 'Inspect Shortened Links Before Visiting',
    category: 'Phishing Awareness',
    summary:
      'Shortened URLs in unexpected text messages conceal the real destination website until after you click.',
    actionableRule:
      'Scan unexpected shortened links first or look up the sender through their official homepage instead of tapping unfamiliar short URLs.',
  },
];

export const PATTERN_PLAYBOOK = [
  {
    title: 'Manufactured Urgency & Panic',
    description:
      'Deadlines like "within 15 minutes" or threats of legal arrest and permanent account closure are designed to bypass calm judgment.',
  },
  {
    title: 'OTP, PIN & Password Harvesting',
    description:
      'Requests to reply with a verification code or enter credentials on an unfamiliar web page so attackers can hijack your account.',
  },
  {
    title: 'Authority & Brand Impersonation',
    description:
      'Messages pretending to come from banks, tax agencies, postal couriers, or major tech companies using lookalike names.',
  },
  {
    title: 'Unrealistic Prizes & Advance Fees',
    description:
      'Unexpected lottery wins or grants that ask for a small shipping, tax, or processing payment upfront.',
  },
  {
    title: 'Deceptive URLs & Sideloaded Apps',
    description:
      'Misspelled domains (paypa1, micr0soft), misleading subdomains, raw IP addresses, or links prompting unknown .apk installations.',
  },
];

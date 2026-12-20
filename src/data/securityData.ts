import type { InputCategory, RiskLevel, StrideCategoryId, ThreatTag } from '../types/cybershield';

export interface StrideDefinition {
  id: StrideCategoryId;
  letter: string;
  name: string;
  shortDesc: string;
  scamExample: string;
}

export const STRIDE_DEFINITIONS: StrideDefinition[] = [
  {
    id: 'spoofing',
    letter: 'S',
    name: 'Spoofing',
    shortDesc: 'Impersonating a trusted person, bank, courier, or domain.',
    scamExample: 'Fake sender ID pretending to be a university IT desk or bank fraud team.',
  },
  {
    id: 'tampering',
    letter: 'T',
    name: 'Tampering',
    shortDesc: 'Unauthorized alteration of links, invoices, or payment instructions.',
    scamExample: 'Modified PDF invoice or URL redirecting checkout to an attacker account.',
  },
  {
    id: 'repudiation',
    letter: 'R',
    name: 'Repudiation',
    shortDesc: 'Denying malicious actions when message origins or logs cannot be verified.',
    scamExample: 'Anonymous WhatsApp or burner SMS accounts with no verifiable audit trail.',
  },
  {
    id: 'information_disclosure',
    letter: 'I',
    name: 'Information Disclosure',
    shortDesc: 'Exposing credentials, OTPs, personal data, or financial details.',
    scamExample: 'Phishing form harvesting student portal passwords or card security codes.',
  },
  {
    id: 'denial_of_service',
    letter: 'D',
    name: 'Denial of Service',
    shortDesc: 'Disrupting account access, device usability, or service availability.',
    scamExample: 'Account lockout campaigns, SMS bombing, or ransomware locking user files.',
  },
  {
    id: 'elevation_of_privilege',
    letter: 'E',
    name: 'Elevation of Privilege',
    shortDesc: 'Gaining higher access permissions than intended through stolen tokens.',
    scamExample: 'Compromising an admin login or tricking a user into installing remote-access malware.',
  },
];

export interface DreadFactorDefinition {
  key: 'damage' | 'reproducibility' | 'exploitability' | 'affectedUsers' | 'discoverability';
  letter: string;
  label: string;
  description: string;
  anchors: {
    1: string;
    3: string;
    5: string;
  };
}

export const DREAD_FACTORS: DreadFactorDefinition[] = [
  {
    key: 'damage',
    letter: 'D',
    label: 'Damage Potential',
    description: 'Magnitude of financial, reputational, or data harm if the scam succeeds.',
    anchors: {
      1: 'Minimal nuisance; no funds or sensitive data exposed.',
      3: 'Moderate account compromise or limited monetary loss.',
      5: 'Severe financial theft, identity theft, or institutional breach.',
    },
  },
  {
    key: 'reproducibility',
    letter: 'R',
    label: 'Reproducibility',
    description: 'How consistently the attacker can repeat the same lure or attack flow.',
    anchors: {
      1: 'Requires rare timing or unique one-off circumstances.',
      3: 'Works repeatedly against users who share common habits.',
      5: 'Fully automated template executable at any time reliably.',
    },
  },
  {
    key: 'exploitability',
    letter: 'E',
    label: 'Exploitability',
    description: 'Skill, effort, and tooling required to execute the threat against targets.',
    anchors: {
      1: 'Requires specialized expertise and complex infrastructure.',
      3: 'Requires moderate effort with common phishing kits.',
      5: 'Trivial to launch using free messaging apps or spoofed links.',
    },
  },
  {
    key: 'affectedUsers',
    letter: 'A',
    label: 'Affected Users',
    description: 'Scope of individuals or accounts that could be impacted by the campaign.',
    anchors: {
      1: 'Targets a single isolated individual.',
      3: 'Affects a specific department, class, or customer cohort.',
      5: 'Broadcast at scale to thousands of bank, courier, or public users.',
    },
  },
  {
    key: 'discoverability',
    letter: 'D',
    label: 'Discoverability',
    description: 'How easily attackers can find targets or trigger the vulnerable workflow.',
    anchors: {
      1: 'Targets and entry points are private and difficult to locate.',
      3: 'Partial exposure via public directories or scraped lists.',
      5: 'Widely exposed emails, phone numbers, or predictable login portals.',
    },
  },
];

export function classifyDreadRisk(average: number): RiskLevel {
  if (average >= 4.0) return 'Critical';
  if (average >= 3.0) return 'High';
  if (average >= 2.0) return 'Medium';
  return 'Low';
}

export interface RecommendationItem {
  id: string;
  title: string;
  category: ThreatTag;
  priority: 'Essential' | 'Recommended' | 'Preventive';
  action: string;
  rationale: string;
}

export const SECURITY_RECOMMENDATIONS: RecommendationItem[] = [
  {
    id: 'rec-verify-sender',
    title: 'Verify through an independent official channel',
    category: 'phishing',
    priority: 'Essential',
    action: 'Never call phone numbers or click reply links inside an unexpected message. Open the organization’s official app or manually type its known domain.',
    rationale: 'Attackers spoof display names, email headers, and SMS sender IDs to manufacture false authority.',
  },
  {
    id: 'rec-no-otp-sharing',
    title: 'Never disclose OTPs, PINs, or login passwords',
    category: 'credential_theft',
    priority: 'Essential',
    action: 'Treat one-time verification codes as private keys. Legitimate banks, couriers, and university helpdesks will never ask you to read back an OTP.',
    rationale: 'Real-time phishing kits immediately replay your OTP to hijack accounts and authorize transfers.',
  },
  {
    id: 'rec-inspect-domain',
    title: 'Inspect the root domain before trusting any link',
    category: 'malicious_url',
    priority: 'Essential',
    action: 'Read a URL right-to-left before the first single slash. Check for hyphenated brand lookalikes, numeric IP hosts, and unusual top-level domains.',
    rationale: 'Subdomains such as "bank-login.example.xyz" belong to "example.xyz", not the bank.',
  },
  {
    id: 'rec-enable-mfa',
    title: 'Use phishing-resistant multi-factor authentication',
    category: 'credential_theft',
    priority: 'Essential',
    action: 'Enable passkeys or hardware/authenticator-app MFA on email, banking, and campus accounts rather than relying solely on SMS codes.',
    rationale: 'Even if a password leaks, phishing-resistant MFA blocks unauthorized sign-in attempts.',
  },
  {
    id: 'rec-smishing-block',
    title: 'Report and block fraudulent SMS senders',
    category: 'smishing',
    priority: 'Recommended',
    action: 'Forward suspected smishing texts to your mobile carrier’s spam reporting short code (such as 7726 where supported) and delete the message.',
    rationale: 'Carrier-level reporting helps throttle bulk messaging gateways used by fraud campaigns.',
  },
  {
    id: 'rec-whatsapp-pin',
    title: 'Enable WhatsApp two-step verification',
    category: 'whatsapp_impersonation',
    priority: 'Essential',
    action: 'Turn on Two-Step Verification inside WhatsApp Account Settings and verify urgent requests from "friends" or "managers" via a live voice call.',
    rationale: 'Impersonation scams rely on hijacked accounts or new unknown numbers claiming emergency phone loss.',
  },
  {
    id: 'rec-whatsapp-groups',
    title: 'Restrict unknown callers and group additions',
    category: 'whatsapp_impersonation',
    priority: 'Recommended',
    action: 'Set WhatsApp group privacy to "My Contacts" and avoid downloading APK files or unsolicited PDFs from unrecognized numbers.',
    rationale: 'Scam syndicates frequently add targets to fraudulent investment groups or deliver Android malware.',
  },
  {
    id: 'rec-payment-pause',
    title: 'Apply a 24-hour pause on urgent payment demands',
    category: 'financial_fraud',
    priority: 'Essential',
    action: 'Refuse requests for gift cards, wire transfers, cryptocurrency, or "account release fees". Confirm invoice bank-detail changes with a secondary contact.',
    rationale: 'Irreversible payment rails and artificial countdown timers are core psychological triggers in fraud.',
  },
  {
    id: 'rec-defang-share',
    title: 'Defang links when documenting incidents',
    category: 'malicious_url',
    priority: 'Preventive',
    action: 'Always replace "https://" with "hxxps://" and "." with "[.]" when pasting suspicious URLs into reports, tickets, or academic assignments.',
    rationale: 'Defanging prevents chat clients and email systems from automatically previewing or clicking malicious links.',
  },
  {
    id: 'rec-password-manager',
    title: 'Use unique passwords via a password manager',
    category: 'general_hygiene',
    priority: 'Preventive',
    action: 'Maintain distinct, randomly generated passwords per account so a credential leak on one site cannot compromise banking or university email.',
    rationale: 'Password managers also refuse to autofill credentials on spoofed lookalike domains.',
  },
  {
    id: 'rec-email-headers',
    title: 'Check Reply-To mismatch and attachment types',
    category: 'phishing',
    priority: 'Recommended',
    action: 'Inspect the actual sender address behind the display name and avoid enabling macros in unexpected Office documents or opening HTML attachments.',
    rationale: 'Business email compromise and phishing campaigns routinely hide attacker mailboxes behind trusted labels.',
  },
  {
    id: 'rec-monitor-statements',
    title: 'Enable instant bank and sign-in alerts',
    category: 'financial_fraud',
    priority: 'Preventive',
    action: 'Configure push notifications for every card transaction, new device login, and password change so anomalies can be contained immediately.',
    rationale: 'Rapid detection limits damage potential and improves recovery outcomes if compromise occurs.',
  },
];

export const THREAT_TAG_LABELS: Record<ThreatTag, string> = {
  phishing: 'Phishing & Spoofing',
  malicious_url: 'Malicious URLs',
  smishing: 'Smishing & SMS Fraud',
  whatsapp_impersonation: 'WhatsApp Impersonation',
  financial_fraud: 'Financial & Payment Fraud',
  credential_theft: 'Credential & OTP Theft',
  general_hygiene: 'General Cyber Hygiene',
};

export interface SampleInput {
  label: string;
  category: InputCategory;
  kind: 'suspicious' | 'legitimate';
  content: string;
}

export const SAMPLE_INPUTS: SampleInput[] = [
  {
    label: 'Fake Bank SMS',
    category: 'SMS',
    kind: 'suspicious',
    content:
      'URGENT: Your bank account has been temporarily suspended due to unusual activity. Verify your identity within 24 hours at http://secure-bank-alert.xyz/verify or your card will be blocked permanently. Reply with your OTP code to confirm.',
  },
  {
    label: 'Appointment Reminder SMS',
    category: 'SMS',
    kind: 'legitimate',
    content:
      'Reminder: Your dental check-up is confirmed for Thursday, Oct 24 at 10:30 AM at Greenfield Clinic. Please reply C to confirm or call the reception desk during office hours to reschedule.',
  },
  {
    label: 'WhatsApp Impersonation',
    category: 'WhatsApp',
    kind: 'suspicious',
    content:
      'Hi Mom, I dropped my phone and I am messaging from a friend’s new number. I urgently need $450 transferred via gift card or crypto wallet right now to pay a repair bill before they close. Please do not call this number.',
  },
  {
    label: 'Study Group WhatsApp',
    category: 'WhatsApp',
    kind: 'legitimate',
    content:
      'Hey team, are we still meeting at the library third floor at 3 PM to review the Information Security slides for Friday’s presentation? Let me know if anyone needs a printout of chapter 4.',
  },
  {
    label: 'Phishing Email',
    category: 'Email',
    kind: 'suspicious',
    content:
      'Subject: Final Notice - Password Expiration\nDear User, your university webmail password expires today. To avoid immediate account lockout, download the attached form or sign in immediately at https://campus-portal-reset.top/login and confirm your password.',
  },
  {
    label: 'University Notice Email',
    category: 'Email',
    kind: 'legitimate',
    content:
      'Subject: Lab Schedule Update for Week 7\nHello students, please note that the Friday Information Security lab session has moved to Room B204. Review the syllabus on the official campus portal before class. Best regards, Prof. Rahman.',
  },
  {
    label: 'Lookalike Login URL',
    category: 'URL',
    kind: 'suspicious',
    content: 'http://paypal.com.account-verify-now.xyz/login?redirect=update_billing',
  },
  {
    label: 'Standard Academic URL',
    category: 'URL',
    kind: 'legitimate',
    content: 'https://owasp.org/www-project-top-ten/',
  },
];

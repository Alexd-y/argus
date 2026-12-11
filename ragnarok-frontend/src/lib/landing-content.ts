import { getTierConfig } from "@/lib/scan-tiers";

export const SITE_URL = "https://ragnarok.svalbard.ca";
export const COMPANY_URL = "https://svalbard.ca";
export const PENTEST_CONTACT_URL = `${COMPANY_URL}/contact?intent=pentest`;
export const SUPPORT_EMAIL = "info@svalbard.ca";
export const SUPPORT_URL = `mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent("Ragnarøk support")}`;

/** Share of a manual external pentest's checks that the automated scan covers. */
export const AUTOMATED_COVERAGE_PCT = 76;

export interface FaqItem {
  question: string;
  answer: string;
}

export const LANDING_FAQ: FaqItem[] = [
  {
    question: "Is this a real penetration test?",
    answer:
      `It is an automated external penetration test. Ragnarøk checks your domain from the internet and reports open services, known vulnerabilities, TLS and header issues, subdomains and leaked credentials. That covers about ${AUTOMATED_COVERAGE_PCT}% of what a manual external pentest looks at. It does not replace a manual pentest of your application logic or internal network. The Svalbard Security team runs those as separate engagements.`,
  },
  {
    question: "Can I use the report for ISO 27001 or SOC 2?",
    answer:
      "Not as evidence of a penetration test. Auditors and regulators expect a full, manual pentest for ISO 27001, SOC 2 and similar frameworks. Ragnarøk is useful for finding and fixing issues between those tests, and the Svalbard Security team can run the manual pentest itself.",
  },
  {
    question: "Why do I have to prove I own the domain?",
    answer:
      "Scanning systems you are not authorized to test is illegal. Before any scan starts, you add a DNS TXT record or upload a small file to the site. Scanning a client's domain works the same way: they (or you, with access) add the record.",
  },
  {
    question: "Do I pay before the scan runs?",
    answer:
      "No. Every level scans first. Overview is free with no card. Continuous and Full Surface show you counts and finding titles from your own scan, and you subscribe only if you want to unlock the full report.",
  },
  {
    question: `What is in the free ${getTierConfig("free").name}?`,
    answer:
      "Issue counts by severity, every finding title, one complete writeup with evidence and a fix, a downloadable PDF, and an optional credential-exposure check. It is enough to judge whether your exposure needs attention.",
  },
  {
    question: "How long does a scan take?",
    answer:
      "Most scans finish within a couple of minutes. The report opens on its own page, and the link is also sent to the email you scan with.",
  },
  {
    question: "Can I cancel a subscription?",
    answer:
      "Yes. Paid levels are monthly, with no annual commitment. Manage or cancel from the billing portal linked on your paid report. Reports you already unlocked stay readable after you cancel.",
  },
  {
    question: "Will the scan break my website?",
    answer:
      "Full Surface includes active testing, so it asks you to explicitly authorize that before it starts — choose it only for targets where active exploitation attempts are acceptable. Overview and Continuous do not require that authorization.",
  },
];

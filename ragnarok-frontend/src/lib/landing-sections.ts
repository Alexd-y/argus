import { getTierConfig } from "@/lib/scan-tiers";

/** Landing page sections that have their own URL, e.g. /pricing. The key is both the path and the element id. */
export const LANDING_SECTIONS = {
  "what-it-checks": "What Ragnarøk checks",
  "how-it-works": "How it works",
  "sample-report": "Sample report",
  pricing: "Pricing",
  "manual-pentest": "Manual pentest and remediation",
  faq: "FAQ",
} as const;

export type LandingSection = keyof typeof LANDING_SECTIONS;

export const LANDING_TITLE = "Online Website Pentest — Free External Security Scan | Ragnarøk";

export const LANDING_SECTION_DESCRIPTIONS: Record<LandingSection, string> = {
  "what-it-checks":
    "What Ragnarøk's automated external pentest checks: open services, known vulnerabilities, TLS and HTTP headers, subdomains and leaked credentials — and what it does not cover.",
  "how-it-works":
    "How Ragnarøk works: enter your domain, verify ownership with DNS or a file, review findings within minutes, then fix and retest. The scan always runs before you pay.",
  "sample-report":
    "See a sample Ragnarøk Full Surface report: severity breakdown, subdomain inventory, evidence for every finding, step-by-step fixes and credential exposure.",
  pricing: `Ragnarøk pricing: free ${getTierConfig("free").name} scan, ${getTierConfig("standard").name} at ${getTierConfig("standard").priceLabel} and ${getTierConfig("premium").name} at ${getTierConfig("premium").priceLabel}. Scan first, pay only to unlock the full report.`,
  "manual-pentest":
    "Need a manual penetration test or help fixing findings? Svalbard Security runs scoped pentests for application logic, APIs and audits such as ISO 27001 and SOC 2.",
  faq: "Answers about Ragnarøk: is it a real pentest, ISO 27001 and SOC 2, domain ownership, when you pay, scan duration, cancelling and whether scans can break your site.",
};

export function landingSectionTitle(section: LandingSection): string {
  return `${LANDING_SECTIONS[section]} | Ragnarøk`;
}

export function isLandingSection(value: string): value is LandingSection {
  return Object.hasOwn(LANDING_SECTIONS, value);
}

export function sectionFromPath(pathname: string): LandingSection | null {
  const slug = pathname.replace(/^\/+|\/+$/g, "");
  return isLandingSection(slug) ? slug : null;
}

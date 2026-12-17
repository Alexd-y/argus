import { AUTOMATED_COVERAGE_PCT, COMPANY_URL, LANDING_FAQ, PENTEST_CONTACT_URL, SITE_URL } from "@/lib/landing-content";
import { LANDING_SECTIONS } from "@/lib/landing-sections";
import { MAX_EXTRA_SCANS, SCAN_METHOD_LABEL, SCAN_TIERS } from "@/lib/scan-tiers";
import { SITE_DESCRIPTION } from "@/lib/seo";

export const dynamic = "force-static";

function tierLines(): string {
  return SCAN_TIERS.map((tier) => {
    const included = tier.features.filter((f) => f.included).map((f) => f.text);
    const extra = tier.extraScanPriceLabel
      ? ` Up to ${MAX_EXTRA_SCANS} extra scans per period at ${tier.extraScanPriceLabel} each.`
      : "";
    return [
      `### ${tier.name} — ${tier.priceLabel}`,
      "",
      `${tier.description}${extra}`,
      "",
      ...included.map((text) => `- ${text}`),
    ].join("\n");
  }).join("\n\n");
}

function body(): string {
  const sections = Object.entries(LANDING_SECTIONS)
    .map(([slug, title]) => `- [${title}](${SITE_URL}/${slug})`)
    .join("\n");
  const faq = LANDING_FAQ.map((item) => `### ${item.question}\n\n${item.answer}`).join("\n\n");

  return `# Ragnarøk

> ${SITE_DESCRIPTION}

Ragnarøk is a self-serve automated external penetration test (attack-surface assessment) made by Svalbard Security Inc. (${COMPANY_URL}). ${SCAN_METHOD_LABEL}: it checks a domain from the public internet and reports open services, known vulnerabilities, SSL/TLS and HTTP header issues, subdomains and leaked credentials. It covers about ${AUTOMATED_COVERAGE_PCT}% of what a manual external penetration test looks at.

Key facts:

- Only domains the customer owns can be scanned. Ownership is proven with a DNS TXT record or a file uploaded to the site before any scan starts.
- Every plan scans first. The free Overview needs no card. Paid plans show severity counts and finding titles from the customer's own scan, and the customer subscribes only to unlock the full report.
- Paid plans are monthly subscriptions in Canadian dollars with no annual commitment, cancellable from the billing portal. Unlocked reports stay readable after cancelling.
- A Ragnarøk report is not evidence of a full penetration test for ISO 27001, SOC 2 or similar audits. Svalbard Security runs manual pentests for that.
- Not covered: logged-in application logic, internal networks, social engineering, and domains the customer is not authorized to test.

## Plans

${tierLines()}

## Pages

- [Home](${SITE_URL}/): what Ragnarøk is, how it works, pricing and FAQ
- [Start a scan](${SITE_URL}/start)
- [Sample Full Surface report](${SITE_URL}/sample)
- [System status](${SITE_URL}/status)
${sections}

## Contact

- Manual penetration testing, remediation and sales: ${PENTEST_CONTACT_URL}
- Company: ${COMPANY_URL}

## FAQ

${faq}
`;
}

export function GET() {
  return new Response(body(), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}

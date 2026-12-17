import type { Metadata } from "next";
import { Suspense, type ReactNode } from "react";
import Link from "next/link";
import { PageShell } from "@/components/PageShell";
import { TierComparisonTable } from "@/components/TierComparisonTable";
import { ButtonLink, buttonClass } from "@/components/ui/Button";
import { SpotlightCard } from "@/components/ui/SpotlightCard";
import { HeroBackdrop } from "@/components/landing/HeroBackdrop";
import { DecodeText } from "@/components/landing/DecodeText";
import { ScanReplay } from "@/components/landing/ScanReplay";
import { HeroDomainForm } from "@/components/landing/HeroDomainForm";
import { LandingScroller } from "@/components/landing/LandingScroller";
import { CheckoutErrorNotice } from "@/components/landing/CheckoutErrorNotice";
import { SectionLink } from "@/components/landing/SectionLink";
import { LANDING_TITLE } from "@/lib/landing-sections";
import { ReportPreviews } from "@/components/landing/ReportPreviews";
import { SampleStats, type SampleStat } from "@/components/landing/SampleStats";
import { ARC_COLOR } from "@/components/scan/SeverityDonut";
import { SAMPLE_SCAN_BEFORE } from "@/components/sample/sample-scans";
import { SCAN_TIERS, SCAN_METHOD_LABEL, getScanCtaLabel, getTierConfig, type ScanTier } from "@/lib/scan-tiers";
import {
  AUTOMATED_COVERAGE_PCT,
  COMPANY_URL,
  LANDING_FAQ,
  PENTEST_CONTACT_URL,
  SITE_URL,
} from "@/lib/landing-content";
import { SITE_DESCRIPTION, pageMetadata } from "@/lib/seo";

export const LANDING_METADATA: Metadata = pageMetadata({
  title: LANDING_TITLE,
  description: SITE_DESCRIPTION,
  path: "/",
});

const STEPS = [
  { title: "Enter your domain", body: "Enter the website to test and an email for the report, then choose a plan or the free overview." },
  { title: "Verify ownership", body: "Add a DNS TXT record or upload a file to your site. Scans only run on domains you control." },
  { title: "Review the findings", body: "The scan runs from the internet and usually finishes within a few minutes." },
  { title: "Fix and retest", body: "Unlock the full report if you need it, fix the issues, then rescan to compare results." },
];

const HUMAN_OFFERS = [
  "Manual testing of logged-in flows, business logic, APIs and internal infrastructure",
  "A formal penetration test report you can give to auditors",
  "Fixing the findings from your Ragnarøk report, then retesting to confirm they are resolved",
];

const PLAN_FIT: { tier: ScanTier; fit: string }[] = [
  { tier: "free", fit: "You want a quick read on your public exposure before deciding anything." },
  {
    tier: "standard",
    fit: "You run one main site and need every serious finding explained, with retests after each fix.",
  },
  {
    tier: "premium",
    fit: "You have many subdomains or a launch, questionnaire or audit coming, and want every finding down to low severity with step-by-step fixes.",
  },
];

const sampleResults = SAMPLE_SCAN_BEFORE.results;
const SAMPLE_STATS: SampleStat[] = [
  { label: "Critical", value: sampleResults?.critical ?? 0, color: ARC_COLOR.critical },
  { label: "Important", value: sampleResults?.high ?? 0, color: ARC_COLOR.high },
  { label: "Medium", value: sampleResults?.medium ?? 0, color: ARC_COLOR.medium },
  { label: "Low", value: sampleResults?.low ?? 0, color: ARC_COLOR.low },
];
const REPLAY_SUMMARY = `→ ${SAMPLE_STATS.map((s) => `${s.value} ${s.label.toLowerCase()}`).join(" · ")}`;

const ORGANIZATION_ID = `${COMPANY_URL}/#organization`;

const jsonLd = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": ORGANIZATION_ID,
      name: "Svalbard Security Inc.",
      url: COMPANY_URL,
      logo: `${SITE_URL}/favicon/android-chrome-512x512.png`,
      contactPoint: {
        "@type": "ContactPoint",
        contactType: "sales",
        url: PENTEST_CONTACT_URL,
        availableLanguage: "en",
      },
    },
    {
      "@type": "WebSite",
      "@id": `${SITE_URL}/#website`,
      name: "Ragnarøk",
      url: SITE_URL,
      description: SITE_DESCRIPTION,
      inLanguage: "en-CA",
      publisher: { "@id": ORGANIZATION_ID },
    },
    {
      "@type": "SoftwareApplication",
      name: "Ragnarøk",
      applicationCategory: "SecurityApplication",
      operatingSystem: "Web",
      url: SITE_URL,
      description:
        "Automated external penetration test and attack-surface assessment for websites and domains you own.",
      publisher: { "@id": ORGANIZATION_ID },
      offers: SCAN_TIERS.map((tier) => ({
        "@type": "Offer",
        name: tier.name,
        description: tier.description,
        price: tier.priceCents === null ? "0" : (tier.priceCents / 100).toFixed(2),
        priceCurrency: (tier.currency ?? "cad").toUpperCase(),
        url: `${SITE_URL}/start?tier=${tier.id}`,
      })),
    },
    {
      "@type": "FAQPage",
      mainEntity: LANDING_FAQ.map((item) => ({
        "@type": "Question",
        name: item.question,
        acceptedAnswer: { "@type": "Answer", text: item.answer },
      })),
    },
  ],
};

function Section({
  id,
  title,
  intro,
  children,
}: {
  id: string;
  title: string;
  intro?: ReactNode;
  children: ReactNode;
}) {
  const headingId = `${id}-heading`;
  return (
    <section id={id} aria-labelledby={headingId} className="scroll-mt-16 py-20 sm:py-32">
      <h2
        id={headingId}
        className="font-sans text-4xl sm:text-6xl font-normal tracking-[-0.035em] leading-[1.05] text-white mb-5"
      >
        {title}
      </h2>
      {intro ? (
        <p className="max-w-2xl font-sans text-base sm:text-lg text-neutral-400 leading-relaxed mb-10 sm:mb-14">
          {intro}
        </p>
      ) : (
        <div className="mb-10 sm:mb-14" />
      )}
      {children}
    </section>
  );
}

function FeatureMark({ included }: { included: boolean }) {
  return (
    <>
      <span
        aria-hidden
        className={`inline-block w-4 text-center text-sm font-bold ${included ? "text-emerald-400" : "text-neutral-500"}`}
      >
        {included ? "✓" : "—"}
      </span>
      <span className="sr-only">{included ? "Included:" : "Not included:"}</span>
    </>
  );
}

export function LandingPage() {
  return (
    <PageShell mainClassName="">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, "\\u003c") }}
      />

      <LandingScroller />

      <Suspense fallback={null}>
        <CheckoutErrorNotice />
      </Suspense>

      <section className="relative isolate flex min-h-[70svh] flex-col items-center justify-center pt-28 pb-16 sm:pt-40 sm:pb-20 text-center">
        <HeroBackdrop />
        <h1 className="font-sans text-5xl sm:text-7xl font-medium tracking-[-0.04em] text-white leading-[1.02] mb-7">
          See your website
          <br />
          <DecodeText text="the way an attacker does" className="text-[#E3CAFE]" />
        </h1>
        <p className="mx-auto max-w-2xl font-sans text-base sm:text-lg text-neutral-300 leading-relaxed mb-10">
          Ragnarøk scans a domain you own from the internet and reports exposed services, known vulnerabilities,
          TLS and header problems, subdomains and leaked credentials. The overview is free; you pay only if you
          unlock the full report.
        </p>
        <HeroDomainForm />
        <p className="mt-4 text-xs text-neutral-400">
          Or{" "}
          <Link href="/sample" className="text-neutral-200 underline underline-offset-2 hover:text-white">
            see a sample report
          </Link>{" "}
          first
        </p>
      </section>

      <Section
        id="what-it-checks"
        title="What Ragnarøk checks"
        intro={`${SCAN_METHOD_LABEL}. Ragnarøk only sees what is reachable from the internet, and every finding comes with evidence and a recommended fix.`}
      >
        <div className="mb-8">
          <ReportPreviews />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="border border-neutral-800 bg-neutral-900 rounded-sm p-5">
            <h3 className="font-sans text-lg text-white mb-3">Useful for</h3>
            <ul className="list-disc pl-4 space-y-2 text-xs text-neutral-300 leading-relaxed marker:text-neutral-500">
              <li>Checking your public exposure before a launch, audit or customer questionnaire</li>
              <li>Keeping an eye on changes to your site and infrastructure</li>
              <li>Confirming that fixes worked with a retest</li>
            </ul>
          </div>
          <div className="border border-neutral-800 bg-neutral-900 rounded-sm p-5">
            <h3 className="font-sans text-lg text-white mb-3">Not covered</h3>
            <ul className="list-disc pl-4 space-y-2 text-xs text-neutral-300 leading-relaxed marker:text-neutral-500">
              <li>Logged-in application logic, internal networks or social engineering</li>
              <li>Domains you don&apos;t own or aren&apos;t authorized to test</li>
              <li>Evidence of a full penetration test for ISO 27001, SOC 2 or similar audits</li>
              <li>
                Fixing the findings. The{" "}
                <SectionLink
                  href="/manual-pentest"
                  className="text-[#E3CAFE] underline underline-offset-2 hover:text-white"
                >
                  Svalbard team
                </SectionLink>{" "}
                does that separately
              </li>
            </ul>
          </div>
        </div>
      </Section>

      <Section
        id="how-it-works"
        title="How it works"
        intro="The scan always runs before you pay. Paid plans are billed only when you unlock a report."
      >
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
          <ol className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {STEPS.map((step, i) => (
              <li key={step.title} className="border border-neutral-800 bg-neutral-900 rounded-sm p-5">
                <h3 className="font-sans text-lg text-white mb-2">
                  <span className="text-brand-text mr-2">{i + 1}</span>
                  {step.title}
                </h3>
                <p className="text-xs text-neutral-400 leading-relaxed">{step.body}</p>
              </li>
            ))}
          </ol>
          <ScanReplay summary={REPLAY_SUMMARY} />
        </div>
      </Section>

      <Section id="sample-report" title="Sample report">
        <div className="border border-neutral-800 bg-neutral-900 rounded-sm p-6 sm:p-8">
          <div className="flex flex-col md:flex-row md:items-center gap-6 mb-6">
            <p className="flex-1 text-xs sm:text-sm text-neutral-300 leading-relaxed">
              A complete Full Surface report for a demo domain: severity breakdown, subdomain inventory, every
              finding with evidence and scanner output, step-by-step fixes, credential exposure, and changes since
              the last scan. The data is illustrative.
            </p>
            <ButtonLink href="/sample" variant="secondary" size="lg">
              Open sample report
            </ButtonLink>
          </div>
          <SampleStats stats={SAMPLE_STATS} />
        </div>
      </Section>

      <Section
        id="pricing"
        title="Pricing"
        intro="Every plan runs the same automated external scan. Plans differ in scope, how much of the report is unlocked, and how often you can rescan. Prices are in Canadian dollars."
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-10">
          {SCAN_TIERS.map((tier) => (
            <SpotlightCard
              key={tier.id}
              className={`p-5 ${tier.popular ? "border-[#A655F7] bg-[#A655F7]/[0.07]" : ""}`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <h3 className="font-sans text-xl text-white">{tier.name}</h3>
                {tier.popular && (
                  <span className="text-[10px] uppercase tracking-wider bg-brand-fill text-white px-2 py-0.5 rounded-sm">
                    Most popular
                  </span>
                )}
              </div>
              <p className={`text-lg mb-3 ${tier.priceCents === null ? "text-emerald-400" : "text-[#E3CAFE]"}`}>
                {tier.priceLabel}
              </p>
              <p className="text-xs text-neutral-400 leading-relaxed mb-5">{tier.description}</p>
              <ul className="space-y-1.5 text-xs mb-6 flex-1">
                {tier.features.map((f) => (
                  <li key={f.text} className={f.included ? "text-neutral-200" : "text-neutral-500"}>
                    <FeatureMark included={f.included} /> {f.text}
                  </li>
                ))}
              </ul>
              <ButtonLink href={`/start?tier=${tier.id}`} variant={tier.popular ? "primary" : "secondary"}>
                {getScanCtaLabel(tier.id)}
              </ButtonLink>
              <p className="mt-2 text-[11px] text-neutral-400">
                {tier.priceCents === null
                  ? "No card required."
                  : "The scan runs free. You're billed only if you unlock the report."}
              </p>
            </SpotlightCard>
          ))}
        </div>

        <h3 className="font-sans text-xl text-white mb-4">Plan comparison</h3>
        <div className="overflow-x-auto border border-neutral-800 rounded-sm bg-neutral-900">
          <TierComparisonTable highlight="premium" />
        </div>

        <div className="mt-10 grid grid-cols-1 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] gap-4">
          <div className="border border-neutral-800 bg-neutral-900 rounded-sm p-6">
            <h3 className="font-sans text-xl text-white mb-4">Which plan fits</h3>
            <dl className="space-y-4 text-xs leading-relaxed">
              {PLAN_FIT.map((item) => (
                <div key={item.tier}>
                  <dt className="text-neutral-200">{getTierConfig(item.tier).name}</dt>
                  <dd className="text-neutral-400">{item.fit}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-5 text-[11px] text-neutral-400 leading-relaxed">
              Monthly, no annual commitment. Cancel from the billing portal on your report; reports you unlocked stay
              readable.
            </p>
          </div>
          <div className="flex flex-col border border-neutral-800 bg-neutral-900 rounded-sm p-6">
            <h3 className="font-sans text-xl text-white mb-3">Buying for a team or an audit?</h3>
            <p className="flex-1 text-xs text-neutral-400 leading-relaxed mb-5">
              Ragnarøk is built by Svalbard Security, who also run manual penetration tests. Talk to us about several
              domains, or pairing continuous scanning with a manual pentest you can hand to auditors.
            </p>
            <div>
              <a href={PENTEST_CONTACT_URL} className={buttonClass("secondary", "lg")}>
                Talk to Svalbard
              </a>
            </div>
          </div>
        </div>
      </Section>

      <Section
        id="manual-pentest"
        title="Manual pentest and remediation"
        intro={`Ragnarøk's automated checks cover about ${AUTOMATED_COVERAGE_PCT}% of what a manual external penetration test looks at. For the rest, and for help fixing what the scan finds, the Svalbard Security team runs scoped engagements.`}
      >
        <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] border border-neutral-800 bg-neutral-900 rounded-sm">
          <div className="border-b lg:border-b-0 lg:border-r border-neutral-800 p-6 sm:p-8">
            <p className="font-sans text-6xl sm:text-7xl font-normal tracking-[-0.04em] text-white">
              ~{AUTOMATED_COVERAGE_PCT}%
            </p>
            <p className="mt-2 text-xs text-neutral-400">of a manual external pentest, covered by the automated scan</p>
            <div
              role="img"
              aria-label={`Automated scan covers about ${AUTOMATED_COVERAGE_PCT}%; manual testing covers the remaining ${100 - AUTOMATED_COVERAGE_PCT}%`}
              className="mt-6 flex h-2 overflow-hidden rounded-full bg-neutral-800"
            >
              <div className="bg-[#A655F7]" style={{ width: `${AUTOMATED_COVERAGE_PCT}%` }} />
            </div>
            <div aria-hidden className="mt-2 flex justify-between text-[10px] uppercase tracking-wider text-neutral-400">
              <span>Ragnarøk</span>
              <span>Manual only</span>
            </div>
            <p className="mt-8 border-l-2 border-amber-500/60 pl-3 text-xs text-neutral-300 leading-relaxed">
              A Ragnarøk report is not evidence of a full penetration test for ISO 27001, SOC 2 or other audits and
              regulators. Use a manual pentest for that.
            </p>
          </div>
          <div className="flex flex-col p-6 sm:p-8">
            <h3 className="font-sans text-xl text-white mb-4">What the Svalbard team adds</h3>
            <ul className="list-disc pl-4 space-y-3 text-sm text-neutral-300 leading-relaxed marker:text-neutral-500 mb-8 flex-1">
              {HUMAN_OFFERS.map((offer) => (
                <li key={offer}>{offer}</li>
              ))}
            </ul>
            <div>
              <a href={PENTEST_CONTACT_URL} className={buttonClass("primary", "lg")}>
                Contact Svalbard Security
              </a>
            </div>
          </div>
        </div>
      </Section>

      <Section id="faq" title="FAQ">
        <div className="border-t border-neutral-800">
          {LANDING_FAQ.map((item) => (
            <details key={item.question} className="group border-b border-neutral-800">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-4 text-sm text-neutral-200 hover:text-white [&::-webkit-details-marker]:hidden">
                {item.question}
                <span aria-hidden className="text-neutral-400 transition-transform group-open:rotate-45">
                  +
                </span>
              </summary>
              <p className="pb-5 pr-8 text-xs text-neutral-300 leading-relaxed">{item.answer}</p>
            </details>
          ))}
        </div>
      </Section>

      <section aria-labelledby="cta-heading" className="py-20 sm:py-32">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-6 border border-neutral-800 bg-neutral-900 rounded-sm p-6 sm:p-10">
          <div>
            <h2
              id="cta-heading"
              className="font-sans text-3xl sm:text-5xl font-normal tracking-[-0.035em] leading-[1.05] text-white mb-3"
            >
              Scan your domain
            </h2>
            <p className="text-xs sm:text-sm text-neutral-300">The overview is free and takes a few minutes.</p>
          </div>
          <div className="flex flex-col sm:flex-row gap-3 shrink-0">
            <ButtonLink href="/start" size="lg">
              Start a free scan
            </ButtonLink>
            <a href={PENTEST_CONTACT_URL} className={buttonClass("secondary", "lg")}>
              Contact us
            </a>
          </div>
        </div>
      </section>
    </PageShell>
  );
}

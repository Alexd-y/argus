"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import styles from "./pricing.module.css";

type Plan = {
  name: string;
  number: string;
  price: number;
  description: string;
  scope: string;
  cadence: string;
  features: string[];
  recommended?: boolean;
};

// Proposed commercial offers. Intentionally separate from the existing Stripe
// catalog: this page requests a scoped offer and does not create a checkout.
const plans: Plan[] = [
  {
    name: "Continuous", number: "01", price: 299,
    description: "A clear view of the website your business depends on.",
    scope: "1 hostname", cadence: "4 scan cycles / month",
    features: ["All finding severities included", "Evidence & actionable fixes", "TLS and security header checks", "2 targeted retests / month"],
  },
  {
    name: "Full Surface", number: "02", price: 699,
    description: "Keep your wider external footprint in view.",
    scope: "Up to 10 hostnames", cadence: "6 scan cycles / month",
    features: ["Everything in Continuous", "Subdomain discovery & testing", "Prioritized remediation roadmap", "6 targeted retests / month"],
  },
  {
    name: "Managed", number: "03", price: 1490,
    description: "The platform. An expert. A clear next step.",
    scope: "Up to 10 hostnames", cadence: "6 scan cycles / month",
    features: ["Everything in Full Surface", "3 specialist hours / month", "Expert review of priority findings", "Monthly remediation discussion"],
    recommended: true,
  },
  {
    name: "Managed Plus", number: "04", price: 2490,
    description: "More coverage and more time with your security team.",
    scope: "Up to 25 hostnames", cadence: "6 scan cycles / month",
    features: ["Everything in Managed", "6 specialist hours / month", "Developer remediation guidance", "Monthly risk review"],
  },
];

const comparisons = [
  { group: "Coverage" },
  { label: "Hostnames in scope", values: ["1", "Up to 10", "Up to 10", "Up to 25"] },
  { label: "Scheduled scan cycles / month", values: ["4", "6", "6", "6"] },
  { label: "Subdomain discovery & testing", values: [false, true, true, true] },
  { label: "Targeted retests / month", values: ["2", "6", "6", "6"] },
  { group: "Every finding, made useful" },
  { label: "All severity levels & available evidence", values: [true, true, true, true] },
  { label: "Remediation guidance & PDF report", values: [true, true, true, true] },
  { label: "Prioritized remediation roadmap", values: [false, true, true, true] },
  { group: "Expert support" },
  { label: "Included specialist hours / month", values: ["—", "—", "3 hours", "6 hours"] },
  { label: "Expert review of priority findings", values: [false, false, true, true] },
  { label: "Monthly review call", values: [false, false, true, true] },
  { label: "Support acknowledgment", values: ["Email support", "Email support", "Next business day", "Next business day"] },
];

const faqs = [
  { question: "What counts as a hostname?", answer: "A hostname is one specific address, such as www.yourcompany.ca or app.yourcompany.ca. Full Surface and Managed cover up to 10 agreed hostnames under one primary domain. Managed Plus covers up to 25 agreed hostnames. Separate complex applications, environments, APIs and authenticated roles are scoped before work begins." },
  { question: "Is this a full manual penetration test?", answer: "The subscriptions provide scheduled automated external assessments. Managed plans add a defined number of specialist hours for reviewing priority findings and discussing remediation. A dedicated penetration test adds separately scoped manual testing, authentication, role and business-logic checks. It starts at CA$6,900." },
  { question: "How do scan cycles and retests work?", answer: "A scan cycle assesses the agreed scope using the selected testing profile. A targeted retest checks a specific finding after you fix it; it is not a new full assessment. Monthly cycles and retests are shown above. A scan that fails because of ARGUS does not use an included cycle." },
  { question: "What is included in specialist hours?", answer: "Finding review, investigation, report preparation, calls and remediation guidance all count toward your monthly allowance. Hours do not roll over. Additional work is agreed in advance at CA$175 per hour. Managed support covers business hours; it is not a 24/7 incident-response service." },
  { question: "How do billing and cancellation work?", answer: "Monthly plans renew monthly and can be cancelled before the next renewal. Annual plans are prepaid at the cost of 11 months; the displayed monthly equivalent is the annual total divided by 12. Taxes are additional. We confirm scope, start date and cancellation terms in your service agreement before charging you." },
  { question: "Can I use the report for an audit?", answer: "Reports document the agreed scope, findings, supporting evidence and testing limitations. Whether a report meets your audit or customer requirements depends on those requirements. Share them with us before choosing a plan so we can scope the right assessment." },
];

type Offer = { name: string; price: number; recurring: boolean; scope: string };
const cad = (value: number) => new Intl.NumberFormat("en-CA", {
  minimumFractionDigits: Number.isInteger(value) ? 0 : 2,
  maximumFractionDigits: 2,
}).format(value);

function Arrow({ diagonal = false }: { diagonal?: boolean }) {
  return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d={diagonal ? "M6 18 18 6M6 6h12v12" : "M4 12h15m-6-6 6 6-6 6"} stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

function Check() {
  return <svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true"><path d="m4 10 4 4 8-8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

function Mark() {
  return <svg width="30" height="30" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M16 2 29 9.5v13L16 30 3 22.5v-13Z" stroke="currentColor" strokeWidth="1.4"/><path d="m9 22 7-14 7 14M12 17h8" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"/></svg>;
}

export default function PricingPage() {
  const [annual, setAnnual] = useState(false);
  const [offer, setOffer] = useState<Offer | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    if (!offer) return;
    const dialog = dialogRef.current;
    if (!dialog) return;
    dialog.showModal();
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
      dialog.close();
    };
  }, [offer]);

  function selectPlan(plan: Plan) {
    setOffer({ name: plan.name, price: plan.price, recurring: true, scope: `${plan.scope}; ${plan.cadence}.` });
  }

  const offerPrice = offer ? offer.recurring ? annual ? `CA$${cad(offer.price * 11)} / year, prepaid` : `CA$${cad(offer.price)} / month` : `${offer.name === "Scoped Pentest" ? "From " : ""}CA$${cad(offer.price)} / assessment` : "";
  const emailBody = offer ? `Hello Svalbard Security,\n\nI would like to discuss ARGUS ${offer.name}.\n\nSelected pricing: ${offerPrice}\nScope: ${offer.scope}\n\nPlease help me confirm the scope and next steps.\n` : "";
  const contactHref = `mailto:info@svalbard.ca?subject=${encodeURIComponent(`ARGUS ${offer?.name ?? "pricing"} inquiry`)}&body=${encodeURIComponent(emailBody)}`;

  return (
    <div className={styles.page}>
      <a href="#plans" className={styles.skip}>Skip to plans</a>
      <header className={styles.header}>
        <div className={styles.headerInner}>
          <Link className={styles.brand} href="/" aria-label="ARGUS home"><Mark /><span>ARGUS<span className={styles.brandBy}>BY SVALBARD SECURITY</span></span></Link>
          <nav aria-label="Main navigation" className={styles.nav}>
            <Link href="/sample">Sample report</Link>
            <a href="#plans" aria-current="page">Pricing</a>
            <a className={styles.navContact} href="mailto:info@svalbard.ca">Talk to us <Arrow diagonal /></a>
          </nav>
        </div>
      </header>

      <main className={styles.container}>
        <section className={styles.hero} aria-labelledby="pricing-title">
          <div className={styles.eyebrow}><span className={styles.signal} /> SECURITY, WITH A CLEAR SCOPE</div>
          <h1 id="pricing-title">Know your exposure.<br /><span>Choose your coverage.</span></h1>
          <p>From your first website to your wider attack surface.<br className={styles.desktopBreak} /> Automated testing, actionable evidence, and experts when you need them.</p>
          <div className={styles.heroNotes}><span><Check /> Transparent CAD pricing</span><span><Check /> Clear testing boundaries</span><span><Check /> Fix guidance in every paid plan</span></div>
        </section>

        <section id="plans" aria-label="Subscription plans" className={styles.plansSection}>
          <div className={styles.planToolbar}>
            <div className={styles.planLabel}>YOUR COVERAGE, YOUR CADENCE</div>
            <div className={styles.billing} role="group" aria-label="Billing period">
              <button type="button" aria-pressed={!annual} onClick={() => setAnnual(false)}>Monthly</button>
              <button type="button" aria-pressed={annual} onClick={() => setAnnual(true)}>Yearly <span>1 month free</span></button>
            </div>
            <span className={styles.currency}>CAD <span>·</span> Taxes extra</span>
          </div>

          <div className={styles.planGrid}>
            {plans.map((plan) => (
              <article key={plan.name} className={`${styles.card} ${plan.recommended ? styles.recommended : ""}`}>
                <div className={styles.cardTop}><span>{plan.number} /</span>{plan.recommended && <span className={styles.recommendLabel}>RECOMMENDED</span>}</div>
                <h2>{plan.name}</h2>
                <p className={styles.planDescription}>{plan.description}</p>
                <div className={styles.priceBlock} aria-live="polite" aria-atomic="true">
                  <div className={`${styles.price} ${annual ? styles.annualPrice : ""}`}><span>CA$</span>{cad(annual ? plan.price * 11 / 12 : plan.price)}<small>/mo</small></div>
                  <p>{annual ? `CA$${cad(plan.price * 11)} billed yearly` : "Billed monthly. Cancel before renewal."}</p>
                </div>
                <button type="button" className={styles.planButton} onClick={() => selectPlan(plan)}>{plan.recommended ? "Let’s talk Managed" : `Explore ${plan.name}`}<Arrow /></button>
                <div className={styles.scope}><strong>{plan.scope}</strong><span>{plan.cadence}</span></div>
                <ul className={styles.features}>{plan.features.map((feature) => <li key={feature}><Check /><span>{feature}</span></li>)}</ul>
                <div className={styles.cardFoot}>{plan.number === "01" || plan.number === "02" ? "AUTOMATED ASSESSMENT" : "AUTOMATION + HUMAN EXPERTISE"}</div>
              </article>
            ))}
          </div>
          <p className={styles.scopeNote}>Every engagement starts with an agreed scope. Hostname limits do not represent unlimited applications or endpoints.</p>
          <div className={styles.freeStrip}>
            <div className={styles.freeIcon}><Mark /></div>
            <div><h3>Start with a little clarity. For free.</h3><p>One hostname. An exposure overview. One complete sample finding. No card required.</p></div>
            <Link href="/">Try a free overview <Arrow /></Link>
          </div>
        </section>

        <section className={styles.valueSection} aria-label="What every plan delivers">
          <div><span className={styles.smallNumber}>01 — DISCOVER</span><h3>See what’s exposed.</h3><p>Assess your agreed external scope and understand the issues that need attention.</p></div>
          <div><span className={styles.smallNumber}>02 — UNDERSTAND</span><h3>Evidence, not just alerts.</h3><p>See the available proof, the impact, and the limits of each assessment.</p></div>
          <div><span className={styles.smallNumber}>03 — IMPROVE</span><h3>A practical path to a fix.</h3><p>Give your team actionable guidance, then use targeted retests to check their work.</p></div>
        </section>

        <section id="compare" className={styles.compareSection} aria-labelledby="compare-title">
          <div className={styles.sectionHeading}><div><span className={styles.eyebrow}>THE DETAILS MATTER</span><h2 id="compare-title">Know exactly what’s included.</h2></div><p>Useful findings in every plan.<br />More coverage and expert time as you grow.</p></div>
          <div className={styles.tableScroll} tabIndex={0} role="region" aria-label="Plan comparison, scroll horizontally on small screens">
            <table className={styles.comparison}>
              <caption className={styles.srOnly}>ARGUS subscription features by plan</caption>
              <thead><tr><th scope="col">Your plan, at a glance</th>{plans.map((plan) => <th scope="col" key={plan.name} className={plan.recommended ? styles.highlightColumn : ""}>{plan.name}{plan.recommended && <span>RECOMMENDED</span>}</th>)}</tr></thead>
              <tbody>{comparisons.map((row) => "group" in row ? <tr className={styles.groupRow} key={row.group}><th colSpan={5} scope="colgroup">{row.group}</th></tr> : <tr key={row.label}><th scope="row">{row.label}</th>{row.values.map((value, index) => <td key={index} className={index === 2 ? styles.highlightColumn : ""}>{typeof value === "boolean" ? value ? <span className={styles.included}><Check /><span className={styles.srOnly}>Included</span></span> : <span aria-label="Not included" className={styles.notIncluded}>—</span> : value}</td>)}</tr>)}</tbody>
            </table>
          </div>
          <p className={styles.tableNote}>Expert hours include review, reporting, calls and guidance. Additional hours: CA$175, agreed in advance. Hours do not roll over.</p>
        </section>

        <section className={styles.oneTime} aria-labelledby="one-time-title">
          <div className={styles.sectionHeading}><div><span className={styles.eyebrow}>ONE CLEAR STARTING POINT</span><h2 id="one-time-title">Need an assessment, not a subscription?</h2></div></div>
          <div className={styles.engagementGrid}>
            <article className={styles.engagement}><div className={styles.engagementHeader}><span className={styles.tag}>A FOCUSED FIRST LOOK</span><span className={styles.engagementPrice}>CA$990 <small>/ once</small></span></div><h3>Security Assessment</h3><p>One small external application. An automated assessment, up to 2 hours of expert report review, and one targeted retest within 30 days.</p><button type="button" onClick={() => setOffer({ name: "Security Assessment", price: 990, recurring: false, scope: "One small external application; up to 2 hours of expert report review; one targeted retest within 30 days." })}>Discuss an assessment <Arrow diagonal /></button></article>
            <article className={styles.engagement}><div className={styles.engagementHeader}><span className={styles.tag}>GO DEEPER</span><span className={styles.engagementPrice}><small>from </small>CA$6,900</span></div><h3>Scoped Penetration Test</h3><p>Manual testing tailored to your application: authentication, user roles and business logic. A defined engagement with a report and retest.</p><button type="button" onClick={() => setOffer({ name: "Scoped Pentest", price: 6900, recurring: false, scope: "Manual testing of a separately agreed application scope, with reporting and a retest. Final price confirmed after scoping." })}>Scope your pentest <Arrow diagonal /></button></article>
          </div>
        </section>

        <section className={styles.faqSection} aria-labelledby="faq-title">
          <div className={styles.faqIntro}><span className={styles.eyebrow}>BEFORE YOU START</span><h2 id="faq-title">A few things<br />worth knowing.</h2><p>Need help choosing?<br /><a href="mailto:info@svalbard.ca">Talk to a real person <Arrow diagonal /></a></p></div>
          <div className={styles.faqList}>{faqs.map((faq) => <details key={faq.question}><summary>{faq.question}<span aria-hidden="true" className={styles.plus}>+</span></summary><p>{faq.answer}</p></details>)}</div>
        </section>

        <section className={styles.closing} aria-label="Contact ARGUS"><div><span className={styles.eyebrow}>YOUR NEXT STEP</span><h2>Make your next security decision<br />with a clearer picture.</h2></div><button type="button" onClick={() => selectPlan(plans[2])}>Find the right coverage <Arrow /></button></section>
      </main>

      <footer className={styles.footer}><div className={styles.footerInner}><Link className={styles.footerBrand} href="/"><Mark />ARGUS<span>by Svalbard Security</span></Link><div><a href="https://svalbard.ca/privacy">Privacy</a><a href="https://svalbard.ca/terms">Terms</a><a href="mailto:info@svalbard.ca">Contact <Arrow diagonal /></a></div></div><div className={styles.footerBottom}><span>© {new Date().getFullYear()} Svalbard Security Inc.</span><span>Clear scope. Evidence you can use.</span></div></footer>

      <dialog ref={dialogRef} className={styles.dialog} onClose={() => setOffer(null)} aria-labelledby="offer-title" aria-describedby="offer-description">
        <form method="dialog"><button className={styles.closeDialog} aria-label="Close inquiry" type="submit">×</button></form>
        <span className={styles.eyebrow}>LET’S DEFINE YOUR COVERAGE</span>
        <h2 id="offer-title">ARGUS {offer?.name}</h2>
        <p className={styles.offerPrice}>{offerPrice}</p>
        <p id="offer-description">{offer?.scope} We’ll confirm the application size, testing boundaries and service agreement with you before work begins.</p>
        <a className={styles.emailButton} href={contactHref}>Open email request <Arrow diagonal /></a>
        <p className={styles.dialogNote}>Opens your email app with the selected plan. No payment is taken.<br />You can also contact <a href="mailto:info@svalbard.ca">info@svalbard.ca</a>.</p>
      </dialog>
    </div>
  );
}

# Ragnarøk

Self-serve external attack-surface assessment by Svalbard Security.

Production URL: `https://ragnarok.svalbard.ca`  
Company site: `https://svalbard.ca`

## Setup

```bash
pnpm install
cp .env.example .env.local
```

## Stripe

1. Create a [Stripe](https://dashboard.stripe.com) account and copy your **test** secret key into `.env.local`:

   ```
   STRIPE_SECRET_KEY=sk_test_...
   NEXT_PUBLIC_BASE_URL=http://localhost:3000
   ```

2. Create products in Stripe Dashboard, each with a recurring monthly price:
   - Continuous (`standard`) — CA$1,891/month — **4 scans per month**
   - Full Surface (`premium`) — CA$2,947/month — **6 scans per month**

   Add the Product IDs (`prod_...`). The env var names keep their original suffixes: `ASGARD` is Continuous, `VALHALLA` is Full Surface.

   ```
   STRIPE_PRODUCT_ASGARD=prod_...
   STRIPE_PRODUCT_VALHALLA=prod_...
   ```

   Checkout looks up each product's default price. Optional one-time extra-scan products after the monthly quota is used:

   ```
   STRIPE_PRODUCT_ASGARD_EXTRA=prod_...
   STRIPE_PRODUCT_VALHALLA_EXTRA=prod_...
   ```

3. **Webhooks** (keeps unlock state reliable if the user closes the browser after payment):

   ```bash
   stripe listen --forward-to localhost:3000/api/webhooks/stripe
   ```

   Copy the webhook signing secret:

   ```
   STRIPE_WEBHOOK_SECRET=whsec_...
   ```

   Subscribe the production endpoint to `checkout.session.completed`, `invoice.paid`, `invoice.payment_failed`, `customer.subscription.updated` and `customer.subscription.deleted`, and enable the Stripe Customer Portal (used by **Manage billing** on paid reports).

4. **Database** — set `DATABASE_URL` to a Postgres instance. Tables are created on first use; `src/lib/db/schema.sql` holds the same DDL for manual setup. Without `DATABASE_URL`, state lives in process memory and is lost on restart (local dev only).

5. **Published findings** — Ragnarøk shows findings only from artifacts published by the Ragnarøk backend. `RAGNAROK_FINDINGS_MAP` maps hostnames to artifact URLs (default: `alleksy.com` → the demo artifact on GitHub). `RAGNAROK_FINDINGS_URL_TEMPLATE` and `RAGNAROK_FINDINGS_TOKEN` cover per-host and private artifacts. Targets without an artifact finish with "No published assessment yet"; no findings are shown and no scan is charged.

6. **Email (optional)** — set `RESEND_API_KEY` and `REPORT_FROM_EMAIL` to email a report link when a scan completes, and to let visitors email themselves the domain-verification steps.

## ARGUS backend integration

By default this app runs a self-contained demo scanner (progress derived from
elapsed time, findings from published artifacts). Point it at a real **ARGUS**
backend and every scan becomes real, end to end:

```
BACKEND_URL=http://backend:8000        # ARGUS API host (…/api/v1 added if missing)
BACKEND_API_KEY=...                    # server-only X-API-Key
# NEXT_PUBLIC_TENANT_ID=...            # only if the key is not tenant-bound
```

What changes when `BACKEND_URL` is set (see `src/lib/backend/`):

- `POST /api/scans` triggers a real scan via `POST /api/v1/scans`, mapping the
  billing tier to the ARGUS scan profile (`free→quick`, `standard→light`,
  `premium→deep`). The local scan record is still kept, so Stripe, quota,
  retests, domain verification and scan-diff keep working on top.
- `/scan/[id]` polls `GET /api/v1/scans/:id` for real phase progress and, on
  completion, maps `GET /api/v1/scans/:id/findings` (+ the report summary) into
  the existing canonical report model — full tier-gating is reused unchanged.
- The report download streams the official ARGUS PDF
  (`GET /api/v1/scans/:id/report`, tier `free→midgard`, `standard→asgard`,
  `premium→valhalla`), falling back to the in-process branded PDF on any error.

Set `ARGUS_DEMO_MODE=true` to force the demo scanner even when a backend URL is
configured. With no `BACKEND_URL`, the demo path is used (local dev, tests).

## Run

```bash
pnpm dev
```

## Pages and entry points

The app serves two kinds of visitors on one domain:

| Route | Audience | Content |
|---|---|---|
| `/` | Search traffic ("online pentest of my website") and anyone new to Ragnarøk | Landing: what it is, how it works, sample report, plans and comparison, human pentest services, FAQ |
| `/start` | Visitors who already know the product | Scan form. `?tier=free\|standard\|premium` preselects a level |
| `/sample` | Both | Full Surface sample report |
| `/scan/[id]` | Customers | Private scan report (excluded from `robots.txt`) |
| `/status` | Everyone | Service status, read from `RAGNAROK_STATUS_URL` |
| `/how-it-works`, `/pricing`, `/faq`, `/what-it-checks`, `/sample-report`, `/manual-pentest` | Both | The landing page, scrolled to that section (canonical `/`). Defined in `src/lib/landing-sections.ts` |
| `/llms.txt` | AI assistants and search engines | Plain-text product facts, plans and FAQ, generated from `src/lib/scan-tiers.ts` and `src/lib/landing-content.ts` |

Linking from svalbard.ca:

- "Try Ragnarøk" / "Start a scan" buttons → `https://ragnarok.svalbard.ca/start`
- A specific plan → `https://ragnarok.svalbard.ca/start?tier=premium` (or `standard`)
- Product descriptions, "Learn more", ads and SEO campaigns → `https://ragnarok.svalbard.ca/`
- Pricing → `https://ragnarok.svalbard.ca/pricing`

Plan copy and prices live in `src/lib/scan-tiers.ts`; landing FAQ copy (also emitted as FAQ structured data and in `/llms.txt`) lives in `src/lib/landing-content.ts`. `sitemap.xml` and `robots.txt` are generated from `src/app/sitemap.ts` and `src/app/robots.ts`; the social preview image from `src/app/opengraph-image.tsx`. Section URLs stay out of the sitemap because their canonical is `/`.

## Status page

`/status` (and `/api/status` as JSON) fetches `RAGNAROK_STATUS_URL` on every request, with `Authorization: Bearer $RAGNAROK_STATUS_TOKEN` when set, and refreshes every minute in the browser. Without the URL, or when it fails, the page says so and shows every service except the portal as "Unknown". The endpoint should return:

```json
{
  "status": "operational",
  "updatedAt": "2026-11-09T23:59:00Z",
  "components": [
    { "id": "scanner", "name": "Scanner", "description": "Runs external scans", "status": "operational" }
  ],
  "incidents": [
    {
      "id": "inc-12",
      "title": "Scans delayed",
      "state": "resolved",
      "startedAt": "2026-11-08T14:00:00Z",
      "resolvedAt": "2026-11-08T15:10:00Z",
      "updates": [{ "at": "2026-11-08T14:05:00Z", "message": "Investigating slow scan queue." }]
    }
  ]
}
```

Component `status` is one of `operational`, `degraded`, `partial_outage`, `major_outage`, `maintenance`; incident `state` is one of `investigating`, `identified`, `monitoring`, `resolved`. `status` and `incidents` are optional; the overall status defaults to the worst component.

## Flow

- Start a scan at `/start` → progress at `/scan/[id]`
- Free Overview: download report immediately
- Paid tiers: scan runs free → **Unlock** via Stripe subscription → download report
- An email that already has an active subscription for the target at the same or a higher tier gets a 6-digit code by email after domain verification; entering it shows the remaining scans and starts the scan unlocked from the plan's quota. Without the code, `/api/scans` and checkout refuse instead of opening a second subscription. Needs email delivery; without it, subscribers retest from their latest report
- If Stripe has not settled the payment when the buyer returns, the report shows a "confirming payment" notice and unlocks when the webhook arrives
- Report pages are reached at `/scan/[id]`; `/report` and `/report/success` only redirect to `/start`
- Continuous includes **4 scans per month**; Full Surface includes **6**. Retest from the report while scans remain, or buy up to **3 extra scans** when the period quota is used up.
- Reports are shown on the scan page; a link is emailed on completion when Resend is configured.
- Retests show what changed since the previous scan of the same target.
- Cancelled or past-due subscriptions keep existing reports readable but pause retests and extra-scan purchases.
- Sample Full Surface report: `/sample`

## Notes

- Scans, entitlements, verification records, processed checkouts and rate-limit counters are stored in Postgres when `DATABASE_URL` is set.
- Every new target requires proof of ownership via DNS TXT or a well-known file. IP addresses and reserved TLDs are rejected.
- Scan creation and verification endpoints are rate-limited per IP and per target.
- Scan progress is derived from elapsed time and finalized on read or by a post-response task, so it works on serverless hosts.

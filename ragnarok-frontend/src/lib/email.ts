import { getBaseUrl } from "./stripe";

export function isEmailDeliveryEnabled(): boolean {
  return Boolean(process.env.RESEND_API_KEY?.trim() && process.env.REPORT_FROM_EMAIL?.trim());
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function sendEmail(
  kind: string,
  message: { to: string; subject: string; text: string; html: string }
): Promise<boolean> {
  const apiKey = process.env.RESEND_API_KEY?.trim();
  const from = process.env.REPORT_FROM_EMAIL?.trim();
  if (!apiKey || !from) return false;

  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({ from, ...message, to: [message.to] }),
    });
    if (!response.ok) {
      console.error(`[ragnarok] Resend rejected ${kind} email:`, response.status, await response.text());
      return false;
    }
    return true;
  } catch (error) {
    console.error(`[ragnarok] ${kind} email failed:`, error);
    return false;
  }
}

/** Sends the "report ready" notice. Returns false when delivery is disabled or fails. */
export async function sendScanCompleteEmail(scan: { id: string; email: string; target: string }): Promise<boolean> {
  if (!isEmailDeliveryEnabled()) return false;
  const target = escapeHtml(scan.target);
  const reportUrl = `${getBaseUrl()}/scan/${scan.id}`;
  return sendEmail("scan", {
    to: scan.email,
    subject: `Your Ragnarøk report for ${scan.target} is ready`,
    text: `Your Ragnarøk assessment of ${scan.target} has finished.\n\nOpen the report: ${reportUrl}\n\nAnyone with this link can view the report.`,
    html: `<p>Your Ragnarøk assessment of <strong>${target}</strong> has finished.</p><p><a href="${reportUrl}">Open the report</a></p><p style="color:#666;font-size:12px">Anyone with this link can view the report.</p>`,
  });
}

/** Sends the DNS and file instructions so the scan can be finished later or by whoever manages the domain. */
export async function sendVerificationInstructionsEmail(record: {
  email: string;
  target: string;
  token: string;
  relativeHost: string;
  fileUrl: string;
}): Promise<boolean> {
  if (!isEmailDeliveryEnabled()) return false;
  const resumeUrl = `${getBaseUrl()}/start?target=${encodeURIComponent(record.target)}`;
  const target = escapeHtml(record.target);
  const token = escapeHtml(record.token);
  const host = escapeHtml(record.relativeHost);
  const fileUrl = escapeHtml(record.fileUrl);
  return sendEmail("verification", {
    to: record.email,
    subject: `Finish verifying ${record.target} for your Ragnarøk scan`,
    text: [
      `To scan ${record.target}, prove ownership with either option below, then return to ${resumeUrl} with this email address to start the scan.`,
      "",
      `Option 1 — DNS TXT record`,
      `  Type: TXT`,
      `  Host / Name: ${record.relativeHost}`,
      `  Value: ${record.token}`,
      "",
      `Option 2 — File`,
      `  Serve this exact value over HTTPS at ${record.fileUrl}:`,
      `  ${record.token}`,
      "",
      "DNS changes usually appear within minutes but can take up to an hour. The value is unique to this email and domain.",
    ].join("\n"),
    html: `<p>To scan <strong>${target}</strong>, prove ownership with either option below, then <a href="${escapeHtml(resumeUrl)}">return to Ragnarøk</a> with this email address to start the scan.</p>
<p><strong>Option 1 — DNS TXT record</strong><br>Type: TXT<br>Host / Name: <code>${host}</code><br>Value: <code>${token}</code></p>
<p><strong>Option 2 — File</strong><br>Serve this exact value over HTTPS at <code>${fileUrl}</code>:<br><code>${token}</code></p>
<p style="color:#666;font-size:12px">DNS changes usually appear within minutes but can take up to an hour. The value is unique to this email and domain.</p>`,
  });
}

/** Sends the one-time code that lets a subscriber spend one of their plan's scans on a new scan. */
export async function sendSubscriptionCodeEmail(message: {
  email: string;
  target: string;
  planName: string;
  code: string;
}): Promise<boolean> {
  if (!isEmailDeliveryEnabled()) return false;
  const target = escapeHtml(message.target);
  const planName = escapeHtml(message.planName);
  return sendEmail("subscription-code", {
    to: message.email,
    subject: `${message.code} is your Ragnarøk confirmation code`,
    text: [
      `Someone is starting a new ${message.planName} scan of ${message.target} using your subscription.`,
      "",
      `Confirmation code: ${message.code}`,
      "",
      "The code expires in 10 minutes. If this wasn't you, ignore this email; no scan is used without the code.",
    ].join("\n"),
    html: `<p>Someone is starting a new <strong>${planName}</strong> scan of <strong>${target}</strong> using your subscription.</p>
<p style="font-size:24px;letter-spacing:4px;font-family:monospace"><strong>${message.code}</strong></p>
<p style="color:#666;font-size:12px">The code expires in 10 minutes. If this wasn't you, ignore this email; no scan is used without the code.</p>`,
  });
}

/**
 * Generic owner-confirmation code (second factor over domain proof) used for
 * owner-only actions such as managing billing or retesting. `action` is a short
 * human phrase, e.g. "manage billing for" or "retest".
 */
export async function sendOwnerCodeEmail(message: {
  email: string;
  target: string;
  action: string;
  code: string;
}): Promise<boolean> {
  if (!isEmailDeliveryEnabled()) return false;
  const target = escapeHtml(message.target);
  const action = escapeHtml(message.action);
  return sendEmail("owner-code", {
    to: message.email,
    subject: `${message.code} is your Ragnarøk confirmation code`,
    text: [
      `Someone asked to ${message.action} ${message.target}.`,
      "",
      `Confirmation code: ${message.code}`,
      "",
      "The code expires in 10 minutes. If this wasn't you, ignore this email; nothing happens without the code.",
    ].join("\n"),
    html: `<p>Someone asked to <strong>${action} ${target}</strong>.</p>
<p style="font-size:24px;letter-spacing:4px;font-family:monospace"><strong>${message.code}</strong></p>
<p style="color:#666;font-size:12px">The code expires in 10 minutes. If this wasn't you, ignore this email; nothing happens without the code.</p>`,
  });
}

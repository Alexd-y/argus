import { SITE_URL } from "./landing-content";

export function isTelegramEnabled(): boolean {
  return Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim() && process.env.TELEGRAM_CHAT_ID?.trim());
}

/** Accepts a plain chat ID, or `<chatId>_<topicId>` to post into a specific forum topic. */
function parseChatTarget(value: string): { chat_id: string; message_thread_id?: number } {
  const match = /^(-?\d+)_(\d+)$/.exec(value);
  if (!match) return { chat_id: value };
  const topicId = Number(match[2]);
  // Topic 1 is the group's General topic, which Telegram addresses by omitting the thread ID.
  return topicId === 1 ? { chat_id: match[1] } : { chat_id: match[1], message_thread_id: topicId };
}

/** Sends a plain-text message to the configured chat. Never throws; returns false when disabled or failed. */
async function sendTelegramMessage(text: string): Promise<boolean> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const chatId = process.env.TELEGRAM_CHAT_ID?.trim();
  if (!token || !chatId) return false;

  try {
    const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({ ...parseChatTarget(chatId), text, disable_web_page_preview: true }),
    });
    if (!response.ok) {
      console.error("[ragnarok] Telegram rejected message:", response.status, await response.text());
      return false;
    }
    return true;
  } catch (error) {
    // Do not log the error object itself: fetch errors can embed the request URL, which contains the bot token.
    console.error("[ragnarok] Telegram message failed:", error instanceof Error ? error.name : "unknown error");
    return false;
  }
}

/** Tells the operator chat that a scan was requested. */
export async function sendScanRequestedNotification(scan: {
  id: string;
  target: string;
  email: string;
  tier: string;
  parentScanId?: string | null;
}): Promise<boolean> {
  if (!isTelegramEnabled()) return false;
  return sendTelegramMessage(
    [
      scan.parentScanId ? "Scan requested (retest / follow-up)" : "Scan requested",
      "",
      `Target: ${scan.target}`,
      `Email: ${scan.email}`,
      `Tier: ${scan.tier}`,
      `Scan: ${process.env.NEXT_PUBLIC_BASE_URL?.trim() || SITE_URL}/scan/${scan.id}`,
    ].join("\n")
  );
}

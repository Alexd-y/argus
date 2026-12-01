export type ValidationResult = {
  valid: boolean;
  type: "url" | "ip" | "invalid" | "empty";
  message: string;
};

const RESERVED_SUFFIXES = ["local", "localhost", "internal", "test", "invalid", "example", "arpa", "lan", "home", "corp"];

const IP_NOT_SUPPORTED = "Enter a domain name. IP addresses can't be ownership-verified.";

export function isLocalIP(octets: number[]): boolean {
  if (octets[0] === 10) return true;
  if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
  if (octets[0] === 192 && octets[1] === 168) return true;
  if (octets[0] === 127) return true;
  if (octets.every((o) => o === 0)) return true;
  if (octets[0] === 169 && octets[1] === 254) return true;
  return false;
}

function hasReservedSuffix(value: string): boolean {
  const host = value.replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
  const tld = host.split(".").pop() ?? "";
  return RESERVED_SUFFIXES.includes(tld);
}

export function validateTarget(value: string): ValidationResult {
  if (!value.trim()) {
    return { valid: false, type: "empty", message: "" };
  }

  const urlPattern =
    /^https?:\/\/([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(\/.*)?$/;
  const ipPattern = /^https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?(\/.*)?$/;
  const bareIpPattern = /^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/;
  const bareDomainPattern =
    /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(\/.*)?$/;

  if (ipPattern.test(value) || bareIpPattern.test(value)) {
    const ipMatch = value.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/);
    const octets = ipMatch ? [ipMatch[1], ipMatch[2], ipMatch[3], ipMatch[4]].map(Number) : [];
    if (octets.length === 4 && octets.every((o) => o >= 0 && o <= 255) && isLocalIP(octets)) {
      return { valid: false, type: "invalid", message: "Local/private IPs not allowed" };
    }
    return { valid: false, type: "invalid", message: IP_NOT_SUPPORTED };
  }

  if (urlPattern.test(value) || bareDomainPattern.test(value)) {
    if (hasReservedSuffix(value)) {
      return { valid: false, type: "invalid", message: "Enter a public domain" };
    }
    return { valid: true, type: "url", message: urlPattern.test(value) ? "Valid URL" : "Valid domain" };
  }

  if (value.startsWith("http://") || value.startsWith("https://")) {
    return { valid: false, type: "invalid", message: "Invalid URL format" };
  }

  return { valid: false, type: "invalid", message: "Enter a valid domain or URL" };
}

export function normalizeTarget(value: string, selectedProtocol: string = "https"): string {
  const protocols = ["http://", "https://"];
  if (protocols.some((p) => value.startsWith(p))) {
    return value;
  }
  return selectedProtocol + "://" + value;
}

export function extractHostname(target: string, protocol: string = "https"): string {
  const normalized = normalizeTarget(target, protocol);
  return normalized.replace(/^https?:\/\//, "").split("/")[0];
}

export function inferProtocol(value: string): "https" | "http" {
  return value.trim().toLowerCase().startsWith("http://") ? "http" : "https";
}

export function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

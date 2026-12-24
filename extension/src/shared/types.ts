export interface SitePolicy {
  allowlist: string[];
  blocklist: string[];
}

export interface AgentCommand {
  id: string;
  tool: string;
  args: Record<string, unknown>;
}

export interface AgentResponse {
  id?: string;
  ok: boolean;
  result?: unknown;
  error?: string;
  code?: string;
}

export interface ElementFingerprint {
  element_id: string;
  role: string;
  text: string;
  type: string;
  is_password: boolean;
  bbox: { x: number; y: number; width: number; height: number };
}

export const FORBIDDEN_URL_PREFIXES: readonly string[] = [
  "chrome://",
  "edge://",
  "about:",
  "devtools://",
  "chrome-extension://",
  "extension://",
  "https://chromewebstore.google.com",
  "https://microsoftedge.microsoft.com/addons",
];

export function isRestrictedUrl(url: string | undefined): string | null {
  if (!url) return "Tab has no accessible URL";
  const lower = url.toLowerCase().trim();
  for (const prefix of FORBIDDEN_URL_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return `Browser forbids automation on restricted URL prefix '${prefix}'`;
    }
  }
  return null;
}

export function isSitePermitted(url: string | undefined, policy: SitePolicy): { ok: boolean; reason?: string } {
  const restricted = isRestrictedUrl(url);
  if (restricted) {
    return { ok: false, reason: restricted };
  }
  if (!url) {
    return { ok: false, reason: "Missing URL" };
  }

  let host = "";
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return { ok: false, reason: `Invalid URL: ${url}` };
  }

  for (const blocked of policy.blocklist) {
    const b = blocked.trim().toLowerCase();
    if (b && (host === b || host.endsWith(`.${b}`) || url.toLowerCase().includes(b))) {
      return { ok: false, reason: `Site '${host}' is on the Spacewalk blocklist` };
    }
  }

  const cleanAllow = policy.allowlist.map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (cleanAllow.length > 0) {
    const matched = cleanAllow.some(
      (a) => host === a || host.endsWith(`.${a}`) || url.toLowerCase().includes(a)
    );
    if (!matched) {
      return { ok: false, reason: `Site '${host}' is not in the Spacewalk allowlist` };
    }
  }

  return { ok: true };
}

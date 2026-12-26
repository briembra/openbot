export const SHIELD_MODES = ["automatic", "proxies", "warp", "tor", "off"] as const;
export type ShieldMode = (typeof SHIELD_MODES)[number];

export type ExitKind = "warp" | "proxy" | "tor" | "direct";

export interface ShieldProxy {
  readonly id: string;
  readonly label: string;
  /** http://user:pass@host:port or socks5://host:port */
  readonly url: string;
}

export interface ShieldConfig {
  readonly mode: ShieldMode;
  readonly thresholdPercent: number;
  readonly warpSocks: string;
  readonly torSocks: string;
  readonly torControl: string;
  readonly ledgerTtlMinutes: number;
  readonly proxies: readonly ShieldProxy[];
}

export interface ShieldEndpoint {
  readonly host: string;
  readonly port: number;
}

export type ExitTarget =
  | { readonly kind: "direct" }
  | {
      readonly kind: "socks5";
      readonly host: string;
      readonly port: number;
      readonly username: string | null;
      readonly password: string | null;
    }
  | {
      readonly kind: "http";
      readonly host: string;
      readonly port: number;
      readonly username: string | null;
      readonly password: string | null;
    };

export interface ShieldActiveExit {
  readonly kind: ExitKind;
  readonly label: string;
  readonly ip: string | null;
  readonly latencyMs: number | null;
  readonly since: number;
}

export interface ShieldLedgerEntry {
  readonly ip: string;
  readonly kind: ExitKind;
  readonly lastUsed: number;
  readonly hits: number;
}

export interface ShieldProxyView {
  readonly id: string;
  readonly label: string;
  readonly scheme: string;
  readonly host: string;
  readonly port: number;
  readonly active: boolean;
  readonly used: boolean;
}

export type ShieldState = "protected" | "limit" | "off" | "error" | "checking";

export type ShieldRotationTrigger = "manual" | "threshold" | "limit";

export interface ShieldStatus {
  readonly mode: ShieldMode;
  readonly state: ShieldState;
  readonly phase: "idle" | "rotating";
  readonly active: ShieldActiveExit | null;
  readonly error: string | null;
  readonly proxyPort: number | null;
  readonly thresholdPercent: number;
  readonly ledgerCount: number;
  readonly recentIps: readonly ShieldLedgerEntry[];
  readonly proxies: readonly ShieldProxyView[];
  readonly lastRotatedAt: number | null;
  readonly rotationCount: number;
  readonly lastRotationTrigger: ShieldRotationTrigger | null;
  readonly provider: "opencode";
}

export const DEFAULT_SHIELD_CONFIG: ShieldConfig = {
  mode: "automatic",
  thresholdPercent: 85,
  warpSocks: "127.0.0.1:40000",
  torSocks: "127.0.0.1:9050",
  torControl: "127.0.0.1:9051",
  ledgerTtlMinutes: 360,
  proxies: [],
};

export function parseEndpoint(text: string): ShieldEndpoint | null {
  const trimmed = text.trim();
  const match = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/u.exec(trimmed) ?? /^([^:\s]+):(\d{1,5})$/u.exec(trimmed);
  if (!match) return null;
  const host = match[1];
  const port = Number(match[2]);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

export interface ParsedProxyUrl {
  readonly scheme: "http" | "socks5";
  readonly host: string;
  readonly port: number;
  readonly username: string | null;
  readonly password: string | null;
}

export function parseProxyUrl(url: string): ParsedProxyUrl | null {
  let parsed: URL;
  try {
    parsed = new URL(url.trim());
  } catch {
    return null;
  }
  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  const normalized = scheme === "https" ? "http" : scheme === "socks5h" ? "socks5" : scheme;
  if (normalized !== "http" && normalized !== "socks5") return null;
  if (!parsed.hostname) return null;
  const port = parsed.port === "" ? (normalized === "http" ? 80 : 1080) : Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return {
    scheme: normalized,
    host: parsed.hostname.replace(/^\[|\]$/gu, ""),
    port,
    username: parsed.username === "" ? null : decodeURIComponent(parsed.username),
    password: parsed.password === "" ? null : decodeURIComponent(parsed.password),
  };
}

export function proxyTarget(proxy: ParsedProxyUrl): ExitTarget {
  return proxy.scheme === "socks5"
    ? { kind: "socks5", host: proxy.host, port: proxy.port, username: proxy.username, password: proxy.password }
    : { kind: "http", host: proxy.host, port: proxy.port, username: proxy.username, password: proxy.password };
}

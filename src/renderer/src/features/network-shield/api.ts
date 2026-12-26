export type ShieldMode = "automatic" | "proxies" | "warp" | "tor" | "off";

export interface ShieldActiveExit {
  readonly kind: "warp" | "proxy" | "tor" | "direct";
  readonly label: string;
  readonly ip: string | null;
  readonly latencyMs: number | null;
  readonly since: number;
}

export interface ShieldLedgerEntry {
  readonly ip: string;
  readonly kind: string;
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

export interface ShieldStatus {
  readonly mode: ShieldMode;
  readonly state: "protected" | "limit" | "off" | "error" | "checking";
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
  readonly lastRotationTrigger: "manual" | "threshold" | "limit" | null;
  readonly provider: "opencode";
}

export interface NetworkShieldBridge {
  status(): Promise<ShieldStatus>;
  setMode(mode: ShieldMode): Promise<ShieldStatus>;
  switchNow(): Promise<ShieldStatus>;
  test(): Promise<ShieldStatus>;
  addProxy(label: string, url: string): Promise<ShieldStatus>;
  removeProxy(id: string): Promise<ShieldStatus>;
  setThreshold(percent: number): Promise<ShieldStatus>;
  clearLedger(): Promise<ShieldStatus>;
  onStatus(listener: (status: ShieldStatus) => void): () => void;
}

function isStatus(value: unknown): value is ShieldStatus {
  if (value === null || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return typeof record.mode === "string" && typeof record.state === "string";
}

export function networkShieldBridge(): NetworkShieldBridge | null {
  const api = (window as unknown as { openbot?: { networkShield?: Partial<NetworkShieldBridge> } }).openbot;
  const bridge = (api?.networkShield ?? null) as NetworkShieldBridge | null;
  if (bridge === null) return null;
  const normalized: NetworkShieldBridge = {
    status: () =>
      Promise.resolve(bridge.status()).then((value: unknown) => {
        if (!isStatus(value)) throw new Error("Invalid shield status.");
        return value;
      }),
    setMode: (mode) => Promise.resolve(bridge.setMode(mode)),
    switchNow: () => Promise.resolve(bridge.switchNow()),
    test: () => Promise.resolve(bridge.test()),
    addProxy: (label, url) => Promise.resolve(bridge.addProxy(label, url)),
    removeProxy: (id) => Promise.resolve(bridge.removeProxy(id)),
    setThreshold: (percent) => Promise.resolve(bridge.setThreshold(percent)),
    clearLedger: () => Promise.resolve(bridge.clearLedger()),
    onStatus: (listener) => bridge.onStatus?.(listener) ?? (() => undefined),
  };
  return normalized;
}

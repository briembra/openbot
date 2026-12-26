import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { IpLedger } from "./ip-ledger";
import { ensureTorRuntime, ensureWarpRuntime, hasWarpClient, readTorCookie } from "./provision";
import { ShieldProxyServer } from "./proxy-server";
import { probeExit, reconnectWarp, requestTorNewIdentity } from "./tunnel";
import type {
  ExitTarget,
  ShieldActiveExit,
  ShieldConfig,
  ShieldMode,
  ShieldProxy,
  ShieldRotationTrigger,
  ShieldStatus,
} from "./types";
import { DEFAULT_SHIELD_CONFIG, parseEndpoint, parseProxyUrl, proxyTarget, SHIELD_MODES } from "./types";

const PROBE_TIMEOUT_MS = 7_000;
const WARP_WAIT_MS = 600;
const TOR_NEWNYM_WAIT_MS = 1_600;
const WARP_PROBE_ATTEMPTS = 4;
const WARP_PROBE_DELAY_MS = 900;

type ShieldListener = (status: ShieldStatus) => void;

interface Candidate {
  readonly kind: "warp" | "proxy" | "tor" | "direct";
  readonly id: string;
  readonly label: string;
  readonly target: ExitTarget;
  /** Prepares the exit to show a different egress IP before the probe. */
  readonly prepare?: () => Promise<void>;
}

function coerceConfig(raw: unknown): ShieldConfig {
  if (raw === null || typeof raw !== "object") return DEFAULT_SHIELD_CONFIG;
  const record = raw as Record<string, unknown>;
  const mode = SHIELD_MODES.includes(record.mode as ShieldMode)
    ? (record.mode as ShieldMode)
    : DEFAULT_SHIELD_CONFIG.mode;
  const threshold =
    typeof record.thresholdPercent === "number" && Number.isFinite(record.thresholdPercent)
      ? Math.max(50, Math.min(99, Math.round(record.thresholdPercent)))
      : DEFAULT_SHIELD_CONFIG.thresholdPercent;
  const endpointText = (value: unknown, fallback: string): string =>
    typeof value === "string" && parseEndpoint(value) !== null ? value.trim() : fallback;
  const proxies: ShieldProxy[] = Array.isArray(record.proxies)
    ? record.proxies.flatMap((entry): ShieldProxy[] => {
        if (entry === null || typeof entry !== "object") return [];
        const proxy = entry as Record<string, unknown>;
        if (typeof proxy.url !== "string" || parseProxyUrl(proxy.url) === null) return [];
        return [
          {
            id: typeof proxy.id === "string" && proxy.id !== "" ? proxy.id : randomUUID(),
            label: typeof proxy.label === "string" && proxy.label !== "" ? proxy.label : "Custom proxy",
            url: proxy.url,
          },
        ];
      })
    : [];
  const ttl =
    typeof record.ledgerTtlMinutes === "number" && Number.isFinite(record.ledgerTtlMinutes)
      ? Math.max(5, Math.min(43_200, Math.round(record.ledgerTtlMinutes)))
      : DEFAULT_SHIELD_CONFIG.ledgerTtlMinutes;
  return {
    mode,
    thresholdPercent: threshold,
    warpSocks: endpointText(record.warpSocks, DEFAULT_SHIELD_CONFIG.warpSocks),
    torSocks: endpointText(record.torSocks, DEFAULT_SHIELD_CONFIG.torSocks),
    torControl: endpointText(record.torControl, DEFAULT_SHIELD_CONFIG.torControl),
    ledgerTtlMinutes: ttl,
    proxies,
  };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Coordinates egress rotation for provider CLIs.
 * Owns the config file, the IP ledger, the loopback proxy and the active exit.
 */
export class NetworkShield {
  readonly #dataDirectory: string;
  readonly #configFile: string;
  readonly #ledgerFile: string;
  #config: ShieldConfig = DEFAULT_SHIELD_CONFIG;
  #ledger: IpLedger;
  #proxy: ShieldProxyServer;
  #listeners = new Set<ShieldListener>();
  #started: Promise<void> | null = null;
  #active: ShieldActiveExit | null = null;
  #activeProxyId: string | null = null;
  #state: ShieldStatus["state"] = "off";
  #phase: ShieldStatus["phase"] = "idle";
  #error: string | null = null;
  #lastRotatedAt: number | null = null;
  #rotationCount = 0;
  #lastRotationTrigger: ShieldRotationTrigger | null = null;
  #pendingTrigger: ShieldRotationTrigger = "manual";
  #rotation: Promise<void> | null = null;
  #runToken = 0;
  #thresholdAnchor: number | null = null;
  #preparedMode: ShieldMode | null = null;
  #warpReady = false;
  #torReady = false;

  constructor(dataDirectory: string) {
    this.#dataDirectory = dataDirectory;
    this.#configFile = `${dataDirectory.replace(/[\\/]+$/u, "")}/network-shield.json`;
    this.#ledgerFile = `${dataDirectory.replace(/[\\/]+$/u, "")}/network-shield-ips.json`;
    this.#config = this.#loadConfig();
    this.#ledger = new IpLedger(this.#ledgerFile, this.#config.ledgerTtlMinutes);
    this.#proxy = new ShieldProxyServer({
      exitFor: () => this.#currentTarget(),
      onFailure: () => undefined,
    });
  }

  #loadConfig(): ShieldConfig {
    if (!existsSync(this.#configFile)) return { ...DEFAULT_SHIELD_CONFIG };
    try {
      return coerceConfig(JSON.parse(readFileSync(this.#configFile, "utf8")));
    } catch {
      return { ...DEFAULT_SHIELD_CONFIG };
    }
  }

  #saveConfig(): void {
    try {
      mkdirSync(dirname(this.#configFile), { recursive: true });
      writeFileSync(this.#configFile, JSON.stringify(this.#config, null, 2), "utf8");
    } catch {
      // A failed save leaves the running session intact.
    }
  }

  get config(): ShieldConfig {
    return this.#config;
  }

  /** Starts the loopback proxy once and selects an initial exit for the saved mode. */
  ensureStarted(): Promise<void> {
    if (this.#started !== null) return this.#started;
    this.#started = (async () => {
      try {
        await this.#proxy.start();
        this.#emit();
        if (this.#config.mode !== "off") {
          await this.#prepareRuntime();
          await this.#activate(this.#modeCandidates());
        }
      } catch (error) {
        this.#started = null;
        throw error;
      }
    })();
    return this.#started;
  }

  /** Environment variables that point the OpenCode CLI to the shield proxy. Empty when shield is off. */
  providerEnv(): Record<string, string> {
    if (this.#config.mode === "off") return {};
    const port = this.#proxy.port;
    if (port === null) return {};
    const url = `http://127.0.0.1:${port}`;
    const existing = (process.env.NO_PROXY ?? process.env.no_proxy ?? "").trim();
    const noProxy = [existing, "localhost", "127.0.0.1", "::1"].filter((part) => part !== "").join(",");
    return {
      HTTP_PROXY: url,
      HTTPS_PROXY: url,
      ALL_PROXY: url,
      NO_PROXY: noProxy,
      no_proxy: noProxy,
    };
  }

  status(): ShieldStatus {
    const parsed = new Map(this.#config.proxies.map((proxy) => [proxy.id, parseProxyUrl(proxy.url)]));
    return {
      mode: this.#config.mode,
      state: this.#config.mode === "off" ? "off" : this.#state,
      phase: this.#phase,
      active: this.#active,
      error: this.#error,
      proxyPort: this.#proxy.port,
      thresholdPercent: this.#config.thresholdPercent,
      ledgerCount: this.#ledger.count(),
      recentIps: this.#ledger.recent(),
      proxies: this.#config.proxies.map((proxy) => {
        const target = parsed.get(proxy.id) ?? null;
        return {
          id: proxy.id,
          label: proxy.label,
          scheme: target?.scheme ?? "?",
          host: target?.host ?? "?",
          port: target?.port ?? 0,
          active: this.#activeProxyId === proxy.id,
          used: false,
        };
      }),
      lastRotatedAt: this.#lastRotatedAt,
      rotationCount: this.#rotationCount,
      lastRotationTrigger: this.#lastRotationTrigger,
      provider: "opencode",
    };
  }

  subscribe(listener: ShieldListener): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  #emit(): void {
    const snapshot = this.status();
    for (const listener of this.#listeners) {
      try {
        listener(snapshot);
      } catch {
        // One broken listener must not stop the shield.
      }
    }
  }

  #currentTarget(): ExitTarget {
    const mode = this.#config.mode;
    if (mode === "off") return { kind: "direct" };
    const active = this.#active;
    if (active === null) throw new Error(this.#error ?? "No shield exit is active.");
    if (active.kind === "direct") {
      if (mode !== "automatic") throw new Error("The selected exit mode is not active.");
      return { kind: "direct" };
    }
    const modeAllows =
      mode === "automatic" ||
      (mode === "warp" && (active.kind === "warp" || (active.kind === "tor" && !this.#warpReady))) ||
      (mode === "tor" && active.kind === "tor") ||
      (mode === "proxies" && active.kind === "proxy");
    if (!modeAllows) throw new Error("The active exit does not match the shield mode.");
    if (active.kind === "warp") {
      const endpoint = parseEndpoint(this.#config.warpSocks);
      if (endpoint === null) throw new Error("The WARP SOCKS endpoint is invalid.");
      return { kind: "socks5", host: endpoint.host, port: endpoint.port, username: null, password: null };
    }
    if (active.kind === "tor") {
      const endpoint = parseEndpoint(this.#config.torSocks);
      if (endpoint === null) throw new Error("The Tor SOCKS endpoint is invalid.");
      return { kind: "socks5", host: endpoint.host, port: endpoint.port, username: null, password: null };
    }
    if (active.kind === "proxy") {
      const proxy = this.#config.proxies.find((entry) => entry.id === this.#activeProxyId);
      const parsed = proxy ? parseProxyUrl(proxy.url) : null;
      if (parsed === null) throw new Error("The active proxy is no longer configured.");
      return proxyTarget(parsed);
    }
    throw new Error("No shield exit is active.");
  }

  #warpCandidate(): Candidate {
    return {
      kind: "warp",
      id: "warp",
      label: "Cloudflare WARP",
      target: (() => {
        const endpoint = parseEndpoint(this.#config.warpSocks) ?? { host: "127.0.0.1", port: 40000 };
        return { kind: "socks5", host: endpoint.host, port: endpoint.port, username: null, password: null };
      })(),
    };
  }

  #torCandidate(): Candidate {
    const endpoint = parseEndpoint(this.#config.torSocks) ?? { host: "127.0.0.1", port: 9050 };
    return {
      kind: "tor",
      id: "tor",
      label: "Built-in Tor",
      target: { kind: "socks5", host: endpoint.host, port: endpoint.port, username: null, password: null },
      prepare: async () => {
        const control = parseEndpoint(this.#config.torControl) ?? { host: "127.0.0.1", port: 9051 };
        const cookie = readTorCookie(this.#dataDirectory);
        const changed = await requestTorNewIdentity(control.host, control.port, cookie);
        if (changed) await delay(TOR_NEWNYM_WAIT_MS);
      },
    };
  }

  async #prepareRuntime(): Promise<void> {
    const mode = this.#config.mode;
    if (mode === "off" || mode === "proxies" || this.#preparedMode === mode) return;
    this.#preparedMode = mode;
    if (mode === "tor") {
      this.#torReady = await ensureTorRuntime(this.#dataDirectory, this.#config.torSocks, this.#config.torControl);
    } else if (mode === "warp") {
      this.#warpReady = await ensureWarpRuntime(this.#dataDirectory);
      this.#torReady =
        !this.#warpReady &&
        (await ensureTorRuntime(this.#dataDirectory, this.#config.torSocks, this.#config.torControl));
    } else {
      this.#warpReady = hasWarpClient();
      this.#torReady = await ensureTorRuntime(this.#dataDirectory, this.#config.torSocks, this.#config.torControl);
    }
  }

  #proxyCandidates(onlyId: string | null = null): Candidate[] {
    const candidates: Candidate[] = [];
    for (const proxy of this.#config.proxies) {
      if (onlyId !== null && proxy.id !== onlyId) continue;
      const parsed = parseProxyUrl(proxy.url);
      if (parsed === null) continue;
      candidates.push({ kind: "proxy", id: proxy.id, label: proxy.label, target: proxyTarget(parsed) });
    }
    return candidates;
  }

  #directCandidate(): Candidate {
    return { kind: "direct", id: "direct", label: "Direct", target: { kind: "direct" } };
  }

  #warpRotatingCandidate(): Candidate {
    const base = this.#warpCandidate();
    return {
      ...base,
      prepare: async () => {
        const changed = await reconnectWarp();
        if (changed) await delay(WARP_WAIT_MS);
      },
    };
  }

  /** Candidates for the first selection (no exit change before the probe). */
  #modeCandidates(): Candidate[] {
    switch (this.#config.mode) {
      case "off":
        return [];
      case "warp":
        if (this.#warpReady) return [this.#warpCandidate()];
        if (this.#torReady) return [this.#torCandidate()];
        return [];
      case "tor":
        return this.#torReady ? [this.#torCandidate()] : [];
      case "proxies":
        return this.#proxyCandidates();
      case "automatic":
      default:
        return [
          ...(this.#warpReady ? [this.#warpCandidate()] : []),
          ...this.#proxyCandidates(),
          ...(this.#torReady ? [this.#torCandidate()] : []),
          this.#directCandidate(),
        ];
    }
  }

  /** Candidates for a rotation: the current exit is moved or skipped. */
  #rotationCandidates(): Candidate[] {
    const currentProxy = this.#activeProxyId;
    switch (this.#config.mode) {
      case "off":
        return [];
      case "warp":
        if (this.#warpReady) return [this.#warpRotatingCandidate()];
        if (this.#torReady) return [this.#torCandidate()];
        return [];
      case "tor":
        return this.#torReady ? [this.#torCandidate()] : [];
      case "proxies": {
        const others = this.#proxyCandidates().filter((candidate) => candidate.id !== currentProxy);
        const current = this.#proxyCandidates(currentProxy);
        return [...others, ...current];
      }
      case "automatic":
      default: {
        const out: Candidate[] = [];
        if (this.#warpReady) out.push(this.#warpRotatingCandidate());
        for (const candidate of this.#proxyCandidates()) if (candidate.id !== currentProxy) out.push(candidate);
        if (this.#torReady) out.push(this.#torCandidate());
        out.push(this.#directCandidate());
        return out;
      }
    }
  }

  #accept(candidate: Candidate, probe: { ip: string; latencyMs: number }): void {
    this.#active = {
      kind: candidate.kind,
      label: candidate.label,
      ip: probe.ip,
      latencyMs: probe.latencyMs,
      since: Date.now(),
    };
    this.#activeProxyId = candidate.kind === "proxy" ? candidate.id : null;
    this.#ledger.record(probe.ip, candidate.kind);
    this.#state = "protected";
    this.#error = null;
  }

  async #activate(candidates: readonly Candidate[]): Promise<boolean> {
    const token = ++this.#runToken;
    this.#state = "checking";
    this.#error = null;
    this.#emit();
    let lastError: string | null = null;
    for (const candidate of candidates) {
      if (token !== this.#runToken) return false;
      const attempts = candidate.kind === "warp" ? WARP_PROBE_ATTEMPTS : 1;
      for (let attempt = 0; attempt < attempts; attempt += 1) {
        if (token !== this.#runToken) return false;
        if (candidate.kind === "warp" && attempt > 0) {
          if (await reconnectWarp()) await delay(WARP_WAIT_MS);
        }
        try {
          const probe = await probeExit(candidate.target, PROBE_TIMEOUT_MS);
          if (token !== this.#runToken) return false;
          if (this.#ledger.isUsed(probe.ip) && candidate.kind !== "direct") {
            lastError = `${candidate.label} reused a burned IP.`;
            continue;
          }
          this.#accept(candidate, probe);
          this.#emit();
          return true;
        } catch (error) {
          lastError = error instanceof Error ? error.message : String(error);
        }
      }
    }
    if (token !== this.#runToken) return false;
    this.#active = null;
    this.#activeProxyId = null;
    this.#state = "error";
    this.#error = lastError ?? "No exit answered.";
    this.#emit();
    return false;
  }

  /** Runs one rotation at a time. Concurrent triggers share the same run. */
  #rotate(trigger: ShieldRotationTrigger = "manual"): Promise<void> {
    if (this.#rotation !== null) {
      if (trigger === "limit") this.#pendingTrigger = "limit";
      return this.#rotation;
    }
    this.#pendingTrigger = trigger;
    const run = this.#runRotation().finally(() => {
      this.#rotation = null;
      this.#phase = "idle";
      this.#emit();
    });
    this.#rotation = run;
    return run;
  }

  async #runRotation(): Promise<void> {
    if (this.#config.mode === "off") return;
    const token = ++this.#runToken;
    this.#phase = "rotating";
    this.#emit();
    const previousIp = this.#active?.ip ?? null;
    const candidates = this.#rotationCandidates();
    let fallback: { candidate: Candidate; probe: { ip: string; latencyMs: number } } | null = null;
    let lastError: string | null = null;
    for (const candidate of candidates) {
      if (token !== this.#runToken) return;
      try {
        await candidate.prepare?.();
        const attempts = candidate.kind === "warp" ? WARP_PROBE_ATTEMPTS : 1;
        let fresh: { ip: string; latencyMs: number } | null = null;
        for (let attempt = 0; attempt < attempts; attempt += 1) {
          if (token !== this.#runToken) return;
          if (candidate.kind === "warp" && attempt > 0) {
            if (await reconnectWarp()) await delay(WARP_WAIT_MS);
          }
          try {
            const probe = await probeExit(candidate.target, PROBE_TIMEOUT_MS);
            if (token !== this.#runToken) return;
            if (!this.#ledger.isUsed(probe.ip) && probe.ip !== previousIp) {
              fresh = probe;
              break;
            }
            if (
              fallback === null ||
              candidate.kind === "direct" ||
              (fallback.candidate.kind === "direct" && candidate.kind !== "direct")
            ) {
              fallback = { candidate, probe };
            }
            lastError = `${candidate.label} gave a burned IP.`;
          } catch (error) {
            lastError = error instanceof Error ? error.message : String(error);
            await delay(WARP_PROBE_DELAY_MS);
          }
        }
        if (fresh === null) continue;
        if (token !== this.#runToken) return;
        this.#accept(candidate, fresh);
        this.#finishRotation();
        return;
      } catch (error) {
        lastError = error instanceof Error ? error.message : String(error);
      }
    }
    if (token !== this.#runToken) return;
    if (fallback !== null) {
      this.#accept(fallback.candidate, fallback.probe);
      this.#state = "error";
      this.#error = lastError ?? "No fresh exit IP available.";
      return;
    }
    this.#state = "error";
    this.#error = lastError ?? "No exit answered.";
  }

  #finishRotation(): void {
    this.#lastRotatedAt = Date.now();
    this.#rotationCount += 1;
    this.#lastRotationTrigger = this.#pendingTrigger;
    this.#emit();
  }

  // ---- Public operations ----

  async setMode(mode: ShieldMode): Promise<ShieldStatus> {
    if (!SHIELD_MODES.includes(mode)) return this.status();
    this.#config = { ...this.#config, mode };
    this.#thresholdAnchor = null;
    this.#saveConfig();
    await this.ensureStarted();
    if (mode === "off") {
      this.#runToken += 1;
      this.#active = null;
      this.#activeProxyId = null;
      this.#state = "off";
      this.#error = null;
      this.#emit();
      return this.status();
    }
    await this.#prepareRuntime();
    await this.#activate(this.#modeCandidates());
    return this.status();
  }

  async switchNow(): Promise<ShieldStatus> {
    await this.ensureStarted();
    if (this.#config.mode === "off") return this.status();
    await this.#rotate("manual");
    return this.status();
  }

  async testConnection(): Promise<ShieldStatus> {
    await this.ensureStarted();
    if (this.#config.mode === "off" || this.#phase === "rotating") return this.status();
    try {
      const target = this.#currentTarget();
      const probe = await probeExit(target, PROBE_TIMEOUT_MS);
      this.#state = "protected";
      this.#error = null;
      if (this.#active !== null) {
        this.#active = { ...this.#active, ip: probe.ip, latencyMs: probe.latencyMs };
        this.#ledger.record(probe.ip, this.#active.kind);
      }
      this.#emit();
    } catch (error) {
      this.#state = "error";
      this.#error = error instanceof Error ? error.message : String(error);
      this.#emit();
    }
    return this.status();
  }

  async addProxy(label: string, url: string): Promise<ShieldStatus> {
    if (url.length > 512) throw new Error("Proxy address is too long.");
    if (parseProxyUrl(url) === null)
      throw new Error("Proxy address must be http://, https://, socks5:// or socks5h://.");
    if (this.#config.proxies.length >= 50) throw new Error("The proxy list is full (50).");
    if (label.trim().length > 80) throw new Error("Proxy label is too long.");
    const proxy: ShieldProxy = { id: randomUUID(), label: label.trim() || "Custom proxy", url: url.trim() };
    this.#config = { ...this.#config, proxies: [...this.#config.proxies, proxy] };
    this.#saveConfig();
    this.#emit();
    return this.status();
  }

  async removeProxy(id: string): Promise<ShieldStatus> {
    const proxies = this.#config.proxies.filter((proxy) => proxy.id !== id);
    if (proxies.length === this.#config.proxies.length) return this.status();
    this.#config = { ...this.#config, proxies };
    this.#saveConfig();
    if (this.#activeProxyId === id) {
      this.#activeProxyId = null;
      if (this.#active?.kind === "proxy") {
        await this.#activate(this.#modeCandidates());
      }
    }
    this.#emit();
    return this.status();
  }

  async setThreshold(percent: number): Promise<ShieldStatus> {
    if (!Number.isFinite(percent)) return this.status();
    const value = Math.max(50, Math.min(99, Math.round(percent)));
    this.#config = { ...this.#config, thresholdPercent: value };
    this.#saveConfig();
    this.#emit();
    return this.status();
  }

  async clearLedger(): Promise<ShieldStatus> {
    this.#ledger.clear();
    this.#thresholdAnchor = null;
    this.#emit();
    return this.status();
  }

  /** Called by the ACP client when a provider turn reports a rate limit. */
  onRateLimit(provider: string): void {
    if (provider !== "opencode" || this.#config.mode === "off") return;
    if (this.#active?.kind === "direct" && this.#config.mode !== "automatic") return;
    this.#state = "limit";
    this.#error = null;
    this.#emit();
    void this.#rotate("limit");
  }

  /** Called with the OpenCode usage percentage of the primary window. */
  onUsagePercent(provider: string, percent: number): void {
    if (provider !== "opencode" || this.#config.mode === "off") return;
    if (!Number.isFinite(percent)) return;
    if (percent < this.#config.thresholdPercent) {
      this.#thresholdAnchor = null;
      return;
    }
    if (this.#rotation !== null || this.#phase === "rotating") return;
    if (this.#active?.kind === "direct" && this.#config.mode !== "automatic") return;
    const anchor = this.#thresholdAnchor;
    if (anchor !== null && percent < anchor + 5) return;
    if (this.#lastRotatedAt !== null && Date.now() - this.#lastRotatedAt < 20_000) return;
    this.#thresholdAnchor = Math.floor(percent);
    void this.#rotate("threshold");
  }
}

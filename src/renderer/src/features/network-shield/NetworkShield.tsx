import { Portal } from "@solidjs/web";
import { createEffect, createSignal, For, onCleanup, Show } from "solid-js";
import { networkShieldBridge, type ShieldMode, type ShieldStatus } from "./api";
import "./network-shield.css";

const EMPTY: ShieldStatus = {
  mode: "off",
  state: "off",
  phase: "idle",
  active: null,
  error: null,
  proxyPort: null,
  thresholdPercent: 85,
  ledgerCount: 0,
  recentIps: [],
  proxies: [],
  lastRotatedAt: null,
  rotationCount: 0,
  lastRotationTrigger: null,
  provider: "opencode",
};

type Tone = "protected" | "limit" | "error" | "off" | "checking";

function toneOf(status: ShieldStatus): Tone {
  if (status.mode === "off") return "off";
  if (status.phase === "rotating") return "checking";
  if (status.state === "protected") return "protected";
  if (status.state === "limit") return "limit";
  if (status.state === "error") return "error";
  return "checking";
}

function stateLabel(status: ShieldStatus): string {
  const tone = toneOf(status);
  if (tone === "off") return "Off";
  if (tone === "checking") return "Rotating";
  if (tone === "protected") return "Protected";
  if (tone === "limit") return "Limit hit";
  return "Error";
}

function exitShort(kind: string | undefined): string {
  if (kind === "warp") return "WARP";
  if (kind === "tor") return "TOR";
  if (kind === "proxy") return "PROXY";
  if (kind === "direct") return "DIRECT";
  return "SHIELD";
}

function clock(epoch: number | null): string {
  if (epoch === null) return "—";
  const date = new Date(epoch);
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function ageText(epoch: number): string {
  const minutes = Math.max(0, Math.round((Date.now() - epoch) / 60_000));
  if (minutes < 1) return "now";
  if (minutes < 60) return `${minutes}m`;
  return `${Math.round(minutes / 60)}h`;
}

function ShieldIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      width="15"
      height="15"
      fill="none"
      stroke="currentColor"
      stroke-width="1.7"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M12 3 4.5 6v5.5c0 4.6 3.1 7.9 7.5 9.5 4.4-1.6 7.5-4.9 7.5-9.5V6L12 3Z" />
      <path d="m9 12 2.1 2.1L15 10.2" />
    </svg>
  );
}

function PulseIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      width="13"
      height="13"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M3 12h4l2.2-6 4 12 2.2-6H21" />
    </svg>
  );
}

function SwapIcon(props: { spin?: boolean }) {
  return (
    <svg
      class={props.spin ? "ns-spin" : undefined}
      viewBox="0 0 24 24"
      width="13"
      height="13"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M4 8h13l-3-3M20 16H7l3 3" />
    </svg>
  );
}

function ChevronIcon() {
  return (
    <svg
      class="ns-chevron"
      viewBox="0 0 24 24"
      width="12"
      height="12"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="m6 14 6-6 6 6" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      aria-hidden="true"
    >
      <path d="m6 6 12 12M18 6 6 18" />
    </svg>
  );
}

const MODES: readonly { id: ShieldMode; name: string; desc: string; wide?: boolean }[] = [
  { id: "automatic", name: "Automatic", desc: "Rotates WARP, verified proxies and Tor when a limit is near." },
  { id: "proxies", name: "Verified Proxies", desc: "Uses your custom proxy list and pops the next unused exit." },
  { id: "warp", name: "Cloudflare WARP", desc: "Local SOCKS5 proxy (:40000). Reconnects for a new egress IP." },
  { id: "tor", name: "Built-in Tor", desc: "Local SOCKS5 (:9050). Requests a new circuit on rotation." },
  { id: "off", name: "Shield Off", desc: "Pause routing and connect directly. No proxying.", wide: true },
];

const MODE_LABEL: Record<ShieldMode, string> = {
  automatic: "Automatic",
  proxies: "Verified Proxies",
  warp: "Cloudflare WARP",
  tor: "Built-in Tor",
  off: "Off",
};

/** Small pill under the composer + the black/grey Network Shield panel. */
export function NetworkShieldBar() {
  const bridge = networkShieldBridge();
  const [status, setStatus] = createSignal<ShieldStatus>(EMPTY);
  const [open, setOpen] = createSignal(false);
  const [showIp, setShowIp] = createSignal(false);
  const [busy, setBusy] = createSignal<string | null>(null);
  const [proxyLabel, setProxyLabel] = createSignal("");
  const [proxyUrl, setProxyUrl] = createSignal("");
  const [threshold, setThreshold] = createSignal(85);
  const [localError, setLocalError] = createSignal<string | null>(null);
  let root: HTMLDivElement | undefined;
  let panel: HTMLDivElement | undefined;

  const apply = (next: ShieldStatus | null | undefined) => {
    if (!next || typeof next !== "object" || typeof next.mode !== "string") return;
    setStatus(next);
    setThreshold(next.thresholdPercent);
  };

  const run = async (key: string, action: () => Promise<ShieldStatus>) => {
    if (busy() !== null) return;
    setBusy(key);
    setLocalError(null);
    try {
      apply(await action());
    } catch (error) {
      setLocalError(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  };

  createEffect(
    () => bridge,
    (activeBridge) => {
      if (activeBridge === null) return;
      void activeBridge
        .status()
        .then(apply)
        .catch(() => undefined);
      const stop = activeBridge.onStatus(apply);
      const timer = window.setInterval(() => {
        if (document.hidden) return;
        void activeBridge
          .status()
          .then(apply)
          .catch(() => undefined);
      }, 4000);
      const onKey = (event: KeyboardEvent) => {
        if (event.key === "Escape") setOpen(false);
      };
      const onPointer = (event: PointerEvent) => {
        if (open() && event.target instanceof Node && !root?.contains(event.target) && !panel?.contains(event.target))
          setOpen(false);
      };
      window.addEventListener("keydown", onKey);
      window.addEventListener("pointerdown", onPointer);
      return () => {
        stop();
        window.clearInterval(timer);
        window.removeEventListener("keydown", onKey);
        window.removeEventListener("pointerdown", onPointer);
      };
    },
  );

  const tone = () => toneOf(status());
  const active = () => status().active;
  const rotating = () => status().phase === "rotating";

  const barLabel = () => {
    if (status().mode === "off") return "Network Shield · Off";
    const exit = exitShort(active()?.kind);
    if (tone() === "limit") return `${exit} · Limit`;
    if (tone() === "checking") return `${exit} · Rotating`;
    if (tone() === "error") return "Shield · Error";
    return `${exit} · Protected`;
  };

  const barMeta = () => {
    if (status().mode === "off") return null;
    const shown = active();
    if (shown?.latencyMs != null) return `${Math.round(shown.latencyMs)} ms`;
    return null;
  };

  const description = () => {
    if (status().mode === "off") return "Direct connection. Provider traffic leaves through your own network.";
    if (tone() === "checking") return "Switching to a new egress IP. The provider CLI keeps its session.";
    if (tone() === "limit") return "Limit reached. Rotation is running to give the next request a fresh IP.";
    if (tone() === "error") return "No exit answered. Check WARP, Tor or your proxy list.";
    return "Proxy-only routing for the OpenCode CLI. Your Wi-Fi and other apps stay untouched.";
  };

  const modeBadge = (mode: ShieldMode): string => {
    if (status().mode === mode) return rotating() ? "Active · rotating" : "Active";
    if (mode === "warp") return "Ready";
    if (mode === "tor") return "Backup";
    if (mode === "proxies") return status().proxies.length === 0 ? "Empty" : `${status().proxies.length} saved`;
    if (mode === "off") return "Direct";
    return "Standby";
  };

  const addProxy = () => {
    if (bridge === null) return;
    const url = proxyUrl().trim();
    if (url === "") {
      setLocalError("Enter a proxy URL first.");
      return;
    }
    void run("add", () => bridge.addProxy(proxyLabel().trim() || "Custom proxy", url)).then(() => {
      if (localError() === null) {
        setProxyLabel("");
        setProxyUrl("");
      }
    });
  };

  const commitThreshold = (value: number) => {
    setThreshold(value);
    if (bridge === null) return;
    void bridge
      .setThreshold(value)
      .then(apply)
      .catch((error: unknown) => {
        setLocalError(error instanceof Error ? error.message : String(error));
      });
  };

  return (
    <div class="ns-wrap" ref={root}>
      <div class="ns-bar">
        <button
          type="button"
          class="ns-pill"
          data-tone={tone()}
          aria-expanded={open() ? "true" : "false"}
          aria-haspopup="dialog"
          title="Network Shield"
          onClick={() => {
            setOpen((value) => !value);
          }}
        >
          <span class="ns-dot" />
          <span>{barLabel()}</span>
          <Show when={barMeta()}>
            {(meta) => (
              <>
                <span class="ns-sep">·</span>
                <span class="ns-muted">{meta()}</span>
              </>
            )}
          </Show>
          <span class="ns-sep">·</span>
          <span class="ns-muted">{MODE_LABEL[status().mode]}</span>
          <ChevronIcon />
        </button>
      </div>

      <Show when={open()}>
        <Portal mount={document.body}>
          <div class="ns-panel" ref={panel} role="dialog" aria-label="Network Shield">
            <div class="ns-head">
              <span class="ns-mark">
                <ShieldIcon />
              </span>
              <div>
                <h3 class="ns-title">Network Shield</h3>
                <p class="ns-sub">Exit rotation for the OpenCode CLI. Your Wi-Fi stays untouched.</p>
              </div>
              <button type="button" class="ns-iconbtn" aria-label="Close Network Shield" onClick={() => setOpen(false)}>
                <CloseIcon />
              </button>
            </div>

            <div class="ns-body">
              <div class="ns-status">
                <div class="ns-status-top">
                  <span class="ns-bullets" aria-hidden={showIp() ? "false" : "true"}>
                    {showIp() ? (active()?.ip ?? "no exit") : "••••••••••••"}
                  </span>
                  <Show when={active()}>
                    {(exit) => (
                      <>
                        <span class="ns-chip">{exitShort(exit().kind)}</span>
                        <Show when={exit().latencyMs != null}>
                          <span class="ns-chip">{Math.round(exit().latencyMs ?? 0)} ms</span>
                        </Show>
                      </>
                    )}
                  </Show>
                  <span class="ns-state" data-tone={tone()}>
                    {stateLabel(status())}
                  </span>
                </div>
                <div class="ns-status-text">{description()}</div>
                <Show when={status().error}>{(message) => <div class="ns-error">{message()}</div>}</Show>
                <Show when={localError()}>{(message) => <div class="ns-error">{message()}</div>}</Show>
                <div class="ns-actions">
                  <button
                    type="button"
                    class="ns-btn"
                    data-variant="primary"
                    disabled={status().mode === "off" || rotating() || busy() !== null}
                    onClick={() => bridge && void run("switch", () => bridge.switchNow())}
                  >
                    <SwapIcon spin={rotating()} />
                    {rotating() ? "Switching…" : "Switch IP Now"}
                  </button>
                  <button
                    type="button"
                    class="ns-btn"
                    disabled={status().mode === "off" || busy() !== null}
                    onClick={() => bridge && void run("test", () => bridge.test())}
                  >
                    <PulseIcon />
                    Test connection
                  </button>
                  <button type="button" class="ns-showip" onClick={() => setShowIp((value) => !value)}>
                    {showIp() ? "Hide IP" : "Show IP"}
                  </button>
                </div>
              </div>

              <div>
                <div class="ns-label">Shield mode</div>
                <div class="ns-modes">
                  <For each={MODES}>
                    {(mode) => (
                      <button
                        type="button"
                        class="ns-mode"
                        data-active={status().mode === mode.id ? "" : undefined}
                        data-wide={mode.wide ? "" : undefined}
                        disabled={busy() !== null}
                        onClick={() => bridge && void run("mode", () => bridge.setMode(mode.id))}
                      >
                        <div class="ns-mode-top">
                          <span class="ns-mode-dot" />
                          <span class="ns-mode-name">{mode.name}</span>
                          <span class="ns-mode-badge">{modeBadge(mode.id)}</span>
                        </div>
                        <div class="ns-mode-desc">{mode.desc}</div>
                      </button>
                    )}
                  </For>
                </div>
              </div>

              <div>
                <div class="ns-label">Proxy pool</div>
                <div class="ns-proxies">
                  <Show
                    when={status().proxies.length > 0}
                    fallback={
                      <div class="ns-status-text">No custom proxies yet. Add http:// or socks5:// exits here.</div>
                    }
                  >
                    <For each={status().proxies}>
                      {(proxy) => (
                        <div class="ns-proxy-row" data-active={proxy.active ? "" : undefined}>
                          <span
                            class="ns-dot"
                            style={{ background: proxy.active ? "#22c55e" : "#3f3f3f", "box-shadow": "none" }}
                          />
                          <span>{proxy.label}</span>
                          <span class="ns-proxy-meta">
                            {proxy.scheme}://{proxy.host}:{proxy.port}
                          </span>
                          <button
                            type="button"
                            class="ns-btn"
                            data-variant="sm danger"
                            style={{ "margin-left": "auto" }}
                            disabled={busy() !== null}
                            onClick={() => bridge && void run("remove", () => bridge.removeProxy(proxy.id))}
                          >
                            Remove
                          </button>
                        </div>
                      )}
                    </For>
                  </Show>
                  <div class="ns-add-row">
                    <input
                      class="ns-input"
                      type="text"
                      placeholder="Label"
                      value={proxyLabel()}
                      onInput={(event) => setProxyLabel(event.currentTarget.value)}
                    />
                    <input
                      class="ns-input"
                      type="text"
                      placeholder="socks5://user:pass@host:1080"
                      value={proxyUrl()}
                      onInput={(event) => setProxyUrl(event.currentTarget.value)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter") addProxy();
                      }}
                    />
                    <button type="button" class="ns-btn" disabled={busy() !== null} onClick={addProxy}>
                      Add
                    </button>
                  </div>
                </div>
              </div>

              <div>
                <div class="ns-label">Rotation trigger</div>
                <div class="ns-threshold">
                  <span class="ns-status-text">Rotate at</span>
                  <input
                    class="ns-range"
                    type="range"
                    min="50"
                    max="99"
                    step="1"
                    value={threshold()}
                    onInput={(event) => setThreshold(Number(event.currentTarget.value))}
                    onChange={(event) => commitThreshold(Number(event.currentTarget.value))}
                  />
                  <span class="ns-threshold-value">{threshold()}%</span>
                </div>
                <div class="ns-status-text" style={{ "margin-top": "6px" }}>
                  Usage window of OpenCode Go, plus an immediate rotation on a 429 from any OpenCode model.
                </div>
              </div>

              <div>
                <div class="ns-label">IP ledger</div>
                <div class="ns-ledger-head">
                  <span class="ns-status-text">
                    <strong style={{ color: "#d4d4d4", "font-weight": 500 }}>{status().ledgerCount}</strong> used IPs in
                    this window
                  </span>
                  <button
                    type="button"
                    class="ns-btn"
                    data-variant="sm"
                    disabled={busy() !== null || status().ledgerCount === 0}
                    onClick={() => bridge && void run("ledger", () => bridge.clearLedger())}
                  >
                    Clear ledger
                  </button>
                </div>
                <Show when={status().recentIps.length > 0}>
                  <div class="ns-ledger-list" style={{ "margin-top": "8px" }}>
                    <For each={status().recentIps}>
                      {(entry) => (
                        <span class="ns-ledger-ip" title={`${entry.hits}× used · ${clock(entry.lastUsed)}`}>
                          <span>{showIp() ? entry.ip : "•••.•••.•••.•••"}</span>
                          <span style={{ color: "#5a5a5a" }}>{exitShort(entry.kind)}</span>
                          <span style={{ color: "#5a5a5a" }}>{ageText(entry.lastUsed)}</span>
                        </span>
                      )}
                    </For>
                  </div>
                </Show>
              </div>
            </div>

            <div class="ns-foot">
              <strong>OPENCODE</strong>
              <span>loopback :{status().proxyPort ?? "—"}</span>
              <span>·</span>
              <span>{status().rotationCount} rotations</span>
              <span>·</span>
              <span>last {clock(status().lastRotatedAt)}</span>
            </div>
          </div>
        </Portal>
      </Show>
    </div>
  );
}

import { BrowserWindow } from "electron";
import type { AgentService } from "../../backend/agent-service";
import { runCauseEffect } from "../../backend/effect-boundary";
import { getNetworkShield } from "../../backend/network-shield/service";
import { SHIELD_MODES, type ShieldMode, type ShieldStatus } from "../../backend/network-shield/types";
import { handleTrusted } from "../trusted-ipc";

const USAGE_WATCH_INTERVAL_MS = 15_000;

export const NETWORK_SHIELD_STATUS_CHANNEL = "network-shield:status";

let registered = false;

function text(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`${field} must be a text value.`);
  return value;
}

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object") throw new Error("Payload must be an object.");
  return value as Record<string, unknown>;
}

const decodePayload = (value: unknown): unknown => value;

function broadcast(status: ShieldStatus): void {
  for (const window of BrowserWindow.getAllWindows()) {
    if (window.isDestroyed()) continue;
    window.webContents.send(NETWORK_SHIELD_STATUS_CHANNEL, status);
  }
}

/** Registers the Network Shield IPC handlers and starts the shield proxy. */
export function registerNetworkShieldIpc(service: Pick<AgentService, "isProviderBusy" | "refreshUsage">): void {
  if (registered) return;
  registered = true;
  const shield = getNetworkShield();
  shield.subscribe(broadcast);
  void shield.ensureStarted();
  const watcher = setInterval(() => {
    const status = shield.status();
    if (status.mode === "off" || status.phase === "rotating") return;
    if (!service.isProviderBusy("opencode")) return;
    void runCauseEffect(service.refreshUsage("opencode")).catch(() => undefined);
  }, USAGE_WATCH_INTERVAL_MS);
  watcher.unref?.();

  handleTrusted("network-shield:status", () => shield.status());
  handleTrusted("network-shield:set-mode", decodePayload, (payload) => {
    const mode = text(record(payload).mode, "mode");
    if (!SHIELD_MODES.includes(mode as ShieldMode)) throw new Error("Unknown shield mode.");
    return shield.setMode(mode as ShieldMode);
  });
  handleTrusted("network-shield:switch", () => shield.switchNow());
  handleTrusted("network-shield:test", () => shield.testConnection());
  handleTrusted("network-shield:add-proxy", decodePayload, (payload) => {
    const input = record(payload);
    return shield.addProxy(text(input.label, "label"), text(input.url, "url"));
  });
  handleTrusted("network-shield:remove-proxy", decodePayload, (payload) =>
    shield.removeProxy(text(record(payload).id, "id")),
  );
  handleTrusted("network-shield:set-threshold", decodePayload, (payload) => {
    const value = record(payload).percent;
    if (typeof value !== "number") throw new Error("percent must be a number.");
    return shield.setThreshold(value);
  });
  handleTrusted("network-shield:clear-ledger", () => shield.clearLedger());
}

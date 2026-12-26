import { execFile, spawn } from "node:child_process";
import { createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { ReadableStream as WebReadableStream } from "node:stream/web";
import { parseEndpoint } from "./types";

const TOR_VERSION = "16.0.4";
const TOR_URL = `https://dist.torproject.org/torbrowser/${TOR_VERSION}/tor-expert-bundle-windows-x86_64-${TOR_VERSION}.tar.gz`;
const WARP_MSI_URL = "https://1111-releases.cloudflareclient.com/win/Cloudflare_WARP_Release-x64.msi";

const WARP_LOCATIONS = [
  "C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-cli.exe",
  "C:\\Program Files (x86)\\Cloudflare\\Cloudflare WARP\\warp-cli.exe",
];

const torAttempts = new Map<string, Promise<boolean>>();
const warpAttempts = new Map<string, Promise<boolean>>();

function runtimeDir(dataDirectory: string): string {
  return join(dataDirectory, "network-shield-runtime");
}

export function torCookieFile(dataDirectory: string): string {
  return join(runtimeDir(dataDirectory), "tor", "control_auth_cookie");
}

function run(command: string, args: readonly string[], timeoutMs: number): Promise<number> {
  return new Promise((resolve) => {
    execFile(command, [...args], { timeout: timeoutMs, windowsHide: true }, (error) => {
      resolve(error === null ? 0 : typeof error.code === "number" ? error.code : 1);
    });
  });
}

function portOpen(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const finish = (open: boolean) => {
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(900, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

async function download(url: string, target: string): Promise<void> {
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok || response.body === null) throw new Error(`Download failed (${response.status}).`);
  mkdirSync(join(target, ".."), { recursive: true });
  const part = `${target}.part`;
  await pipeline(Readable.fromWeb(response.body as unknown as WebReadableStream<Uint8Array>), createWriteStream(part));
  const { renameSync } = await import("node:fs");
  renameSync(part, target);
}

function findFile(root: string, name: string, depth = 0): string | null {
  if (depth > 4) return null;
  let entries: string[];
  try {
    entries = readdirSync(root);
  } catch {
    return null;
  }
  for (const entry of entries) {
    const full = join(root, entry);
    let stat: ReturnType<typeof statSync>;
    try {
      stat = statSync(full);
    } catch {
      continue;
    }
    if (stat.isFile() && entry.toLowerCase() === name.toLowerCase()) return full;
    if (stat.isDirectory()) {
      const found = findFile(full, name, depth + 1);
      if (found !== null) return found;
    }
  }
  return null;
}

/** Starts the bundled portable Tor when no local daemon answers on the configured SOCKS port. */
export function ensureTorRuntime(dataDirectory: string, torSocks: string, torControl: string): Promise<boolean> {
  const key = `${runtimeDir(dataDirectory)}|${torSocks}|${torControl}`;
  const cached = torAttempts.get(key);
  if (cached !== undefined) return cached;
  const attempt = startTor(dataDirectory, torSocks, torControl).catch(() => false);
  torAttempts.set(key, attempt);
  void attempt.then((ok) => {
    if (!ok) torAttempts.delete(key);
  });
  return attempt;
}

async function startTor(dataDirectory: string, torSocks: string, torControl: string): Promise<boolean> {
  const socks = parseEndpoint(torSocks) ?? { host: "127.0.0.1", port: 9050 };
  const control = parseEndpoint(torControl) ?? { host: "127.0.0.1", port: 9051 };
  if (await portOpen(socks.port, socks.host)) return true;

  const dir = join(runtimeDir(dataDirectory), "tor");
  mkdirSync(dir, { recursive: true });
  let torBinary = findFile(dir, "tor.exe");
  if (torBinary === null) {
    const archive = join(dir, `tor-expert-bundle-${TOR_VERSION}.tar.gz`);
    if (!existsSync(archive)) await download(TOR_URL, archive);
    await run("tar.exe", ["-xzf", archive, "-C", dir], 120_000);
    torBinary = findFile(dir, "tor.exe");
    if (torBinary === null) return false;
  }

  const torRoot = join(torBinary, "..");
  const dataDir = join(dir, "data");
  mkdirSync(dataDir, { recursive: true });
  const cookie = torCookieFile(dataDirectory);
  const geoip = findFile(torRoot, "geoip") ?? findFile(join(torRoot, ".."), "geoip");
  const geoip6 = findFile(torRoot, "geoip6") ?? findFile(join(torRoot, ".."), "geoip6");
  const torrc = [
    `SocksPort ${socks.host}:${socks.port}`,
    `ControlPort ${control.host}:${control.port}`,
    "CookieAuthentication 1",
    `CookieAuthFile ${cookie}`,
    `DataDirectory ${dataDir}`,
    ...(geoip === null ? [] : [`GeoIPFile ${geoip}`]),
    ...(geoip6 === null ? [] : [`GeoIPv6File ${geoip6}`]),
    `Log notice file ${join(dir, "tor.log")}`,
    "ClientOnly 1",
    "",
  ].join("\r\n");
  const torrcPath = join(dir, "torrc");
  writeFileSync(torrcPath, torrc, "utf8");

  const child = spawn(torBinary, ["-f", torrcPath], {
    cwd: torRoot,
    detached: true,
    stdio: "ignore",
    windowsHide: true,
  });
  child.unref();

  for (let i = 0; i < 60; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    if (await portOpen(socks.port, socks.host)) return true;
  }
  return false;
}

/** Installs the official Cloudflare WARP client when it is missing. Needs elevation on a normal account. */
export function ensureWarpRuntime(dataDirectory: string): Promise<boolean> {
  const dir = runtimeDir(dataDirectory);
  const cached = warpAttempts.get(dir);
  if (cached !== undefined) return cached;
  const attempt = installWarp(dir).catch(() => false);
  warpAttempts.set(dir, attempt);
  void attempt.then((ok) => {
    if (!ok) warpAttempts.delete(dir);
  });
  return attempt;
}

export function hasWarpClient(): boolean {
  return WARP_LOCATIONS.some((candidate) => existsSync(candidate));
}

async function installWarp(dir: string): Promise<boolean> {
  if (hasWarpClient()) return true;
  mkdirSync(dir, { recursive: true });
  const msi = join(dir, "Cloudflare_WARP_Release-x64.msi");
  if (!existsSync(msi)) await download(WARP_MSI_URL, msi);
  const code = await run("msiexec.exe", ["/i", msi, "/qn", "/norestart"], 180_000);
  if (code !== 0) return false;
  for (const candidate of WARP_LOCATIONS) {
    if (!existsSync(candidate)) continue;
    await run(candidate, ["--accept-tos", "registration", "new"], 20_000);
    return true;
  }
  return false;
}

export function readTorCookie(dataDirectory: string): string | null {
  try {
    return readFileSync(torCookieFile(dataDirectory)).toString("hex");
  } catch {
    return null;
  }
}

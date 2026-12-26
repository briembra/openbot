import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import net from "node:net";
import tls from "node:tls";
import type { ExitTarget } from "./types";

const CONNECT_TIMEOUT_MS = 12_000;
const PROBE_TIMEOUT_MS = 12_000;
const PROBE_HOST = "www.cloudflare.com";
const TRACE_PATH = "/cdn-cgi/trace";

class SocketReader {
  readonly #socket: net.Socket;
  readonly #onData: (chunk: Buffer) => void;
  readonly #onEnd: () => void;
  #buffer: Buffer = Buffer.alloc(0);
  #waiter: (() => void) | null = null;
  #ended = false;
  #disposed = false;

  constructor(socket: net.Socket) {
    this.#socket = socket;
    this.#onData = (chunk: Buffer) => {
      this.#buffer = Buffer.concat([this.#buffer, chunk]);
      this.#flush();
    };
    this.#onEnd = () => this.#end();
    socket.on("data", this.#onData);
    socket.on("close", this.#onEnd);
    socket.on("error", this.#onEnd);
  }

  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;
    this.#socket.off("data", this.#onData);
    this.#socket.off("close", this.#onEnd);
    this.#socket.off("error", this.#onEnd);
  }

  #end(): void {
    this.#ended = true;
    this.#flush();
  }

  #flush(): void {
    const waiter = this.#waiter;
    if (waiter !== null) {
      this.#waiter = null;
      waiter();
    }
  }

  async readExact(count: number): Promise<Buffer> {
    const deadline = Date.now() + CONNECT_TIMEOUT_MS;
    while (this.#buffer.length < count) {
      if (this.#ended) throw new Error("Exit closed the connection.");
      if (Date.now() > deadline) throw new Error("Exit handshake timed out.");
      await new Promise<void>((resolve) => {
        this.#waiter = resolve;
        if (this.#buffer.length >= count || this.#ended) this.#flush();
      });
    }
    const out = this.#buffer.subarray(0, count);
    this.#buffer = this.#buffer.subarray(count);
    return out;
  }

  takeBuffered(): Buffer {
    const out = this.#buffer;
    this.#buffer = Buffer.alloc(0);
    return out;
  }
}

function connectTcp(host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Connect to ${host}:${port} timed out.`));
    }, timeoutMs);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.setNoDelay(true);
      resolve(socket);
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function encodeAddress(host: string): Buffer {
  if (net.isIPv4(host)) return Buffer.from([0x01, ...host.split(".").map(Number)]);
  if (net.isIPv6(host)) {
    const full = host;
    const parts = full.split("::");
    const head = parts[0] === "" ? [] : (parts[0] ?? "").split(":");
    const tail = parts.length > 1 && parts[1] !== "" ? (parts[1] ?? "").split(":") : [];
    const missing = 8 - head.length - tail.length;
    const groups = [...head, ...Array.from({ length: missing }, () => "0"), ...tail];
    const out = Buffer.alloc(17);
    out[0] = 0x04;
    groups.slice(0, 8).forEach((group, index) => out.writeUInt16BE(Number.parseInt(group || "0", 16), 1 + index * 2));
    return out;
  }
  const name = Buffer.from(host, "utf8");
  if (name.length > 255) throw new Error("Target host name is too long.");
  return Buffer.concat([Buffer.from([0x03, name.length]), name]);
}

async function socks5Handshake(
  socket: net.Socket,
  target: Extract<ExitTarget, { kind: "socks5" }>,
  host: string,
  port: number,
): Promise<void> {
  const reader = new SocketReader(socket);
  try {
    const withAuth = target.username !== null;
    socket.write(withAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    const greeting = await reader.readExact(2);
    if (greeting[0] !== 0x05) throw new Error("SOCKS5 exit gave an invalid greeting.");
    if (greeting[1] === 0x02) {
      const user = Buffer.from(target.username ?? "", "utf8");
      const pass = Buffer.from(target.password ?? "", "utf8");
      if (user.length > 255 || pass.length > 255) throw new Error("SOCKS5 credentials are too long.");
      socket.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
      const authReply = await reader.readExact(2);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) throw new Error("SOCKS5 exit rejected the credentials.");
    } else if (greeting[1] !== 0x00) {
      throw new Error("SOCKS5 exit offered no supported auth method.");
    }
    const portBuffer = Buffer.alloc(2);
    portBuffer.writeUInt16BE(port, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), encodeAddress(host), portBuffer]));
    const header = await reader.readExact(4);
    if (header[0] !== 0x05) throw new Error("SOCKS5 exit gave an invalid reply.");
    if (header[1] !== 0x00) throw new Error(`SOCKS5 exit refused CONNECT with code ${header[1]}.`);
    if (header[2] !== 0x00) throw new Error("SOCKS5 exit gave an invalid reserved byte.");
    let rest = 0;
    if (header[3] === 0x01) rest = 4 + 2;
    else if (header[3] === 0x04) rest = 16 + 2;
    else if (header[3] === 0x03) rest = (await reader.readExact(1))[0]! + 2;
    else throw new Error("SOCKS5 exit gave an invalid address type.");
    await reader.readExact(rest);
    const leftover = reader.takeBuffered();
    reader.dispose();
    if (leftover.length > 0) socket.unshift(leftover);
  } catch (error) {
    reader.dispose();
    throw error;
  }
}

async function httpConnectHandshake(
  socket: net.Socket,
  target: Extract<ExitTarget, { kind: "http" }>,
  host: string,
  port: number,
): Promise<void> {
  const authority = net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
  const lines = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`, "Proxy-Connection: Keep-Alive"];
  if (target.username !== null) {
    const token = Buffer.from(`${target.username}:${target.password ?? ""}`, "utf8").toString("base64");
    lines.push(`Proxy-Authorization: Basic ${token}`);
  }
  socket.write(`${lines.join("\r\n")}\r\n\r\n`);
  const deadline = Date.now() + CONNECT_TIMEOUT_MS;
  let buffer = Buffer.alloc(0);
  while (!buffer.includes("\r\n\r\n")) {
    if (Date.now() > deadline) throw new Error("HTTP proxy handshake timed out.");
    const chunk = await new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("HTTP proxy handshake timed out.")),
        Math.max(1, deadline - Date.now()),
      );
      const onData = (data: Buffer) => {
        clearTimeout(timer);
        socket.off("error", onError);
        resolve(data);
      };
      const onError = (error: Error) => {
        clearTimeout(timer);
        socket.off("data", onData);
        reject(error);
      };
      socket.once("data", onData);
      socket.once("error", onError);
    });
    buffer = Buffer.concat([buffer, chunk]);
    if (buffer.length > 32_768) throw new Error("HTTP proxy sent an oversized handshake.");
  }
  const text = buffer.toString("latin1");
  const statusLine = text.split("\r\n")[0] ?? "";
  const status = Number(statusLine.split(" ")[1]);
  if (status < 200 || status >= 300) throw new Error(`HTTP proxy refused CONNECT with status ${status || "?"}.`);
  const head = text.indexOf("\r\n\r\n") + 4;
  const leftover = buffer.subarray(head);
  if (leftover.length > 0) socket.unshift(leftover);
}

/** Opens a TCP tunnel to host:port through the exit. The returned socket is ready for payload bytes. */
export async function openTunnel(
  target: ExitTarget,
  host: string,
  port: number,
  timeoutMs: number = CONNECT_TIMEOUT_MS,
): Promise<net.Socket> {
  if (target.kind === "direct") {
    const socket = await connectTcp(host, port, timeoutMs);
    if (timeoutMs !== CONNECT_TIMEOUT_MS) socket.setTimeout(timeoutMs);
    return socket;
  }
  const socket = await connectTcp(target.host, target.port, timeoutMs);
  try {
    if (target.kind === "socks5") await socks5Handshake(socket, target, host, port);
    else await httpConnectHandshake(socket, target, host, port);
    socket.setTimeout(0);
    return socket;
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

export interface ProbeResult {
  readonly ip: string;
  readonly latencyMs: number;
}

/** Fetches the visible egress IP through the exit and measures the round-trip time. */
export async function probeExit(target: ExitTarget, timeoutMs: number = PROBE_TIMEOUT_MS): Promise<ProbeResult> {
  const startedAt = Date.now();
  const tunnel = await openTunnel(target, PROBE_HOST, 443, timeoutMs);
  const socket = tls.connect({ socket: tunnel, servername: PROBE_HOST });
  try {
    return await new Promise<ProbeResult>((resolve, reject) => {
      let text = "";
      let settled = false;
      const finish = (error: Error | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (error !== null) {
          reject(error);
          return;
        }
        const ip = /^ip=([0-9A-Fa-f:.]+)$/mu.exec(text)?.[1] ?? null;
        if (ip === null) reject(new Error("The exit trace response had no IP line."));
        else resolve({ ip, latencyMs: Math.max(1, Date.now() - startedAt) });
      };
      const timer = setTimeout(() => finish(new Error("Exit trace timed out.")), timeoutMs);
      socket.once("secureConnect", () => {
        socket.write(
          [
            `GET ${TRACE_PATH} HTTP/1.1`,
            `Host: ${PROBE_HOST}`,
            "User-Agent: openbot-network-shield/1",
            "Accept: text/plain",
            "Connection: close",
            "",
            "",
          ].join("\r\n"),
        );
      });
      socket.on("data", (chunk: Buffer) => {
        text += chunk.toString("utf8");
        if (text.length > 65_536) finish(new Error("Exit trace response was too large."));
      });
      socket.once("end", () => finish(null));
      socket.once("close", () => finish(settled ? null : new Error("Exit closed before the trace response ended.")));
      socket.once("error", (error) => finish(error));
    });
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

const WARP_CANDIDATES = [
  "C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-cli.exe",
  "C:\\Program Files (x86)\\Cloudflare\\Cloudflare WARP\\warp-cli.exe",
];

function warpBinary(): string | null {
  for (const candidate of WARP_CANDIDATES) if (existsSync(candidate)) return candidate;
  return "warp-cli";
}

function run(command: string, args: readonly string[], timeoutMs = 10_000): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(command, [...args], { timeout: timeoutMs, windowsHide: true }, (error, stdout) => {
      if (error) reject(error);
      else resolve(stdout.toString());
    });
  });
}

/** Disconnects and reconnects the Cloudflare WARP client. Resolves false when warp-cli is not installed. */
export async function reconnectWarp(): Promise<boolean> {
  const binary = warpBinary();
  if (binary === null) return false;
  try {
    await run(binary, ["disconnect"]).catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, 500));
    await run(binary, ["connect"]);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 450));
      try {
        if (/Connected/iu.test(await run(binary, ["status"], 4_000))) return true;
      } catch {
        // Keep polling until WARP reports a live tunnel or the loop runs out.
      }
    }
    return false;
  } catch {
    return false;
  }
}

/** Asks Tor for a new circuit (SIGNAL NEWNYM). Resolves false when the control port is closed. */
export async function requestTorNewIdentity(
  controlHost: string,
  controlPort: number,
  password: string | null,
): Promise<boolean> {
  const socket = new net.Socket();
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(false);
    }, 5_000);
    socket.once("connect", () => {
      const auth =
        password === null
          ? "AUTHENTICATE"
          : /^[0-9a-f]{64}$/iu.test(password)
            ? `AUTHENTICATE ${password}`
            : `AUTHENTICATE "${password.replaceAll('"', '\\"')}"`;
      socket.write(`${auth}\r\nSIGNAL NEWNYM\r\nQUIT\r\n`);
    });
    socket.on("data", () => undefined);
    socket.once("close", () => {
      clearTimeout(timer);
      resolve(true);
    });
    socket.once("error", () => {
      clearTimeout(timer);
      resolve(false);
    });
    socket.connect(controlPort, controlHost);
  });
}

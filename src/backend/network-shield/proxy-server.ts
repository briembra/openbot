import http from "node:http";
import type net from "node:net";
import type { Duplex } from "node:stream";
import { openTunnel } from "./tunnel";

export interface ShieldProxyCallbacks {
  /** Target for the exit that must carry this connection. */
  exitFor(): Parameters<typeof openTunnel>[0];
  onFailure(error: Error): void;
}

function parseAuthority(authority: string): { host: string; port: number } | null {
  const match = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/u.exec(authority) ?? /^([^:\s]+):(\d{1,5})$/u.exec(authority);
  if (!match) return null;
  const host = match[1] ?? "";
  const port = Number(match[2]);
  if (host === "" || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function splice(left: net.Socket, right: net.Socket): void {
  const teardown = () => {
    if (!left.destroyed) left.destroy();
    if (!right.destroyed) right.destroy();
  };
  left.on("error", teardown);
  right.on("error", teardown);
  left.on("close", teardown);
  right.on("close", teardown);
  left.pipe(right);
  right.pipe(left);
}

/**
 * Loopback HTTP proxy that forwards every connection through the shield's current exit.
 * The OpenCode CLI talks plain HTTP to 127.0.0.1 so the exit can change without a restart.
 */
export class ShieldProxyServer {
  readonly #callbacks: ShieldProxyCallbacks;
  #server: http.Server | null = null;
  #port: number | null = null;
  readonly #sockets = new Set<net.Socket>();

  constructor(callbacks: ShieldProxyCallbacks) {
    this.#callbacks = callbacks;
  }

  get port(): number | null {
    return this.#port;
  }

  start(): Promise<number> {
    if (this.#server !== null && this.#port !== null) return Promise.resolve(this.#port);
    const server = http.createServer((request, response) => this.#forward(request, response));
    server.on("connection", (socket: net.Socket) => {
      this.#sockets.add(socket);
      socket.once("close", () => this.#sockets.delete(socket));
    });
    server.on("connect", (request, clientSocket, head) => this.#tunnel(request, clientSocket, head));
    server.on("clientError", (error, socket: Duplex) => {
      if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      else socket.destroy(error);
    });
    this.#server = server;
    return new Promise<number>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", reject);
        const address = server.address();
        if (address === null || typeof address === "string") {
          reject(new Error("The shield proxy got no loopback port."));
          return;
        }
        this.#port = address.port;
        resolve(address.port);
      });
    });
  }

  async stop(): Promise<void> {
    const server = this.#server;
    this.#server = null;
    this.#port = null;
    for (const socket of this.#sockets) socket.destroy();
    this.#sockets.clear();
    if (server === null) return;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  async #tunnel(request: http.IncomingMessage, clientSocket: net.Socket, head: Buffer): Promise<void> {
    const authority = parseAuthority(request.url ?? "");
    if (authority === null) {
      clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    try {
      const upstream = await openTunnel(this.#callbacks.exitFor(), authority.host, authority.port);
      this.#sockets.add(upstream);
      upstream.once("close", () => this.#sockets.delete(upstream));
      if (clientSocket.destroyed) {
        upstream.destroy();
        return;
      }
      clientSocket.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: OpenBot-Network-Shield\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      clientSocket.setTimeout(0);
      upstream.setTimeout(0);
      splice(clientSocket, upstream);
    } catch (error) {
      this.#callbacks.onFailure(error instanceof Error ? error : new Error(String(error)));
      if (!clientSocket.destroyed) clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    }
  }

  async #forward(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    let target: URL;
    try {
      target = new URL(request.url ?? "");
    } catch {
      response.writeHead(400).end();
      return;
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") {
      response.writeHead(400).end();
      return;
    }
    const hostname = target.hostname.replace(/^\[|\]$/gu, "");
    const port = target.port === "" ? (target.protocol === "https:" ? 443 : 80) : Number(target.port);
    if (hostname === "" || !Number.isInteger(port) || port < 1 || port > 65535) {
      response.writeHead(400).end();
      return;
    }
    try {
      const tunnel = await openTunnel(this.#callbacks.exitFor(), hostname, port);
      this.#sockets.add(tunnel);
      tunnel.once("close", () => this.#sockets.delete(tunnel));
      const headers: Record<string, string | string[]> = {};
      const hopByHop = new Set([
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
      ]);
      for (let index = 0; index + 1 < request.rawHeaders.length; index += 2) {
        const name = request.rawHeaders[index] ?? "";
        const value = request.rawHeaders[index + 1] ?? "";
        const lower = name.toLowerCase();
        if (lower === "" || hopByHop.has(lower)) continue;
        const existing = headers[lower];
        if (existing === undefined) headers[lower] = value;
        else headers[lower] = Array.isArray(existing) ? [...existing, value] : [existing, value];
      }
      headers.host = target.host;
      const agent = new http.Agent({ keepAlive: false });
      agent.createConnection = () => tunnel;
      const upstream = http.request({
        host: hostname,
        port,
        path: `${target.pathname}${target.search}`,
        method: request.method ?? "GET",
        headers,
        agent,
      });
      request.on("aborted", () => upstream.destroy());
      upstream.on("response", (answer) => {
        const responseHeaders: Record<string, string | string[]> = {};
        for (let index = 0; index + 1 < answer.rawHeaders.length; index += 2) {
          const name = answer.rawHeaders[index] ?? "";
          const value = answer.rawHeaders[index + 1] ?? "";
          const lower = name.toLowerCase();
          if (lower === "" || hopByHop.has(lower)) continue;
          const existing = responseHeaders[lower];
          if (existing === undefined) responseHeaders[lower] = value;
          else responseHeaders[lower] = Array.isArray(existing) ? [...existing, value] : [existing, value];
        }
        if (!response.headersSent)
          response.writeHead(answer.statusCode ?? 502, answer.statusMessage ?? "", responseHeaders);
        answer.on("error", () => {
          if (!response.writableEnded) response.end();
        });
        answer.pipe(response);
      });
      upstream.on("error", (error) => {
        this.#callbacks.onFailure(error);
        if (!response.headersSent) response.writeHead(502);
        if (!response.writableEnded) response.end();
      });
      upstream.setTimeout(30_000, () => upstream.destroy(new Error("Upstream timed out.")));
      response.once("close", () => {
        if (!response.writableEnded) upstream.destroy();
      });
      request.pipe(upstream);
    } catch (error) {
      this.#callbacks.onFailure(error instanceof Error ? error : new Error(String(error)));
      if (!response.headersSent) response.writeHead(502);
      if (!response.writableEnded) response.end();
    }
  }
}

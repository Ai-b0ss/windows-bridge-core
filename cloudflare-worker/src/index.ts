import { DurableObject } from "cloudflare:workers";
import OAuthProvider, { type OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { createMcpHandler } from "agents/mcp/server";
import { createBridgeMcpServer, WORKER_VERSION } from "./mcp.ts";
import { ICON_PNG_BYTES, ICON_SVG } from "./icon.ts";

const ORIGIN = "https://<YOUR_WORKER_NAME>.<YOUR_SUBDOMAIN>.workers.dev";
const RESOURCE = ORIGIN + "/mcp";
const HOME_DEVICE = "<YOUR_WINDOWS_HOSTNAME>";

// Relaxed health-check thresholds so transient slow pongs (e.g. ~5.5s) do not
// sever a live tunnel or abort unrelated in-flight RPCs into OUTCOME_UNKNOWN.
const IDENTIFY_TIMEOUT_MS = 10000;
const IDENTIFY_CACHE_MS = 45000;
const IDENTIFY_MAX_CONSECUTIVE_MISSES = 2;

const HUB_REAL_SESSION_EXACT_RE = /^ses-[0-9a-f]{32}$/;
const HUB_REAL_SESSION_GLOBAL_RE = /\bses-[0-9a-f]{32}\b/g;
const HUB_SESSION_HANDLE_RE = /^h[1-9][0-9]*$/;

type Env = {
  DEVICE_HUB: DurableObjectNamespace<DeviceHub>;
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;
  DEVICE_TOKEN: string;
  MCP_TOKEN: string;
  FF_MCP_PROFILE?: string;
};

type SocketMeta = {
  connectedAt?: number;
  connectionId?: string;
  device?: string;
  lastSeen?: number;
  retiredAt?: number;
  retiredReason?: string;
  healthMisses?: number;
};

type Pending = {
  connectionKey: string;
  resolve: (value: unknown) => void;
  reject: (reason?: unknown) => void;
  started: number;
};

function bearer(request: Request) {
  const value = request.headers.get("authorization") ?? "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}

async function sha256(value: string) {
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64urlEncode(value: string) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function b64urlDecode(value: string) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/")
    + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function hmacSign(secret: string, value: string) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

function cookie(request: Request, name: string) {
  const all = request.headers.get("cookie") ?? "";
  for (const part of all.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return "";
}

function esc(value: unknown) {
  return String(value ?? "")
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function isOwner(request: Request, env: Env) {
  const expected = await sha256(env.MCP_TOKEN);
  return cookie(request, "__Host-FF_OWNER") === expected;
}

// Mobile owner verification with short-lived HMAC codes instead of the permanent MCP secret.
async function mobilePairCode(secret: string, bucket: number) {
  return (await hmacSign(secret, "ff-phone-pair-v1:" + bucket)).slice(0, 24).toUpperCase();
}

async function checkMobilePairCode(code: string, env: Env) {
  const normalized = code.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[0-9A-F]{24}$/.test(normalized)) return null;
  const bucket = Math.floor(Date.now() / 300000);
  for (const candidate of [bucket, bucket - 1]) {
    if (normalized === await mobilePairCode(env.MCP_TOKEN, candidate)) return normalized;
  }
  return null;
}

function mobilePairPage(url: URL, error = "") {
  const back = esc(url.pathname + url.search);
  const html = [
    '<!doctype html><html lang="ru"><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>Windows Bridge — подключение с телефона</title>',
    '<style>body{font:16px system-ui;max-width:480px;margin:10vh auto;padding:0 24px;color:#181818}input{width:100%;box-sizing:border-box;padding:13px;font:20px monospace;letter-spacing:1px;margin:12px 0}button{padding:12px 18px;font:16px system-ui}p{line-height:1.5}.err{color:#a00}</style>',
    '<h2>Windows Bridge — вход с телефона</h2>',
    '<p>Введите одноразовый код подключения из вашего чата ChatGPT. Постоянный секрет MCP сюда вводить не нужно.</p>',
    error ? '<p class="err">' + esc(error) + '</p>' : '',
    '<form method="POST" action="/phone-pair">',
    '<input type="hidden" name="return_to" value="' + back + '">',
    '<label for="code">Одноразовый код</label>',
    '<input id="code" type="text" name="code" minlength="24" maxlength="35" autocomplete="off" spellcheck="false" autocapitalize="characters" required>',
    '<button type="submit">Подтвердить и продолжить</button>',
    '</form><p><small>Код действует ограниченное время и может быть использован только один раз.</small></p>'
  ].join("");
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
    },
  });
}

export class DeviceHub extends DurableObject<Env> {
  private pending = new Map<string, Pending>();
  private identifying = new Map<string, Promise<string | null>>();
  private retired = new Set<string>();
  private hubRealToAlias = new Map<string, string>();
  private hubAliasToReal = new Map<string, string>();
  private hubAliasSeqMem = 0;

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("WebSocket required", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      connectedAt: Date.now(),
      connectionId: crypto.randomUUID(),
      healthMisses: 0,
    });
    return new Response(null, { status: 101, webSocket: client });
  }

  private socketMeta(socket: WebSocket): SocketMeta | undefined {
    return socket.deserializeAttachment() as SocketMeta | undefined;
  }

  private connectionKey(socket: WebSocket) {
    const meta = this.socketMeta(socket);
    return meta?.connectionId ?? `legacy:${meta?.connectedAt ?? 0}`;
  }

  private usable(socket: WebSocket) {
    return socket.readyState === WebSocket.OPEN && !this.socketMeta(socket)?.retiredAt &&
      !this.retired.has(this.connectionKey(socket));
  }

  private sockets() {
    return this.ctx.getWebSockets().filter((socket) => this.usable(socket));
  }

  private rejectForSocket(socket: WebSocket, reason: string) {
    const connectionKey = this.connectionKey(socket);
    for (const [id, item] of this.pending) {
      if (item.connectionKey !== connectionKey) continue;
      this.pending.delete(id);
      item.reject(new Error(reason));
    }
  }

  private retire(socket: WebSocket, reason: string, code = 1001) {
    const key = this.connectionKey(socket);
    this.retired.add(key);
    try { socket.serializeAttachment({ ...this.socketMeta(socket), retiredAt: Date.now(), retiredReason: reason }); }
    catch { /* A fully closed socket may no longer accept attachments. */ }
    this.rejectForSocket(socket, reason);
    try { if (socket.readyState !== WebSocket.CLOSED) socket.close(code, reason.slice(0, 100)); }
    catch { /* Routing already excludes this socket, even if close fails. */ }
    console.log(JSON.stringify({ event: "device_socket_retired", connection: key, reason }));
  }

  // Host identity and liveness are different: cached identity never proves online status,
  // and a single transient slow pong must not sever a live tunnel or abort in-flight RPCs.
  private async identify(socket: WebSocket, fresh = false): Promise<string | null> {
    if (!this.usable(socket)) return null;
    const meta = this.socketMeta(socket);
    if (
      !fresh &&
      meta?.device &&
      meta.lastSeen &&
      (meta.healthMisses ?? 0) === 0 &&
      Date.now() - meta.lastSeen < IDENTIFY_CACHE_MS
    ) {
      return meta.device;
    }
    const key = this.connectionKey(socket);
    const underway = this.identifying.get(key);
    if (underway) return underway;
    const task = (async () => {
      try {
        const response: any = await this.sendTo(
          socket,
          "ping",
          { message: "identify-device" },
          IDENTIFY_TIMEOUT_MS,
        );
        if (!response?.ok || typeof response.host !== "string" ||
            !/^[A-Za-z0-9_-]{1,100}$/.test(response.host) ||
            (meta?.device && meta.device.toLowerCase() !== response.host.toLowerCase())) {
          throw new Error("DEVICE_IDENTITY_INVALID");
        }
        if (!this.usable(socket)) return null;
        socket.serializeAttachment({
          ...this.socketMeta(socket),
          device: response.host,
          lastSeen: Date.now(),
          healthMisses: 0,
        });
        return response.host as string;
      } catch (error) {
        if (!this.usable(socket)) return null;
        const reason = error instanceof Error ? error.message : String(error);
        if (reason === "DEVICE_IDENTITY_INVALID") {
          this.retire(socket, "DEVICE_IDENTITY_INVALID");
          return null;
        }
        const currentMeta = this.socketMeta(socket);
        const misses = (currentMeta?.healthMisses ?? 0) + 1;
        try {
          socket.serializeAttachment({ ...currentMeta, healthMisses: misses });
        } catch {
          /* Ignore attachment errors if socket closed concurrently. */
        }
        console.log(JSON.stringify({
          event: "device_health_check_miss",
          connection: key,
          misses,
          threshold: IDENTIFY_MAX_CONSECUTIVE_MISSES,
          reason,
        }));
        if (misses >= IDENTIFY_MAX_CONSECUTIVE_MISSES) {
          this.retire(socket, "DEVICE_HEALTH_CHECK_FAILED");
        }
        return null;
      }
    })();
    this.identifying.set(key, task);
    try { return await task; }
    finally { this.identifying.delete(key); }
  }

  private pruneDuplicates() {
    const latest = new Map<string, WebSocket>();
    const ordered = this.sockets().sort((a, b) => {
      const aMiss = this.socketMeta(a)?.healthMisses ?? 0;
      const bMiss = this.socketMeta(b)?.healthMisses ?? 0;
      if ((aMiss === 0) !== (bMiss === 0)) return aMiss - bMiss;
      return (this.socketMeta(b)?.connectedAt ?? 0) - (this.socketMeta(a)?.connectedAt ?? 0);
    });
    for (const socket of ordered) {
      const meta = this.socketMeta(socket);
      const device = meta?.device?.toLowerCase();
      if (!device) continue;
      // Never let a socket with an active health-check miss supersede a healthy connection.
      if ((meta?.healthMisses ?? 0) > 0) continue;
      if (!latest.has(device)) { latest.set(device, socket); continue; }
      // An older connection may still be returning a real command. Let it drain.
      const key = this.connectionKey(socket);
      if ([...this.pending.values()].some((item) => item.connectionKey === key)) continue;
      this.retire(socket, "DEVICE_CONNECTION_SUPERSEDED");
    }
  }

  private async selectSocket(device: string): Promise<WebSocket> {
    const candidates = this.sockets().filter((socket) => {
      const known = this.socketMeta(socket)?.device;
      return !known || known.toLowerCase() === device.toLowerCase();
    });
    const identified = await Promise.all(
      candidates.map(async (socket) => ({ socket, host: await this.identify(socket) })),
    );
    this.pruneDuplicates();
    const matches = identified
      .filter(({ socket, host }) =>
        host?.toLowerCase() === device.toLowerCase() && this.usable(socket))
      .map(({ socket }) => socket);
    if (!matches.length) throw new Error("DEVICE_NOT_CONNECTED: " + device);
    return matches.sort((a, b) =>
      (this.socketMeta(b)?.connectedAt ?? 0) - (this.socketMeta(a)?.connectedAt ?? 0))[0];
  }

  async getStatus() {
    const checked = await Promise.all(
      this.sockets().map(async (socket) => ({ socket, host: await this.identify(socket, true) })),
    );
    this.pruneDuplicates();
    const devices = checked
      .filter(({ socket, host }) => Boolean(host) && this.usable(socket))
      .map(({ socket, host }) => ({
        device: host!,
        connectedAt: this.socketMeta(socket)?.connectedAt ?? null,
        lastSeen: this.socketMeta(socket)?.lastSeen ?? null,
      }));
    const home = devices.filter((item) => item.device.toLowerCase() === HOME_DEVICE.toLowerCase())
      .sort((a, b) => (b.connectedAt ?? 0) - (a.connectedAt ?? 0))[0];
    return {
      online: Boolean(home),
      connections: devices.length,
      connectedAt: home?.connectedAt ?? null,
      defaultDevice: HOME_DEVICE,
      devices,
      transportVersion: WORKER_VERSION,
    };
  }

  private async sendTo(socket: WebSocket, type: string, payload: Record<string, unknown>, timeoutMs = 35000) {
    if (!this.usable(socket)) throw new Error("DEVICE_DISCONNECTED");
    const id = crypto.randomUUID();
    const started = Date.now();
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        // Expiration of one request is not evidence that the whole WebSocket is
        // dead. Retiring it also rejects unrelated in-flight requests and
        // creates an avoidable disconnect/reconnect storm under slow RPCs.
        // A later reply to this request is ignored by webSocketMessage().
        if (!this.pending.has(id)) return;
        this.pending.delete(id);
        console.log(JSON.stringify({
          event: "device_request_timeout",
          type,
          connection: this.connectionKey(socket),
          timeoutMs,
          otherPending: [...this.pending.values()].filter(
            (item) => item.connectionKey === this.connectionKey(socket),
          ).length,
        }));
        // A timeout after dispatch must never cause a mutation to be replayed.
        reject(new Error(type === "bridge_rpc" ? "DEVICE_REQUEST_OUTCOME_UNKNOWN: DEVICE_TIMEOUT" : "DEVICE_TIMEOUT"));
        // Socket health is established separately by identify()/ping and
        // WebSocket close/error events. Do not terminate it for this request.
      }, timeoutMs);
      this.pending.set(id, {
        connectionKey: this.connectionKey(socket), started,
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (error) => {
          clearTimeout(timer);
          reject(type === "bridge_rpc" ? new Error("DEVICE_REQUEST_OUTCOME_UNKNOWN: " + String(error)) : error);
        },
      });
      try { socket.send(JSON.stringify({ id, type, ...payload })); }
      catch (error) {
        clearTimeout(timer); this.pending.delete(id);
        reject(type === "bridge_rpc" ? new Error("DEVICE_REQUEST_OUTCOME_UNKNOWN: " + String(error)) : error);
        this.retire(socket, "DEVICE_SEND_FAILED");
      }
    });
  }

  private async send(type: string, payload: Record<string, unknown>, device = HOME_DEVICE) {
    return this.sendTo(await this.selectSocket(device), type, payload);
  }
  pingDevice(message: string, device = HOME_DEVICE) { return this.send("ping", { message }, device); }
  execTest(action: string, device = HOME_DEVICE) { return this.send("exec_test", { action }, device); }

  private hasDurableStorage() {
    return typeof this.ctx?.storage?.get === "function" && typeof this.ctx?.storage?.put === "function";
  }

  private async getOrCreateHubAlias(device: string, realId: string): Promise<string> {
    const dev = device.toLowerCase();
    const rKey = `${dev}:${realId}`;
    const cached = this.hubRealToAlias.get(rKey);
    if (cached) return cached;

    if (this.hasDurableStorage()) {
      const stored = await this.ctx.storage.get<string>(`hub_alias:r2a:${rKey}`);
      if (stored) {
        this.hubRealToAlias.set(rKey, stored);
        this.hubAliasToReal.set(`${dev}:${stored}`, realId);
        return stored;
      }
      const nextSeq = ((await this.ctx.storage.get<number>("hub_alias:seq")) ?? this.hubAliasSeqMem) + 1;
      this.hubAliasSeqMem = nextSeq;
      const alias = `h${nextSeq}`;
      await this.ctx.storage.put("hub_alias:seq", nextSeq);
      await this.ctx.storage.put(`hub_alias:r2a:${rKey}`, alias);
      await this.ctx.storage.put(`hub_alias:a2r:${dev}:${alias}`, realId);
      this.hubRealToAlias.set(rKey, alias);
      this.hubAliasToReal.set(`${dev}:${alias}`, realId);
      return alias;
    }

    this.hubAliasSeqMem += 1;
    const alias = `h${this.hubAliasSeqMem}`;
    this.hubRealToAlias.set(rKey, alias);
    this.hubAliasToReal.set(`${dev}:${alias}`, realId);
    return alias;
  }

  private async resolveHubAlias(device: string, candidate: string): Promise<string> {
    if (!HUB_SESSION_HANDLE_RE.test(candidate)) return candidate;
    const dev = device.toLowerCase();
    const aKey = `${dev}:${candidate}`;
    const cached = this.hubAliasToReal.get(aKey);
    if (cached) return cached;

    if (this.hasDurableStorage()) {
      const stored = await this.ctx.storage.get<string>(`hub_alias:a2r:${aKey}`);
      if (stored) {
        this.hubAliasToReal.set(aKey, stored);
        this.hubRealToAlias.set(`${dev}:${stored}`, candidate);
        return stored;
      }
    }
    throw new Error("UNKNOWN_HUB_SESSION_HANDLE: " + candidate);
  }

  private async rewriteOutboundHubArgs(
    device: string,
    rawArgs: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = { ...rawArgs };
    if (out.session_id === undefined && typeof out.handle === "string" && out.handle.trim()) {
      out.session_id = out.handle.trim();
      delete out.handle;
    }
    if (typeof out.session_id === "string" && out.session_id.trim()) {
      out.session_id = await this.resolveHubAlias(device, out.session_id.trim());
    }
    if (out.args && typeof out.args === "object" && !Array.isArray(out.args)) {
      const inner: Record<string, unknown> = { ...(out.args as Record<string, unknown>) };
      if (inner.session_id === undefined && typeof inner.handle === "string" && inner.handle.trim()) {
        inner.session_id = inner.handle.trim();
        delete inner.handle;
      }
      if (typeof inner.session_id === "string" && inner.session_id.trim()) {
        inner.session_id = await this.resolveHubAlias(device, inner.session_id.trim());
      }
      out.args = inner;
    }
    return out;
  }

  private collectRealHubSessions(value: unknown, found: Set<string>, seen: WeakSet<object>) {
    if (typeof value === "string") {
      if (HUB_REAL_SESSION_EXACT_RE.test(value)) {
        found.add(value);
      } else if (value.includes("ses-")) {
        for (const match of value.matchAll(HUB_REAL_SESSION_GLOBAL_RE)) {
          found.add(match[0]);
        }
      }
      return;
    }
    if (!value || typeof value !== "object") return;
    if (seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) this.collectRealHubSessions(item, found, seen);
      return;
    }
    for (const v of Object.values(value as Record<string, unknown>)) {
      this.collectRealHubSessions(v, found, seen);
    }
  }

  private replaceRealHubSessions(
    value: unknown,
    mapping: Map<string, string>,
    seen: WeakSet<object>,
  ): unknown {
    if (typeof value === "string") {
      const exact = mapping.get(value);
      if (exact !== undefined) return exact;
      if (value.includes("ses-")) {
        return value.replace(HUB_REAL_SESSION_GLOBAL_RE, (m) => mapping.get(m) ?? m);
      }
      return value;
    }
    if (!value || typeof value !== "object") return value;
    if (seen.has(value)) return value;
    seen.add(value);
    if (Array.isArray(value)) {
      return value.map((item) => this.replaceRealHubSessions(item, mapping, seen));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = this.replaceRealHubSessions(v, mapping, seen);
    }
    return out;
  }

  private async aliasInboundHubResponse(device: string, value: unknown): Promise<unknown> {
    const found = new Set<string>();
    this.collectRealHubSessions(value, found, new WeakSet<object>());
    if (found.size === 0) return value;
    const mapping = new Map<string, string>();
    for (const realId of found) {
      mapping.set(realId, await this.getOrCreateHubAlias(device, realId));
    }
    return this.replaceRealHubSessions(value, mapping, new WeakSet<object>());
  }

  private async dispatchBridgeRpc(op: string, safeArgs: Record<string, unknown>, targetDevice: string) {
    if (op === "hub") {
      const outboundArgs = await this.rewriteOutboundHubArgs(targetDevice, safeArgs);
      const response = await this.send("bridge_rpc", { op, args: outboundArgs }, targetDevice);
      return await this.aliasInboundHubResponse(targetDevice, response);
    }
    const response = await this.send("bridge_rpc", { op, args: safeArgs }, targetDevice);
    if (op === "__flight_poll") {
      return await this.aliasInboundHubResponse(targetDevice, response);
    }
    return response;
  }

  bridgeRpc(op: string, args: Record<string, unknown>, device = HOME_DEVICE) {
    const selector = args.__target_device;
    if (selector !== undefined && (typeof selector !== "string" || !/^[A-Za-z0-9_-]{1,100}$/.test(selector))) {
      throw new Error("INVALID_TARGET_DEVICE");
    }
    if (selector && device !== HOME_DEVICE && selector !== device) throw new Error("CONFLICTING_TARGET_DEVICE");
    const { __target_device, ...safeArgs } = args;
    const targetDevice = typeof selector === "string" ? selector : device;
    return this.dispatchBridgeRpc(op, safeArgs, targetDevice);
  }
  async putAuthState(state: string, value: string) {
    await this.ctx.storage.put("oauth:" + state, value, { expirationTtl: 3600 } as DurableObjectPutOptions);
  }
  async takeAuthState(state: string) {
    const key = "oauth:" + state;
    const value = await this.ctx.storage.get<string>(key);
    if (value !== undefined) await this.ctx.storage.delete(key);
    return value ?? null;
  }
  webSocketMessage(socket: WebSocket, message: string | ArrayBuffer) {
    const text = typeof message === "string" ? message : new TextDecoder().decode(message);
    let data: any;
    try { data = JSON.parse(text); } catch { return; }
    if (!data || typeof data !== "object") return;
    const item = this.pending.get(data.replyTo);
    if (!item || item.connectionKey !== this.connectionKey(socket)) return;
    this.pending.delete(data.replyTo);
    try {
      socket.serializeAttachment({
        ...this.socketMeta(socket),
        lastSeen: Date.now(),
        healthMisses: 0,
      });
    } catch {}
    item.resolve({ ...data, roundTripMs: Date.now() - item.started });
  }
  webSocketClose(socket: WebSocket, code: number, reason: string, wasClean: boolean) {
    console.log(JSON.stringify({ event: "device_socket_close", code, reason, wasClean, connection: this.connectionKey(socket) }));
    this.retire(socket, "DEVICE_DISCONNECTED", 1000);
  }
  webSocketError(socket: WebSocket) { this.retire(socket, "DEVICE_SOCKET_ERROR", 1011); }
}

function hub(env: Env) {
  return env.DEVICE_HUB.getByName("igor-win");
}

const mcpApiHandler = {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    return createMcpHandler(() => createBridgeMcpServer(() => hub(env), env.FF_MCP_PROFILE))(request, env, ctx);
  },
};

const defaultHandler = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/device/igor-win") {
      if (bearer(request) !== env.DEVICE_TOKEN) {
        return new Response("Unauthorized", { status: 401 });
      }
      return hub(env).fetch(request);
    }

    if (url.pathname === "/bootstrap" && request.method === "POST") {
      const form = await request.formData();
      if (String(form.get("token") ?? "") !== env.MCP_TOKEN) {
        return new Response("Unauthorized", { status: 401 });
      }
      const owner = await sha256(env.MCP_TOKEN);
      return new Response("FF owner browser authorized. You can close this tab.", {
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "set-cookie":
            "__Host-FF_OWNER=" + owner +
            "; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=7776000",
        },
      });
    }

    if (url.pathname === "/phone-pair" && request.method === "POST") {
      const form = await request.formData();
      const rawReturnTo = String(form.get("return_to") ?? "");
      let target: URL;
      try { target = new URL(rawReturnTo, ORIGIN); }
      catch { return new Response("Invalid authorization context", { status: 400 }); }
      const clientId = (target.searchParams.get("client_id") ?? "").trim();
      if (target.origin !== ORIGIN || target.pathname !== "/authorize" || !clientId) {
        return new Response("Unsupported authorization context", { status: 400 });
      }
      const code = await checkMobilePairCode(String(form.get("code") ?? ""), env);
      if (!code) return mobilePairPage(target, "Код недействителен или истёк. Получите новый код.");
      const consumedKey = "claude-mobile-phone-pair-v1:" + code;
      if (await env.OAUTH_KV.get(consumedKey)) {
        return mobilePairPage(target, "Этот код уже использован. Получите новый код.");
      }
      await env.OAUTH_KV.put(consumedKey, "used", { expirationTtl: 1800 });
      const owner = await sha256(env.MCP_TOKEN);
      return new Response(null, {
        status: 303,
        headers: {
          location: target.pathname + target.search,
          "set-cookie": "__Host-FF_OWNER=" + owner +
            "; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=604800",
          "cache-control": "no-store",
          "referrer-policy": "no-referrer",
        },
      });
    }

    if (url.pathname === "/authorize" && request.method === "GET") {
      if (!(await isOwner(request, env))) {
        return mobilePairPage(url);
      }
      const info = await env.OAUTH_PROVIDER.parseAuthRequest(request);
      const payload = b64urlEncode(JSON.stringify({
        info,
        exp: Date.now() + 10 * 60 * 1000,
      }));
      const sig = await hmacSign(env.MCP_TOKEN, payload);
      const scopes = Array.isArray(info.scope) ? info.scope.join(" ") : info.scope;
      const html = `<!doctype html><meta charset="utf-8">
<title>Windows-Bridge authorization</title>
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="128x128" href="/icon.png">
<style>
body{font:16px system-ui;max-width:620px;margin:60px auto;padding:0 20px}
button{padding:10px 18px;font-size:16px}
code{word-break:break-all}
</style>
<h2>Windows-Bridge</h2>
<p>ChatGPT requests access to your Windows bridge.</p>
<p><b>Client:</b> <code>${esc(info.clientId)}</code></p>
<p><b>Scopes:</b> <code>${esc(scopes || "ff:control")}</code></p>
<p><a href="/approve?payload=${encodeURIComponent(payload)}&sig=${encodeURIComponent(sig)}">Allow</a></p>`;
      return new Response(html, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy":
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
          "cache-control": "no-store",
        },
      });
    }

    if (url.pathname === "/approve" && request.method === "GET") {
      if (!(await isOwner(request, env))) {
        return new Response("Unauthorized", { status: 403 });
      }
      const payload = url.searchParams.get("payload") ?? "";
      const sig = url.searchParams.get("sig") ?? "";
      if (!payload || !sig) {
        return new Response("Invalid authorization request", { status: 400 });
      }
      const expected = await hmacSign(env.MCP_TOKEN, payload);
      if (sig !== expected) {
        return new Response("Invalid authorization signature", { status: 400 });
      }
      let decoded: { info: any; exp: number };
      try {
        decoded = JSON.parse(b64urlDecode(payload));
      } catch {
        return new Response("Invalid authorization payload", { status: 400 });
      }
      if (!decoded.exp || Date.now() > decoded.exp) {
        return new Response("Authorization request expired", { status: 400 });
      }
      const info = decoded.info;
      const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
        request: info,
        userId: "owner",
        metadata: { label: "Windows-Bridge owner" },
        scope: info.scope,
        props: { userId: "owner" },
      });
      return Response.redirect(redirectTo, 302);
    }

    if (url.pathname === "/icon.svg" || url.pathname === "/favicon.svg") {
      return new Response(ICON_SVG, {
        headers: {
          "content-type": "image/svg+xml; charset=utf-8",
          "cache-control": "public, max-age=86400",
          "access-control-allow-origin": "*",
        },
      });
    }

    if (url.pathname === "/icon.png" || url.pathname === "/apple-touch-icon.png" || url.pathname === "/favicon.ico") {
      return new Response(ICON_PNG_BYTES, {
        headers: {
          "content-type": "image/png",
          "cache-control": "public, max-age=86400",
          "access-control-allow-origin": "*",
        },
      });
    }

    if (url.pathname === "/") {
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Windows Bridge MCP</title><link rel="icon" type="image/svg+xml" href="/icon.svg"><link rel="icon" type="image/png" sizes="128x128" href="/icon.png"><link rel="apple-touch-icon" href="/icon.png"></head><body>Windows-Bridge OAuth MCP is running.</body></html>`;
      return new Response(html, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    }

    return new Response("Not found", { status: 404 });
  },
};

export default new OAuthProvider<Env>({
  apiRoute: "/mcp",
  apiHandler: mcpApiHandler,
  defaultHandler,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
  scopesSupported: ["ff:control", "offline_access"],
  refreshTokenTTL: 90 * 24 * 60 * 60,
  refreshTokenIdleTTL: 90 * 24 * 60 * 60,
  resourceMetadata: {
    resource: RESOURCE,
    authorization_servers: [ORIGIN],
  },
  // Preserved from live production ff-mcp-v0 OAuthProvider configuration.
  ...({ requiredScopes: ["ff:control"] } as Record<string, unknown>),
  clientIdMetadataDocumentEnabled: true,
});

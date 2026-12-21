/**
 * Security policy, truthful read-only MCP tool allowlists, secret scrubbing,
 * and Bridge/Hub error envelope detection for the ff-mcp-v0 Cloudflare Worker.
 */

export const REDACTED = "<redacted>";

export const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

export const BRIDGE_CALL_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
} as const;

/**
 * Verified strictly read-only, idempotent operations supported by live
 * FF Windows Bridge v3 (39073/39076) plus read-only FlightController status/polling.
 */
export const BRIDGE_INSPECT_OPS = [
  "capabilities",
  "agent_workflows",
  "device_info",
  "release_provenance",
  "desktop_mode_status",
  "ping",
  "read_file",
  "read_multiple_files",
  "list_directory",
  "search_files",
  "search_code",
  "index_search",
  "batch_inspect",
  "get_more_search_results",
  "list_searches",
  "get_file_info",
  "get_config",
  "list_processes",
  "list_sessions",
  "read_process_output",
  "list_file_streams",
  "gui_list_windows",
  "get_usage_stats",
  "get_recent_tool_calls",
  "read_audit",
  "request_status",
  "task_recovery_plan",
  "scope_report",
  "chat_permission_status",
  "chat_consent_status",
  "trusted_skill_status",
  "__flight_poll",
  "__flight_list",
  "__flight_stats",
] as const;

export type BridgeInspectOp = (typeof BRIDGE_INSPECT_OPS)[number];
export const BRIDGE_INSPECT_OP_SET: ReadonlySet<string> = new Set(BRIDGE_INSPECT_OPS);

/**
 * Verified strictly read-only Universal Hub operations exposed through `hub_read`.
 * `owner_chrome_hidden` is further restricted to OWNER_CHROME_HIDDEN_READ_COMMANDS,
 * and `site_read` is restricted to SITE_READ_COMMANDS.
 */
export const HUB_READ_OPS = [
  "capabilities",
  "hub_status",
  "route_plan",
  "site_read",
  "session_status",
  "session_heartbeat",
  "resource_list",
  "permission_check",
  "permission_describe",
  "audit_read",
  "request_status",
  "app_discover",
  "app_windows",
  "app_observe",
  "app_find",
  "owner_chrome_hidden",
] as const;

export type HubReadOp = (typeof HUB_READ_OPS)[number];
export const HUB_READ_OP_SET: ReadonlySet<string> = new Set(HUB_READ_OPS);

export const OWNER_CHROME_HIDDEN_READ_COMMANDS = [
  "preflight",
  "status",
  "list",
  "observe",
  "read",
] as const;

export const OWNER_CHROME_HIDDEN_READ_COMMAND_SET: ReadonlySet<string> = new Set(
  OWNER_CHROME_HIDDEN_READ_COMMANDS,
);

export const SITE_READ_COMMANDS = ["plan", "read"] as const;
export const SITE_READ_COMMAND_SET: ReadonlySet<string> = new Set(SITE_READ_COMMANDS);

const TARGET_DEVICE_RE = /^[A-Za-z0-9_-]{1,100}$/;

const FORBIDDEN_HUB_AUTH_KEYS = new Set([
  "session_secret",
  "resume_token",
  "sessionsecret",
  "resumetoken",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validateTargetDevice(
  targetDevice: unknown,
  selectorFromArgs?: unknown,
): string | undefined {
  if (targetDevice !== undefined) {
    if (typeof targetDevice !== "string" || !TARGET_DEVICE_RE.test(targetDevice)) {
      throw new Error("INVALID_TARGET_DEVICE");
    }
  }
  if (selectorFromArgs !== undefined) {
    if (typeof selectorFromArgs !== "string" || !TARGET_DEVICE_RE.test(selectorFromArgs)) {
      throw new Error("INVALID_TARGET_DEVICE");
    }
  }
  if (targetDevice && selectorFromArgs && targetDevice !== selectorFromArgs) {
    throw new Error("CONFLICTING_TARGET_DEVICE");
  }
  return (selectorFromArgs as string | undefined) ?? (targetDevice as string | undefined);
}

export function validateBridgeInspectRequest(
  op: unknown,
  args?: unknown,
  targetDevice?: unknown,
): { op: BridgeInspectOp; args: Record<string, unknown>; targetDevice?: string } {
  if (typeof op !== "string" || !BRIDGE_INSPECT_OP_SET.has(op)) {
    throw new Error(
      `BRIDGE_INSPECT_OP_NOT_ALLOWED: '${String(op)}' is not a read-only bridge_inspect operation; use hub_read for read-only Hub queries or bridge_call for mutations`,
    );
  }
  if (args !== undefined && !isPlainObject(args)) {
    throw new Error("INVALID_ARGS: args must be a JSON object");
  }
  const safeArgs = args ? { ...args } : {};
  const resolvedTarget = validateTargetDevice(targetDevice, safeArgs.__target_device);
  delete safeArgs.__target_device;

  if (op === "batch_inspect") {
    const calls = safeArgs.calls;
    if (!Array.isArray(calls) || calls.length < 1 || calls.length > 16) {
      throw new Error("INVALID_BATCH_INSPECT: args.calls must be an array of 1..16 read-only operations");
    }
    for (let i = 0; i < calls.length; i++) {
      const step = calls[i];
      if (!isPlainObject(step) || typeof step.op !== "string" || !step.op.trim()) {
        throw new Error(`INVALID_BATCH_INSPECT_STEP[${i}]: expected { op: string, args?: object }`);
      }
      const stepOp = step.op.trim();
      if (
        stepOp === "batch_inspect" ||
        stepOp === "batch" ||
        stepOp.startsWith("__flight_") ||
        !BRIDGE_INSPECT_OP_SET.has(stepOp)
      ) {
        throw new Error(
          `BRIDGE_INSPECT_OP_NOT_ALLOWED: nested step[${i}] '${stepOp}' is not permitted inside batch_inspect`,
        );
      }
      if (step.args !== undefined && !isPlainObject(step.args)) {
        throw new Error(`INVALID_BATCH_INSPECT_ARGS[${i}]: step args must be a JSON object`);
      }
    }
  }

  return {
    op: op as BridgeInspectOp,
    args: safeArgs,
    targetDevice: resolvedTarget,
  };
}

export function validateHubReadRequest(
  op: unknown,
  args?: unknown,
  sessionId?: unknown,
  targetDevice?: unknown,
): {
  hubPayload: { op: HubReadOp; args: Record<string, unknown>; session_id?: string };
  targetDevice?: string;
} {
  if (typeof op !== "string" || !HUB_READ_OP_SET.has(op)) {
    throw new Error(
      `HUB_READ_OP_NOT_ALLOWED: '${String(op)}' is not a read-only hub_read operation; use bridge_call(op='hub', ...) for mutating Hub operations`,
    );
  }
  if (args !== undefined && !isPlainObject(args)) {
    throw new Error("INVALID_ARGS: args must be a JSON object");
  }
  if (sessionId !== undefined && (typeof sessionId !== "string" || !sessionId.trim())) {
    throw new Error("INVALID_SESSION_ID: session_id must be a non-empty string");
  }

  const rawArgs = args ? { ...args } : {};
  const resolvedTarget = validateTargetDevice(targetDevice, rawArgs.__target_device);
  delete rawArgs.__target_device;

  for (const key of Object.keys(rawArgs)) {
    if (FORBIDDEN_HUB_AUTH_KEYS.has(key.toLowerCase())) {
      throw new Error(
        "GATEWAY_MANAGED_SESSION: never pass session_secret or resume_token; pass session_id only",
      );
    }
  }

  if (op === "owner_chrome_hidden") {
    const command = rawArgs.command;
    if (typeof command !== "string" || !OWNER_CHROME_HIDDEN_READ_COMMAND_SET.has(command)) {
      throw new Error(
        `HUB_READ_COMMAND_NOT_ALLOWED: owner_chrome_hidden via hub_read allows only [${OWNER_CHROME_HIDDEN_READ_COMMANDS.join(", ")}]; got '${String(command ?? "")}'. Use bridge_call(op='hub', ...) for mutating commands.`,
      );
    }
    if (rawArgs.foreground === true) {
      throw new Error("FOREGROUND_ROUTE_REQUIRED: foreground is not permitted via hub_read");
    }
  }

  if (op === "site_read" && rawArgs.command !== undefined) {
    const command = rawArgs.command;
    if (typeof command !== "string" || !SITE_READ_COMMAND_SET.has(command)) {
      throw new Error(
        `HUB_READ_COMMAND_NOT_ALLOWED: site_read allows only [${SITE_READ_COMMANDS.join(", ")}]; got '${String(command)}'`,
      );
    }
  }

  const hubPayload: { op: HubReadOp; args: Record<string, unknown>; session_id?: string } = {
    op: op as HubReadOp,
    args: rawArgs,
  };
  if (typeof sessionId === "string" && sessionId.trim()) {
    hubPayload.session_id = sessionId.trim();
  }

  return { hubPayload, targetDevice: resolvedTarget };
}

// ---- Secret scrubbing --------------------------------------------------------------------

const SAFE_NON_SECRET_KEYS = new Set([
  "key",
  "request_key",
  "dedupe_key",
  "idempotency_key",
  "semantic_key",
  "native_key",
  "sort_key",
  "cache_key",
  "connection_key",
  "pid_creation_token",
  "session_auth",
  "token_type",
  "auth_type",
  "token_endpoint",
  "client_identity_proof",
  "primary_key",
  "foreign_key",
  "hotkey",
  "shortcut_key",
]);

const SAFE_CAMEL_KEYS = new Set([
  "altKey",
  "ctrlKey",
  "metaKey",
  "shiftKey",
  "requestKey",
  "dedupeKey",
  "idempotencyKey",
  "connectionKey",
  "semanticKey",
  "nativeKey",
  "sortKey",
  "cacheKey",
  "primaryKey",
  "foreignKey",
]);

const SENSITIVE_KEY_EXACT = new Set([
  "session_secret",
  "resume_token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth_token",
  "bearer_token",
  "csrf_token",
  "xsrf_token",
  "device_token",
  "mcp_token",
  "entry_secret",
  "bridge_secret",
  "client_secret",
  "secret",
  "token",
  "api_key",
  "apikey",
  "private_key",
  "secret_key",
  "signing_key",
  "gateway_key",
  "x_ff3_key",
  "x-ff3-key",
  "x_ff_hub_key",
  "x-ff-hub-key",
  "password",
  "passwd",
  "passphrase",
  "authorization",
  "cookie",
  "set-cookie",
  "set_cookie",
  "credential",
  "credentials",
  "session_seed",
  "hmac",
]);

const SENSITIVE_KEY_SUFFIX_RE =
  /(?:^|[_-])(secret|token|key|password|passwd|passphrase|credential|hmac|cookie)$/i;

const SENSITIVE_KEY_CAMEL_RE =
  /(?:Secret|Token|Key|Password|Passwd|Passphrase|Credential|Hmac|Cookie)$/;

export function isSensitiveKey(rawKey: string): boolean {
  const trimmed = rawKey.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (SAFE_NON_SECRET_KEYS.has(lower) || SAFE_CAMEL_KEYS.has(trimmed)) return false;
  if (SENSITIVE_KEY_EXACT.has(lower)) return true;
  if (SENSITIVE_KEY_SUFFIX_RE.test(lower)) return true;
  if (SENSITIVE_KEY_CAMEL_RE.test(trimmed)) return true;
  return false;
}

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Bare provider tokens: OpenAI/Anthropic/Stripe sk-..., GitHub ghp_/gho_/ghu_/ghs_/ghr_/github_pat_, Google AIza..., AWS AKIA/ASIA..., JWTs.
const BARE_TOKEN_RES: ReadonlyArray<RegExp> = [
  /\bsk-(?:proj-|ant-[A-Za-z0-9-]+-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

const AUTH_HEADER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi;
const COOKIE_HEADER_RE = /\b(Cookie|Set-Cookie)(\s*:\s*)([^\r\n]{8,})/gi;

// Embedded JSON string pairs like "session_secret":"..." or \"resume_token\":\"...\"
const EMBEDDED_JSON_KV_RE =
  /(\\?")([A-Za-z0-9_-]{2,80})\1(\s*:\s*)(\\?")([^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)\4/g;

// Inline key=value or key: value assignments inside text/logs (handles underscored identifiers like session_secret=...)
const INLINE_KV_RE =
  /(^|[^A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_-]{1,80})(\s*[:=]\s*)(["']?)([^\s"',;}\]\r\n]{6,})(\4)/g;

const NON_SECRET_PLACEHOLDERS = new Set([
  "<redacted>",
  "[redacted]",
  "[redacted_password]",
  "true",
  "false",
  "null",
  "undefined",
  "none",
  "gateway_managed",
  "session_resume",
  "session_id",
]);

export function scrubString(input: string): string {
  if (!input) return input;
  let out = input.replace(PEM_PRIVATE_KEY_RE, REDACTED);

  out = out.replace(
    EMBEDDED_JSON_KV_RE,
    (match, q1: string, key: string, sep: string, q2: string, val: string) => {
      if (!isSensitiveKey(key)) return match;
      if (!val || NON_SECRET_PLACEHOLDERS.has(val.toLowerCase())) return match;
      return `${q1}${key}${q1}${sep}${q2}${REDACTED}${q2}`;
    },
  );

  out = out.replace(AUTH_HEADER_RE, (_match, scheme: string) => `${scheme} ${REDACTED}`);

  out = out.replace(
    COOKIE_HEADER_RE,
    (_match, header: string, sep: string) => `${header}${sep}${REDACTED}`,
  );

  out = out.replace(
    INLINE_KV_RE,
    (match, prefix: string, key: string, sep: string, quote: string, val: string, endQuote: string) => {
      if (!isSensitiveKey(key)) return match;
      if (NON_SECRET_PLACEHOLDERS.has(val.toLowerCase())) return match;
      return `${prefix}${key}${sep}${quote}${REDACTED}${endQuote}`;
    },
  );

  for (const pattern of BARE_TOKEN_RES) {
    out = out.replace(pattern, REDACTED);
  }

  return out;
}

function scrubRecursive(value: unknown, seen: WeakSet<object>, forceRedactStrings: boolean): unknown {
  if (value === null || value === undefined) return value;
  const kind = typeof value;
  // Always preserve non-secret booleans and numbers (e.g., resume_token_required: true, ok: false).
  if (kind === "boolean" || kind === "number") return value;
  if (kind === "string") {
    if (forceRedactStrings) {
      return (value as string).length > 0 ? REDACTED : "";
    }
    return scrubString(value as string);
  }
  if (kind !== "object") return value;

  const obj = value as object;
  if (seen.has(obj)) return "[Circular]";
  seen.add(obj);

  if (Array.isArray(obj)) {
    return obj.map((item) => scrubRecursive(item, seen, forceRedactStrings));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const sensitive = isSensitiveKey(k);
    if (sensitive && typeof v === "string") {
      out[k] = v.length > 0 ? REDACTED : "";
    } else if (sensitive && v && typeof v === "object") {
      out[k] = scrubRecursive(v, seen, true);
    } else {
      // Preserve booleans/numbers even on sensitive-named keys, recurse normally otherwise.
      out[k] = scrubRecursive(v, seen, forceRedactStrings);
    }
  }
  return out;
}

export function scrubSecrets<T>(value: T): T {
  return scrubRecursive(value, new WeakSet<object>(), false) as T;
}

// ---- Bridge error detection & MCP tool response wrapper ----------------------------------

export function isBridgeFailure(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  if (v.ok === false || v.isError === true) return true;
  if (v.result && typeof v.result === "object") {
    const inner = v.result as Record<string, unknown>;
    if (inner.ok === false || inner.isError === true) return true;
    if (
      inner.schema === "ff-win-v3-flight-poll-v1" &&
      inner.result &&
      typeof inner.result === "object" &&
      (inner.result as Record<string, unknown>).ok === false
    ) {
      return true;
    }
  }
  return false;
}

export type McpContentItem =
  | { type: "text"; text: string }
  | { type: "image"; data: string; mimeType: string }
  | { type: "audio"; data: string; mimeType: string }
  | { type: "resource"; resource: { uri: string; mimeType: string; blob: string } };

export type McpToolResult = {
  isError?: true;
  content: McpContentItem[];
};

const IMAGE_B64_KEY_MIME: Record<string, string> = {
  image_base64: "image/jpeg",
  png_base64: "image/png",
  jpeg_base64: "image/jpeg",
  jpg_base64: "image/jpeg",
  webp_base64: "image/webp",
  gif_base64: "image/gif",
};

const AUDIO_B64_KEY_MIME: Record<string, string> = {
  audio_base64: "audio/mpeg",
  mp3_base64: "audio/mpeg",
  wav_base64: "audio/wav",
  ogg_base64: "audio/ogg",
  m4a_base64: "audio/mp4",
  flac_base64: "audio/flac",
};

const VIDEO_B64_KEY_MIME: Record<string, string> = {
  video_base64: "video/mp4",
  mp4_base64: "video/mp4",
  webm_base64: "video/webm",
  mov_base64: "video/quicktime",
};

const GENERIC_B64_KEYS = new Set(["base64", "data_base64"]);

function pickMime(obj: Record<string, unknown>, fallback: string, prefix: string): string {
  const candidates = [obj.image_mime, obj.audio_mime, obj.video_mime, obj.mime_type, obj.mimeType, obj.mime];
  for (const c of candidates) {
    if (typeof c === "string" && c.toLowerCase().startsWith(prefix)) {
      return c;
    }
  }
  return fallback;
}

function buildResourceUri(obj: Record<string, unknown>, index: number, kind: string): string {
  const rawPath = typeof obj.path === "string" ? obj.path.trim() : "";
  if (rawPath) {
    const normalized = rawPath.replace(/\\/g, "/").replace(/^\/+/, "");
    return `file:///${encodeURI(normalized)}`;
  }
  return `bridge://media/${kind}-${index}`;
}

function extractMcpMedia(
  value: unknown,
  media: McpContentItem[],
  depth = 0,
): unknown {
  if (depth > 16 || value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => extractMcpMedia(item, media, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const objKind = typeof obj.kind === "string" ? obj.kind.toLowerCase() : "";
  const objMime = (
    typeof obj.mime === "string"
      ? obj.mime
      : typeof obj.mime_type === "string"
        ? obj.mime_type
        : typeof obj.mimeType === "string"
          ? obj.mimeType
          : ""
  ).toLowerCase();

  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === "string" && v.length >= 16) {
      if (k in IMAGE_B64_KEY_MIME || (GENERIC_B64_KEYS.has(k) && (objKind === "image" || objMime.startsWith("image/")))) {
        const mimeType = pickMime(obj, IMAGE_B64_KEY_MIME[k] ?? "image/jpeg", "image/");
        media.push({ type: "image", data: v, mimeType });
        out[k] = `[attached as MCP image #${media.length} (${mimeType}, ${v.length} b64 chars)]`;
        continue;
      }
      if (k in AUDIO_B64_KEY_MIME || (GENERIC_B64_KEYS.has(k) && (objKind === "audio" || objMime.startsWith("audio/")))) {
        const mimeType = pickMime(obj, AUDIO_B64_KEY_MIME[k] ?? "audio/mpeg", "audio/");
        media.push({ type: "audio", data: v, mimeType });
        out[k] = `[attached as MCP audio #${media.length} (${mimeType}, ${v.length} b64 chars)]`;
        continue;
      }
      if (k in VIDEO_B64_KEY_MIME || (GENERIC_B64_KEYS.has(k) && (objKind === "video" || objMime.startsWith("video/")))) {
        const mimeType = pickMime(obj, VIDEO_B64_KEY_MIME[k] ?? "video/mp4", "video/");
        const uri = buildResourceUri(obj, media.length + 1, "video");
        media.push({ type: "resource", resource: { uri, mimeType, blob: v } });
        out[k] = `[attached as MCP video resource #${media.length} (${mimeType}, ${v.length} b64 chars)]`;
        continue;
      }
    }
    out[k] = extractMcpMedia(v, media, depth + 1);
  }
  return out;
}

export function resultOrError(run: () => Promise<unknown>): Promise<McpToolResult> {
  return Promise.resolve()
    .then(run)
    .then((result): McpToolResult => {
      const media: McpContentItem[] = [];
      const extracted = extractMcpMedia(result, media);
      const scrubbed = scrubSecrets(extracted);
      const text = JSON.stringify(scrubbed);
      if (isBridgeFailure(scrubbed)) {
        return {
          isError: true,
          content: [{ type: "text", text }],
        };
      }
      return {
        content: [{ type: "text", text }, ...media],
      };
    })
    .catch((error): McpToolResult => ({
      isError: true,
      content: [{
        type: "text",
        text: scrubString(error instanceof Error ? error.message : String(error)),
      }],
    }));
}

export const THIN_CORE_OPS = [
  "ping",
  "capabilities",
  "run_code",
  "repl_eval",
  "batch",
  "hub",
  "read_file",
  "write_file",
  "edit_block",
  "start_process",
  "read_process_output",
  "desktop_mode_status",
  "set_desktop_mode",
  "request_status",
  "__flight_poll",
] as const;

const THIN_CORE_OP_SET = new Set<string>(THIN_CORE_OPS);

export const FF_SDK_THIN_METADATA = {
  version: "4.2.0",
  import: "from ff_sdk import ff",
  prewired: true,
  modules: ["core", "repl", "index", "dev", "files", "shell", "chrome", "hub", "tg", "drive", "git", "events", "gui", "media"],
  warm_repl: "127.0.0.1:39086",
  note: "Use repl_eval for fast persistent Python (<20ms) or run_code with `from ff_sdk import ff` (lazy-loaded, ff.dev.apply_and_verify) for multi-step local workflows. Pass profile='full' to inspect all operations.",
} as const;

export function resolveCapabilitiesProfile(
  requestedProfile?: string,
  envProfile?: string,
): "full" | "thin" {
  const raw = (requestedProfile ?? envProfile ?? "full").trim().toLowerCase();
  return raw === "thin" ? "thin" : "full";
}

function compactCapabilitiesPayload(
  payload: Record<string, unknown>,
): Record<string, unknown> {
  if (payload.profile === "thin") return payload;
  const ops = payload.operations;
  if (!Array.isArray(ops)) return payload;
  const filtered = ops.filter((item) => {
    if (typeof item === "string") return THIN_CORE_OP_SET.has(item);
    if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      const name = typeof rec.op === "string" ? rec.op : typeof rec.name === "string" ? rec.name : "";
      return THIN_CORE_OP_SET.has(name);
    }
    return false;
  });
  const rawFeatures = (payload.features && typeof payload.features === "object")
    ? (payload.features as Record<string, unknown>)
    : {};
  const uar = (rawFeatures.universal_agent_runtime && typeof rawFeatures.universal_agent_runtime === "object")
    ? (rawFeatures.universal_agent_runtime as Record<string, unknown>)
    : undefined;
  return {
    protocol_version: payload.protocol_version ?? 1,
    device: payload.device,
    profile: "thin",
    thin_filtered_by: "worker",
    total_operations_available: ops.length,
    operations: filtered,
    ff_sdk: FF_SDK_THIN_METADATA,
    features: {
      run_code_in_memory: Boolean(rawFeatures.run_code_in_memory ?? true),
      desktop_modes: rawFeatures.desktop_modes ?? ["coexist", "dedicated"],
      universal_agent_runtime: uar
        ? { available: Boolean(uar.available), enabled: Boolean(uar.enabled), bridge_op: uar.bridge_op ?? "hub" }
        : { available: true, enabled: true, bridge_op: "hub" },
    },
  };
}

export function applyThinCapabilitiesProfile(
  response: unknown,
  profile: "full" | "thin",
): unknown {
  if (profile !== "thin" || !response || typeof response !== "object") {
    return response;
  }
  const rec = response as Record<string, unknown>;
  if (rec.result && typeof rec.result === "object") {
    const inner = rec.result as Record<string, unknown>;
    if (inner.result && typeof inner.result === "object") {
      return {
        ...rec,
        result: {
          ...inner,
          result: compactCapabilitiesPayload(inner.result as Record<string, unknown>),
        },
      };
    }
    if (Array.isArray(inner.operations)) {
      return {
        ...rec,
        result: compactCapabilitiesPayload(inner),
      };
    }
  }
  if (Array.isArray(rec.operations)) {
    return compactCapabilitiesPayload(rec);
  }
  return response;
}

import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { stripTypeScriptTypes } from "node:module";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

// Load TypeScript source modules directly via Node 24's built-in type stripping / esbuild-free dynamic import.
// We also check that compiled output matches cleanly.
import * as policy from "../src/policy.ts";
import { createBridgeMcpServer, WORKER_VERSION } from "../src/mcp.ts";

const tests = [];
function test(name, fn) {
  tests.push([name, fn]);
}

// ============================================================================
// Helper: real MCP SDK client/server in-memory JSON-RPC transport
// ============================================================================
async function withMcpHarness(gatewayOverrides = {}) {
  const dispatched = [];
  const gateway = {
    getStatus: async () => ({
      online: true,
      connections: 1,
      defaultDevice: "<YOUR_WINDOWS_HOSTNAME>",
      transportVersion: WORKER_VERSION,
    }),
    pingDevice: async (message, device) => {
      dispatched.push({ kind: "ping", message, device });
      return { ok: true, message, host: "<YOUR_WINDOWS_HOSTNAME>" };
    },
    execTest: async (action, device) => {
      dispatched.push({ kind: "exec_test", action, device });
      return { ok: true, action };
    },
    bridgeRpc: async (op, args, device) => {
      dispatched.push({ kind: "bridge_rpc", op, args, device });
      return { ok: true, bridge: "ff-win-v3", result: { ok: true, op, args } };
    },
    ...gatewayOverrides,
  };

  const server = createBridgeMcpServer(() => gateway);
  let serial = 0;
  const waiting = new Map();
  const transport = {
    async start() {},
    async close() {},
    async send(reply) {
      if (reply.id !== undefined) {
        const resolve = waiting.get(reply.id);
        if (resolve) {
          waiting.delete(reply.id);
          resolve(reply);
        }
      }
    },
  };
  await server.connect(transport);

  function rpc(method, params = {}) {
    const id = ++serial;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("RPC_TIMEOUT: " + method)), 8000);
      waiting.set(id, (resp) => {
        clearTimeout(timer);
        resolve(resp);
      });
      transport.onmessage({ jsonrpc: "2.0", id, method, params });
    });
  }

  await rpc("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "p19-unit-tests", version: "1.0.0" },
  });

  return {
    rpc,
    dispatched,
    close: () => server.close(),
  };
}

// ============================================================================
// Suite 1: Tool list, annotations, descriptions & schema guards
// ============================================================================

test("tools/list exposes all 7 tools with truthful annotations and docs", async () => {
  const h = await withMcpHarness();
  try {
    const res = await h.rpc("tools/list");
    const tools = res.result?.tools;
    assert.ok(Array.isArray(tools));
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        "device_status",
        "device_ping",
        "device_exec_test",
        "bridge_capabilities",
        "bridge_inspect",
        "hub_read",
        "bridge_call",
      ],
    );

    const readOnlyNames = [
      "device_status",
      "device_ping",
      "device_exec_test",
      "bridge_capabilities",
      "bridge_inspect",
      "hub_read",
    ];
    for (const name of readOnlyNames) {
      const tool = tools.find((t) => t.name === name);
      assert.deepEqual(
        tool.annotations,
        {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
        `wrong annotations for ${name}`,
      );
    }

    const bridgeCall = tools.find((t) => t.name === "bridge_call");
    assert.equal(bridgeCall.annotations.readOnlyHint, false);
    assert.equal(bridgeCall.annotations.idempotentHint, false);
    assert.match(bridgeCall.description, /__flight_poll/);
    assert.match(bridgeCall.description, /async_handover/);
    assert.match(bridgeCall.description, /gateway_managed/);
    assert.match(bridgeCall.description, /session_id/);
    assert.match(bridgeCall.description, /NEVER pass session_secret or resume_token/);

    const hubRead = tools.find((t) => t.name === "hub_read");
    assert.match(hubRead.description, /gateway_managed/);
    assert.match(hubRead.description, /preflight\/status\/list\/observe\/read/);
  } finally {
    await h.close();
  }
});

test("bridge_inspect allows verified live read-only ops and rejects mutators before dispatch", async () => {
  const h = await withMcpHarness();
  try {
    for (const op of [
      "capabilities",
      "release_provenance",
      "read_file",
      "read_multiple_files",
      "list_directory",
      "search_files",
      "search_code",
      "get_file_info",
      "get_config",
      "list_processes",
      "list_sessions",
      "device_info",
      "desktop_mode_status",
      "__flight_poll",
    ]) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "bridge_inspect",
        arguments: { op, args: { probe: 1 }, target_device: "<YOUR_WINDOWS_HOSTNAME>" },
      });
      assert.ok(!r.error, `unexpected rpc error for ${op}`);
      assert.notEqual(r.result?.isError, true, `unexpected tool error for ${op}`);
      assert.equal(h.dispatched.length, 1);
      assert.equal(h.dispatched[0].op, op);
      assert.equal(h.dispatched[0].device, "<YOUR_WINDOWS_HOSTNAME>");
    }

    const mutators = [
      "write_file",
      "edit_block",
      "delete_path",
      "move_file",
      "copy_path",
      "create_directory",
      "start_process",
      "interact_with_process",
      "force_terminate",
      "kill_process",
      "run_code",
      "restricted_run_code",
      "set_config_value",
      "set_config_values",
      "set_desktop_mode",
      "hub",
      "computer_use",
      "durable_call",
      "__flight_cancel",
      "__batch",
    ];
    for (const op of mutators) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "bridge_inspect",
        arguments: { op, args: {} },
      });
      assert.ok(r.error || r.result?.isError === true, `expected rejection for ${op}`);
      assert.equal(h.dispatched.length, 0, `mutator ${op} must never be dispatched`);
      assert.throws(() => policy.validateBridgeInspectRequest(op, {}), /BRIDGE_INSPECT_OP_NOT_ALLOWED/);
    }
  } finally {
    await h.close();
  }
});

test("hub_read allows verified read-only Hub ops and owner_chrome_hidden read commands", async () => {
  const h = await withMcpHarness();
  try {
    const simpleReadOps = [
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
    ];
    for (const op of simpleReadOps) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "hub_read",
        arguments: { op, args: { sample: true }, session_id: "sess-42", target_device: "<YOUR_WINDOWS_HOSTNAME>" },
      });
      assert.ok(!r.error, `unexpected rpc error for hub_read ${op}`);
      assert.notEqual(r.result?.isError, true, `unexpected tool error for hub_read ${op}`);
      assert.equal(h.dispatched.length, 1);
      assert.equal(h.dispatched[0].op, "hub");
      assert.deepEqual(h.dispatched[0].args, {
        op,
        args: { sample: true },
        session_id: "sess-42",
      });
      assert.equal(h.dispatched[0].device, "<YOUR_WINDOWS_HOSTNAME>");
    }

    for (const cmd of ["preflight", "status", "list", "observe", "read"]) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "hub_read",
        arguments: {
          op: "owner_chrome_hidden",
          args: { command: cmd, tab_id: "tab-1" },
          session_id: "sess-42",
        },
      });
      assert.ok(!r.error);
      assert.notEqual(r.result?.isError, true, `expected owner_chrome_hidden ${cmd} to pass`);
      assert.equal(h.dispatched.length, 1);
      assert.equal(h.dispatched[0].args.op, "owner_chrome_hidden");
      assert.equal(h.dispatched[0].args.args.command, cmd);
    }
  } finally {
    await h.close();
  }
});

test("hub_read rejects ALL mutating Hub ops, mutating owner_chrome_hidden commands, and secret args before dispatch", async () => {
  const h = await withMcpHarness();
  try {
    const mutatingHubOps = [
      "session_open",
      "session_close",
      "session_resume",
      "task_cancel",
      "hub_shutdown_idle",
      "resource_claim",
      "resource_release",
      "files",
      "terminal",
      "browser",
      "managed_browser",
      "private_browser",
      "secret_use",
      "secret_list",
      "app_open",
      "app_act",
      "app_close",
      "app_document",
      "hub_cdp_handover_export",
    ];
    for (const op of mutatingHubOps) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "hub_read",
        arguments: { op, args: {} },
      });
      assert.ok(r.error || r.result?.isError === true, `expected hub_read to reject ${op}`);
      assert.equal(h.dispatched.length, 0, `${op} must never be dispatched via hub_read`);
      assert.throws(() => policy.validateHubReadRequest(op, {}), /HUB_READ_OP_NOT_ALLOWED/);
    }

    const mutatingChromeCommands = [
      "open",
      "navigate",
      "reload",
      "act",
      "wait_for",
      "evaluate",
      "screenshot",
      "close",
      "",
      "OPEN",
      "read ",
      " read",
      undefined,
      123,
    ];
    for (const cmd of mutatingChromeCommands) {
      h.dispatched.length = 0;
      const args = cmd === undefined ? {} : { command: cmd };
      const r = await h.rpc("tools/call", {
        name: "hub_read",
        arguments: { op: "owner_chrome_hidden", args, session_id: "sess-1" },
      });
      assert.ok(
        r.error || r.result?.isError === true,
        `expected owner_chrome_hidden command=${String(cmd)} to be rejected`,
      );
      assert.equal(h.dispatched.length, 0, `command=${String(cmd)} must never dispatch`);
    }

    // foreground: true rejected even on read command
    h.dispatched.length = 0;
    const fgRes = await h.rpc("tools/call", {
      name: "hub_read",
      arguments: {
        op: "owner_chrome_hidden",
        args: { command: "read", foreground: true },
        session_id: "sess-1",
      },
    });
    assert.equal(fgRes.result?.isError, true);
    assert.equal(h.dispatched.length, 0);

    // Invalid site_read command rejected
    h.dispatched.length = 0;
    const badSite = await h.rpc("tools/call", {
      name: "hub_read",
      arguments: { op: "site_read", args: { command: "act", url: "https://example.com" } },
    });
    assert.equal(badSite.result?.isError, true);
    assert.equal(h.dispatched.length, 0);

    // Secret credentials in args rejected before dispatch
    for (const badKey of ["session_secret", "resume_token", "sessionSecret", "resumeToken"]) {
      h.dispatched.length = 0;
      const r = await h.rpc("tools/call", {
        name: "hub_read",
        arguments: { op: "session_status", args: { [badKey]: "super-secret-value" }, session_id: "sess-1" },
      });
      assert.equal(r.result?.isError, true);
      assert.match(r.result.content[0].text, /GATEWAY_MANAGED_SESSION/);
      assert.equal(h.dispatched.length, 0);
    }
  } finally {
    await h.close();
  }
});

// ============================================================================
// Suite 2: resultOrError() secret scrubbing & isError on { ok: false }
// ============================================================================

test("resultOrError scrubs sensitive keys and bare tokens while preserving non-secret booleans and protocol keys", async () => {
  const fakeOpenAi = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
  const fakeGh = "ghp_1234567890abcdefghijABCDEFGHIJ123456";
  const fakeGoogle = "AIzaSyD-ExampleFakeKeyValue1234567890abcd";
  const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  const payload = {
    ok: true,
    bridge: "ff-win-v3",
    result: {
      ok: true,
      session_id: "sess-abc-123",
      session_secret: "sec-live-value-99999",
      resume_token: "res-live-value-88888",
      custom_secret: "my-secret-value",
      cf_api_token: "cf-tok-xyz987",
      openai_api_key: "raw-key-12345",
      apiKey: "camel-key-12345",
      "X-FF3-Key": "bridge-header-key",
      authorization: "Bearer should-not-leak-999999",
      password: "hunter2password",
      // Non-secret booleans and numbers MUST be preserved
      resume_token_required: true,
      has_secret: false,
      secret_value_returned: false,
      request_key_required: true,
      altKey: false,
      max_tokens: 4096,
      // Safe non-secret protocol keys MUST be preserved
      request_key: "req-idempotent-42",
      dedupe_key: "dedupe-42",
      key: "owner_chrome_hidden_target:tab-7",
      session_auth: "gateway_managed",
      // Text containing bare tokens & inline/JSON secrets
      stdout:
        `Found openai=${fakeOpenAi} gh=${fakeGh} google=${fakeGoogle} jwt=${fakeJwt} ` +
        `session_secret=inlineSecret999 resume_token: inlineResume888 ` +
        `Authorization: Bearer headerSecretToken123456 ` +
        `{"access_token":"jsonNestedSecret777","resume_token_required":true,"request_key":"req-99"}`,
    },
  };

  const wrapped = await policy.resultOrError(async () => payload);
  assert.notEqual(wrapped.isError, true);
  const parsed = JSON.parse(wrapped.content[0].text);

  assert.equal(parsed.result.session_id, "sess-abc-123");
  assert.equal(parsed.result.session_secret, "<redacted>");
  assert.equal(parsed.result.resume_token, "<redacted>");
  assert.equal(parsed.result.custom_secret, "<redacted>");
  assert.equal(parsed.result.cf_api_token, "<redacted>");
  assert.equal(parsed.result.openai_api_key, "<redacted>");
  assert.equal(parsed.result.apiKey, "<redacted>");
  assert.equal(parsed.result["X-FF3-Key"], "<redacted>");
  assert.equal(parsed.result.authorization, "<redacted>");
  assert.equal(parsed.result.password, "<redacted>");

  // Non-secret booleans, numbers & safe protocol keys preserved intact
  assert.strictEqual(parsed.result.resume_token_required, true);
  assert.strictEqual(parsed.result.has_secret, false);
  assert.strictEqual(parsed.result.secret_value_returned, false);
  assert.strictEqual(parsed.result.request_key_required, true);
  assert.strictEqual(parsed.result.altKey, false);
  assert.strictEqual(parsed.result.max_tokens, 4096);
  assert.equal(parsed.result.request_key, "req-idempotent-42");
  assert.equal(parsed.result.dedupe_key, "dedupe-42");
  assert.equal(parsed.result.key, "owner_chrome_hidden_target:tab-7");
  assert.equal(parsed.result.session_auth, "gateway_managed");

  // Bare tokens and embedded secrets scrubbed from stdout
  const out = parsed.result.stdout;
  for (const leak of [
    fakeOpenAi,
    fakeGh,
    fakeGoogle,
    fakeJwt,
    "inlineSecret999",
    "inlineResume888",
    "headerSecretToken123456",
    "jsonNestedSecret777",
  ]) {
    assert.ok(!out.includes(leak), `secret leaked into stdout: ${leak}`);
  }
  assert.ok(out.includes('"resume_token_required":true'));
  assert.ok(out.includes('"request_key":"req-99"'));
});

test("resultOrError sets isError: true whenever Bridge/Hub/flight_poll returns ok: false and scrubs thrown errors", async () => {
  // 1. Direct top-level ok: false
  const direct = await policy.resultOrError(async () => ({
    ok: false,
    error_code: "PERMISSION_REQUIRED",
    session_secret: "must-be-scrubbed",
  }));
  assert.equal(direct.isError, true);
  const directParsed = JSON.parse(direct.content[0].text);
  assert.equal(directParsed.ok, false);
  assert.equal(directParsed.session_secret, "<redacted>");

  // 2. Nested prelogin-cf-agent envelope { ok: true, result: { ok: false } }
  const nested = await policy.resultOrError(async () => ({
    ok: true,
    bridge: "ff-win-v3",
    result: {
      schema: "ff-win-v3-result-v1",
      ok: false,
      error_code: "FILE_NOT_FOUND",
      message: "Missing file with token AIzaSyD-ExampleFakeKeyValue1234567890abcd",
    },
  }));
  assert.equal(nested.isError, true);
  assert.ok(!nested.content[0].text.includes("AIzaSyD-ExampleFakeKeyValue1234567890abcd"));

  // 3. Completed __flight_poll wrapping a failed Bridge result
  const flightFailed = await policy.resultOrError(async () => ({
    ok: true,
    bridge: "ff-win-v3",
    result: {
      schema: "ff-win-v3-flight-poll-v1",
      ok: true,
      status: "COMPLETED",
      result: { ok: false, error_code: "TARGET_STALE" },
    },
  }));
  assert.equal(flightFailed.isError, true);

  // 4. Thrown exception with embedded secret is scrubbed
  const thrown = await policy.resultOrError(async () => {
    throw new Error("RPC failed with session_secret=secretValue12345 and ghp_1234567890abcdefghijABCDEFGHIJ123456");
  });
  assert.equal(thrown.isError, true);
  assert.ok(!thrown.content[0].text.includes("secretValue12345"));
  assert.ok(!thrown.content[0].text.includes("ghp_1234567890"));

  // 5. Healthy response does NOT set isError
  const healthy = await policy.resultOrError(async () => ({
    ok: true,
    bridge: "ff-win-v3",
    result: { ok: true, value: 42 },
  }));
  assert.equal(healthy.isError, undefined);
});

// ============================================================================
// Suite 3: DeviceHub identify() timeout / consecutive misses & transport tests
// ============================================================================

function loadDeviceHubClass() {
  const source = fs.readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
  const start = source.indexOf("const IDENTIFY_TIMEOUT_MS");
  const end = source.indexOf("\nfunction hub(", start);
  const snippet =
    'const HOME_DEVICE = "<YOUR_WINDOWS_HOSTNAME>"; const WORKER_VERSION = "0.6.1"; type OAuthHelpers = any; type DurableObjectNamespace<T> = any; type KVNamespace = any;\n' +
    source.slice(start, end);
  const code = stripTypeScriptTypes(snippet)
    .replace("export class DeviceHub", "globalThis.DeviceHub = class DeviceHub");
  const logs = [];
  const scope = {
    crypto,
    TextDecoder,
    WebSocket: { OPEN: 1, CLOSING: 2, CLOSED: 3 },
    DurableObject: class {
      constructor(ctx) {
        this.ctx = ctx;
      }
    },
    console: {
      log(msg) {
        logs.push(msg);
      },
    },
    // Scale timers by 1/200 so 10000ms = 50ms, 5527ms = ~28ms, 20000ms = 100ms
    setTimeout: (fn, ms) => setTimeout(fn, Math.max(1, Math.round(ms / 200))),
    clearTimeout,
    Date,
    Map,
    Set,
  };
  vm.runInNewContext(code, scope);
  return { DeviceHub: scope.DeviceHub, logs };
}

let socketSeq = 0;
function makeMockSocket(
  host = "<YOUR_WINDOWS_HOSTNAME>",
  {
    time = ++socketSeq,
    state = 1,
    dead = false,
    pingDelay = 0,
    rpcDelay = 0,
    hangRpc = false,
    identity = host,
    dropPingsCount = 0,
  } = {},
) {
  let dropped = 0;
  return {
    readyState: state,
    meta: { connectedAt: time, connectionId: crypto.randomUUID(), device: host, healthMisses: 0 },
    sent: [],
    closed: [],
    deserializeAttachment() {
      return this.meta;
    },
    serializeAttachment(v) {
      this.meta = v;
    },
    close(code, reason) {
      this.closed.push({ code, reason });
      this.readyState = 3;
    },
    send(raw) {
      const req = JSON.parse(raw);
      this.sent.push(req);
      if (dead) return;
      if (req.type === "ping" && dropped < dropPingsCount) {
        dropped++;
        return;
      }
      if (req.type === "bridge_rpc" && hangRpc) return;
      const respond = () =>
        this.hub.webSocketMessage(
          this,
          JSON.stringify({ replyTo: req.id, ok: true, host: identity, result: { ok: true } }),
        );
      if (req.type === "ping" && pingDelay > 0) {
        setTimeout(respond, Math.max(1, Math.round(pingDelay / 200)));
      } else if (req.type === "bridge_rpc" && rpcDelay > 0) {
        setTimeout(respond, Math.max(1, Math.round(rpcDelay / 200)));
      } else {
        queueMicrotask(respond);
      }
    },
  };
}

function makeHub(DeviceHub, sockets) {
  const ctx = { getWebSockets: () => sockets, storage: {} };
  const h = new DeviceHub(ctx, {});
  for (const s of sockets) s.hub = h;
  return h;
}

test("identify tolerates SLOW_PONG 5527ms without miss or retirement", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { pingDelay: 5527 });
  const h = makeHub(DeviceHub, [s]);
  const status = await h.getStatus();
  assert.equal(status.online, true);
  assert.equal(status.connections, 1);
  assert.equal(status.transportVersion, WORKER_VERSION);
  assert.equal(s.readyState, 1);
  assert.equal(s.closed.length, 0);
  assert.equal(s.meta.healthMisses, 0);
});

test("single identify miss does NOT retire live socket or abort in-flight RPC; subsequent reply recovers", async () => {
  const { DeviceHub, logs } = loadDeviceHubClass();
  // Drop ONLY the first ping; hold bridge_rpc reply until explicitly released after miss #1
  let releaseRpc = null;
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { dropPingsCount: 1, hangRpc: true });
  const origSend = s.send.bind(s);
  s.send = function (raw) {
    const req = JSON.parse(raw);
    if (req.type === "bridge_rpc") {
      this.sent.push(req);
      releaseRpc = () =>
        this.hub.webSocketMessage(
          this,
          JSON.stringify({ replyTo: req.id, ok: true, host: "<YOUR_WINDOWS_HOSTNAME>", result: { ok: true } }),
        );
      return;
    }
    return origSend(raw);
  };
  const h = makeHub(DeviceHub, [s]);

  // Put an in-flight RPC on this socket before the health check miss
  s.meta.lastSeen = Date.now();
  const inFlight = h.bridgeRpc("read_file", { path: "test.txt" });

  // Wait a tick so bridge_rpc is registered in pending, then trigger fresh health check that misses once
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(typeof releaseRpc, "function", "in-flight RPC must have been sent");
  const statusAfterMiss1 = await h.getStatus();
  // Cached identity must NOT falsely claim online during a failed fresh probe
  assert.equal(statusAfterMiss1.online, false);
  // Socket MUST remain OPEN (miss 1 < threshold 2) so the in-flight RPC is NOT aborted!
  assert.equal(s.readyState, 1);
  assert.equal(s.closed.length, 0);
  assert.equal(s.meta.healthMisses, 1);
  assert.ok(logs.some((l) => l.includes("device_health_check_miss")));

  // Now in-flight RPC reply arrives cleanly and resets healthMisses to 0
  releaseRpc();
  const rpcResult = await inFlight;
  assert.equal(rpcResult.ok, true);
  assert.equal(s.meta.healthMisses, 0);

  // Next health check succeeds
  const statusRecovered = await h.getStatus();
  assert.equal(statusRecovered.online, true);
  assert.equal(s.readyState, 1);
});

test("two consecutive identify misses retire a genuinely dead socket", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { dead: true });
  const h = makeHub(DeviceHub, [s]);

  const first = await h.getStatus();
  assert.equal(first.online, false);
  assert.equal(s.readyState, 1, "should not retire on miss #1");
  assert.equal(s.meta.healthMisses, 1);

  const second = await h.getStatus();
  assert.equal(second.online, false);
  assert.equal(s.readyState, 3, "must retire on consecutive miss #2");
  assert.equal(s.meta.retiredReason, "DEVICE_HEALTH_CHECK_FAILED");
});

test("identity mismatch retires immediately on first probe", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { identity: "OTHER-PC" });
  const h = makeHub(DeviceHub, [s]);
  const status = await h.getStatus();
  assert.equal(status.online, false);
  assert.equal(s.readyState, 3);
  assert.equal(s.meta.retiredReason, "DEVICE_IDENTITY_INVALID");
});

test("dead newest socket does not supersede healthy predecessor on miss #1 and routes RPC to live predecessor", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const live = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>");
  const deadNew = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { dead: true });
  const h = makeHub(DeviceHub, [live, deadNew]);

  const res = await h.bridgeRpc("ping", {});
  assert.equal(res.ok, true);
  assert.equal(live.readyState, 1, "healthy older socket must remain open");
  assert.equal(live.sent.filter((r) => r.type === "bridge_rpc").length, 1);
  assert.equal(deadNew.sent.filter((r) => r.type === "bridge_rpc").length, 0);
});

test("single RPC timeout does not retire socket or reject concurrent RPCs", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { hangRpc: true });
  const h = makeHub(DeviceHub, [s]);
  await assert.rejects(h.bridgeRpc("write_file", { path: "p", content: "c" }), /OUTCOME_UNKNOWN/);
  assert.equal(s.readyState, 1);
  assert.equal(h.pending.size, 0);
});

test("target device selector never falls back to another computer and rejects malformed/conflicting selectors", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const other = makeMockSocket("OTHER-PC");
  const h = makeHub(DeviceHub, [other]);
  await assert.rejects(h.bridgeRpc("ping", {}), /DEVICE_NOT_CONNECTED/);
  assert.equal(other.sent.length, 0);
  assert.throws(
    () => h.bridgeRpc("ping", { __target_device: "OTHER" }, "THIRD"),
    /CONFLICTING_TARGET_DEVICE/,
  );
  assert.throws(
    () => h.bridgeRpc("ping", { __target_device: "bad target!" }),
    /INVALID_TARGET_DEVICE/,
  );
});

test("bridge_inspect and hub_read reject malformed or conflicting target devices before dispatch", async () => {
  const h = await withMcpHarness();
  try {
    h.dispatched.length = 0;
    const r1 = await h.rpc("tools/call", {
      name: "bridge_inspect",
      arguments: { op: "read_file", args: { __target_device: "bad device!" } },
    });
    assert.equal(r1.result?.isError, true);
    assert.match(r1.result.content[0].text, /INVALID_TARGET_DEVICE/);
    assert.equal(h.dispatched.length, 0);

    const r2 = await h.rpc("tools/call", {
      name: "hub_read",
      arguments: {
        op: "capabilities",
        args: { __target_device: "OTHER-PC" },
        target_device: "<YOUR_WINDOWS_HOSTNAME>",
      },
    });
    assert.equal(r2.result?.isError, true);
    assert.match(r2.result.content[0].text, /CONFLICTING_TARGET_DEVICE/);
    assert.equal(h.dispatched.length, 0);
  } finally {
    await h.close();
  }
});

test("end-to-end MCP tools/call propagates isError: true on ok: false and scrubs secrets", async () => {
  const h = await withMcpHarness({
    bridgeRpc: async () => ({
      ok: true,
      bridge: "ff-win-v3",
      result: {
        ok: false,
        error_code: "PERMISSION_REQUIRED",
        session_secret: "secret-from-bridge-999",
        resume_token_required: true,
        message: "Denied with token github_pat_1234567890abcdefghij1234567890",
      },
    }),
    getStatus: async () => {
      throw new Error("Status error sk-ant-api03-abcdef1234567890abcdef1234567890");
    },
  });
  try {
    const r = await h.rpc("tools/call", {
      name: "bridge_call",
      arguments: { op: "hub", args: { op: "session_status", session_id: "s1" } },
    });
    assert.equal(r.result?.isError, true);
    const parsed = JSON.parse(r.result.content[0].text);
    assert.equal(parsed.result.ok, false);
    assert.equal(parsed.result.session_secret, "<redacted>");
    assert.strictEqual(parsed.result.resume_token_required, true);
    assert.ok(!parsed.result.message.includes("github_pat_1234567890"));

    const st = await h.rpc("tools/call", { name: "device_status", arguments: {} });
    assert.equal(st.result?.isError, true);
    assert.ok(!st.result.content[0].text.includes("sk-ant-api03-"));
  } finally {
    await h.close();
  }
});

test("scrubSecrets handles circular refs, arrays, PEM blocks, AWS keys, and preserves booleans on sensitive-named keys", async () => {
  const obj = {
    ok: true,
    session_secret: true,
    resume_token: false,
    items: [
      {
        pem: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
        aws: "key=AKIAIOSFODNN7EXAMPLE123",
        ghs: "ghs_1234567890abcdefghijABCDEFGHIJ123456",
        nested_secret: "should-redact",
      },
    ],
  };
  obj.self = obj;
  const cleaned = policy.scrubSecrets(obj);
  assert.strictEqual(cleaned.session_secret, true);
  assert.strictEqual(cleaned.resume_token, false);
  assert.equal(cleaned.self, "[Circular]");
  assert.equal(cleaned.items[0].nested_secret, "<redacted>");
  assert.ok(!cleaned.items[0].pem.includes("MIIEpAIBAAKCAQEAtest"));
  assert.ok(!cleaned.items[0].aws.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!cleaned.items[0].ghs.includes("ghs_1234567890"));
});

test("concurrent identify probes deduplicate into one miss and closed/closing sockets never appear online", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  for (const state of [2, 3]) {
    const closed = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { state });
    const status = await makeHub(DeviceHub, [closed]).getStatus();
    assert.equal(status.online, false);
    assert.equal(status.connections, 0);
  }

  // Two concurrent getStatus() calls during one dead probe should share the in-flight identify() promise = 1 miss only
  const s = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>", { dead: true });
  const h = makeHub(DeviceHub, [s]);
  const [st1, st2] = await Promise.all([h.getStatus(), h.getStatus()]);
  assert.equal(st1.online, false);
  assert.equal(st2.online, false);
  assert.equal(s.meta.healthMisses, 1, "concurrent identify probes must coalesce into 1 miss");
  assert.equal(s.readyState, 1, "must still be open after 1 coalesced miss");

  // One more sequential miss reaches threshold 2 and retires
  const st3 = await h.getStatus();
  assert.equal(st3.online, false);
  assert.equal(s.readyState, 3, "must retire on 2nd consecutive miss");
  assert.equal(s.meta.retiredReason, "DEVICE_HEALTH_CHECK_FAILED");
});

test("duplicate cleanup preserves older socket with in-flight RPC until it drains", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const oldSock = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>");
  const newSock = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>");
  const h = makeHub(DeviceHub, [oldSock, newSock]);
  h.pending.set("inflight-1", {
    connectionKey: oldSock.meta.connectionId,
    started: Date.now(),
    resolve() {},
    reject() {
      throw new Error("must not reject in-flight RPC on older socket");
    },
  });
  await h.getStatus();
  assert.equal(oldSock.readyState, 1);
  h.pending.delete("inflight-1");
  await h.getStatus();
  assert.equal(oldSock.readyState, 3);
  assert.equal(oldSock.meta.retiredReason, "DEVICE_CONNECTION_SUPERSEDED");
  assert.equal(newSock.readyState, 1);
});

test("DeviceHub aliases ses-<32hex> to short handles h1/h2 and resolves them across DO restarts", async () => {
  const { DeviceHub } = loadDeviceHubClass();
  const realSes1 = "ses-846478b2e1c14e0c851e9cc8a93ab147";
  const realSes2 = "ses-0123456789abcdef0123456789abcdef";
  const backing = new Map();
  const storage = {
    async get(k) { return backing.get(k); },
    async put(k, v) { backing.set(k, v); },
    async delete(k) { backing.delete(k); },
  };

  function makeHubWithStorage(sock) {
    const h = new DeviceHub({ getWebSockets: () => [sock], storage }, {});
    sock.hub = h;
    return h;
  }

  const sock1 = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>");
  sock1.send = function (raw) {
    const req = JSON.parse(raw);
    this.sent.push(req);
    if (req.type === "ping") {
      queueMicrotask(() =>
        this.hub.webSocketMessage(this, JSON.stringify({ replyTo: req.id, ok: true, host: "<YOUR_WINDOWS_HOSTNAME>" })),
      );
      return;
    }
    if (req.type === "bridge_rpc" && req.op === "hub" && req.args.op === "session_open") {
      queueMicrotask(() =>
        this.hub.webSocketMessage(
          this,
          JSON.stringify({
            replyTo: req.id,
            ok: true,
            result: {
              ok: true,
              result: {
                session_id: realSes1,
                note: `opened ${realSes1} alongside ${realSes2}`,
              },
            },
          }),
        ),
      );
      return;
    }
    queueMicrotask(() =>
      this.hub.webSocketMessage(
        this,
        JSON.stringify({
          replyTo: req.id,
          ok: true,
          result: { ok: true, echoed_session_id: req.args.session_id },
        }),
      ),
    );
  };

  const h1 = makeHubWithStorage(sock1);
  const opened = await h1.bridgeRpc("hub", { op: "session_open", args: { agent_id: "a", task_id: "t" } });
  assert.equal(opened.result.result.session_id, "h1");
  assert.equal(opened.result.result.note, "opened h1 alongside h2");
  assert.ok(!JSON.stringify(opened).includes(realSes1));
  assert.ok(!JSON.stringify(opened).includes(realSes2));

  // Simulate DO hibernation/restart with fresh DeviceHub instance sharing the same storage
  const sock2 = makeMockSocket("<YOUR_WINDOWS_HOSTNAME>");
  sock2.send = sock1.send;
  const h2 = makeHubWithStorage(sock2);

  const used = await h2.bridgeRpc("hub", {
    op: "owner_chrome_hidden",
    session_id: "h1",
    args: { command: "open", url: "https://example.com" },
  });
  const rpcSent = sock2.sent.find((m) => m.type === "bridge_rpc");
  assert.equal(rpcSent.args.session_id, realSes1, "outbound hub RPC must receive real ses-<32hex>");
  assert.equal(used.result.echoed_session_id, "h1", "inbound response must stay aliased as h1");

  // Also test neutral `handle` key and fail-closed unknown handle
  const viaHandle = await h2.bridgeRpc("hub", { op: "session_status", handle: "h2" });
  assert.equal(viaHandle.result.echoed_session_id, "h2");
  await assert.rejects(
    () => h2.bridgeRpc("hub", { op: "session_status", session_id: "h999" }),
    /UNKNOWN_HUB_SESSION_HANDLE: h999/,
  );
});


test("FF_MCP_PROFILE=thin compacts capabilities to verified core ops + ff_sdk metadata while profile='full' preserves all ops", async () => {
  const pol = await import("../src/policy.ts");
  assert.equal(pol.resolveCapabilitiesProfile(undefined, "thin"), "thin");
  assert.equal(pol.resolveCapabilitiesProfile("full", "thin"), "full");
  assert.equal(pol.resolveCapabilitiesProfile(undefined, undefined), "full");

  for (const ghost of ["run_command", "poll_process", "kill_process"]) {
    assert.ok(!pol.THIN_CORE_OPS.includes(ghost), `nonexistent op ${ghost} must not be in THIN_CORE_OPS`);
  }

  const fakeFull = {
    ok: true,
    result: {
      schema: "ff-win-v3-result-v1",
      ok: true,
      result: {
        operations: [
          ...pol.THIN_CORE_OPS.map((op) => ({ op })),
          { op: "legacy_noise_op_1" },
          { op: "legacy_noise_op_2" },
        ],
      },
    },
  };

  const compacted = pol.applyThinCapabilitiesProfile(fakeFull, "thin");
  assert.equal(compacted.result.result.profile, "thin");
  assert.equal(compacted.result.result.total_operations_available, pol.THIN_CORE_OPS.length + 2);
  assert.equal(compacted.result.result.operations.length, pol.THIN_CORE_OPS.length);
  assert.equal(compacted.result.result.ff_sdk.version, "4.2.0");

  const untouched = pol.applyThinCapabilitiesProfile(fakeFull, "full");
  assert.equal(untouched.result.result.operations.length, pol.THIN_CORE_OPS.length + 2);
});


test("initialize returns serverInfo.icons with SVG and PNG", async () => {
  const server = createBridgeMcpServer(() => ({
    getStatus: async () => ({ online: true }),
    pingDevice: async () => ({ ok: true }),
    execTest: async () => ({ ok: true }),
    bridgeRpc: async () => ({ ok: true }),
  }));
  let reply = null;
  const transport = { async start() {}, async close() {}, async send(m) { reply = m; } };
  await server.connect(transport);
  transport.onmessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
  });
  await new Promise((r) => setTimeout(r, 50));
  const info = reply?.result?.serverInfo;
  assert.equal(info?.name, "Windows-Bridge");
  assert.equal(info?.title, "Windows Bridge");
  assert.ok(Array.isArray(info?.icons) && info.icons.length === 2);
  assert.equal(info.icons[0].mimeType, "image/svg+xml");
  assert.equal(info.icons[1].mimeType, "image/png");
  await server.close();
});

// ============================================================================
// Runner
// ============================================================================

  test("resultOrError extracts native MCP image, audio, and video without size or count caps", async () => {
    const bigB64 = "A".repeat(3_500_000); // > 2MB old cap
    const secretLikeB64 = "QUFBQUFBQUFBQUFBZ2hwX1RFU1RTRUNSRVRURVNUU0VDUkVUVEVTVFNFQ1JFVA==";
    const payload = {
      ok: true,
      token_leak: "ghp_123456789012345678901234567890123456",
      items: [
        { path: "K:\\img1.jpg", kind: "image", mime: "image/jpeg", base64: bigB64 },
        { image_base64: secretLikeB64, image_mime: "image/png" },
        { png_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=" },
        { kind: "image", mime_type: "image/webp", base64: "UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=" },
        { kind: "image", mime: "image/gif", base64: "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" },
        { path: "K:\\voice.ogg", kind: "audio", mime: "audio/ogg", base64: "T2dnUwACAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAA=" },
        { path: "K:\\clip.mp4", kind: "video", mime: "video/mp4", base64: "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDE=" },
      ],
    };
    const res = await policy.resultOrError(async () => payload);
    assert.equal(res.isError, undefined);
    // 1 text + 5 images + 1 audio + 1 video resource = 8 content blocks (no 4-item cap!)
    assert.equal(res.content.length, 8);
    assert.equal(res.content[0].type, "text");
    // Raw base64 must be stripped from text JSON, and secret in metadata must be scrubbed
    assert.ok(!res.content[0].text.includes(bigB64.slice(0, 200)));
    assert.ok(!res.content[0].text.includes("ghp_1234567890"));
    // Big image preserved intact
    assert.equal(res.content[1].type, "image");
    assert.equal(res.content[1].mimeType, "image/jpeg");
    assert.equal(res.content[1].data.length, 3_500_000);
    // Secret-like base64 NOT corrupted by scrubSecrets
    assert.equal(res.content[2].type, "image");
    assert.equal(res.content[2].data, secretLikeB64);
    // Audio extracted as native MCP audio
    assert.equal(res.content[6].type, "audio");
    assert.equal(res.content[6].mimeType, "audio/ogg");
    // Video extracted as native MCP embedded resource
    assert.equal(res.content[7].type, "resource");
    assert.equal(res.content[7].resource.mimeType, "video/mp4");
    assert.ok(res.content[7].resource.uri.startsWith("file:///"));
  });

test("bridge_inspect allows batch_inspect with read-only steps and index_search, and rejects mutators inside batch_inspect", async () => {
  const h = await withMcpHarness();
  try {
    const okIdx = await h.rpc("tools/call", {
      name: "bridge_inspect",
      arguments: { op: "index_search", args: { query: "IDENTIFY_CACHE_MS", limit: 5 } },
    });
    assert.notEqual(okIdx.result?.isError, true);
    assert.equal(h.dispatched.length, 1);
    assert.equal(h.dispatched[0].op, "index_search");

    h.dispatched.length = 0;
    const okBatch = await h.rpc("tools/call", {
      name: "bridge_inspect",
      arguments: {
        op: "batch_inspect",
        args: {
          parallel: true,
          calls: [
            { op: "ping", args: {} },
            { op: "index_search", args: { query: "ff_sdk" } },
          ],
        },
      },
    });
    assert.notEqual(okBatch.result?.isError, true);
    assert.equal(h.dispatched.length, 1);
    assert.equal(h.dispatched[0].op, "batch_inspect");

    // Mutating step inside batch_inspect MUST be rejected before dispatch
    h.dispatched.length = 0;
    const badMut = await h.rpc("tools/call", {
      name: "bridge_inspect",
      arguments: {
        op: "batch_inspect",
        args: {
          calls: [
            { op: "ping", args: {} },
            { op: "run_code", args: { language: "python", code: "print(1)" } },
          ],
        },
      },
    });
    assert.equal(badMut.result?.isError, true);
    assert.equal(h.dispatched.length, 0);

    // Nested batch_inspect MUST be rejected before dispatch
    h.dispatched.length = 0;
    const badNested = await h.rpc("tools/call", {
      name: "bridge_inspect",
      arguments: {
        op: "batch_inspect",
        args: { calls: [{ op: "batch_inspect", args: { calls: [{ op: "ping" }] } }] },
      },
    });
    assert.equal(badNested.result?.isError, true);
    assert.equal(h.dispatched.length, 0);
  } finally {
    await h.close();
  }
});

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn();
    console.log("PASS:", name);
  } catch (err) {
    failed++;
    console.error("FAIL:", name, "\n ", err);
  }
}
console.log(JSON.stringify({ total: tests.length, passed: tests.length - failed, failed }));
if (failed > 0) process.exit(1);

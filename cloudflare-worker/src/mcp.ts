import { McpServer } from "@modelcontextprotocol/server";
import { MCP_SERVER_ICONS, ORIGIN } from "./icon.ts";
import { z } from "zod";
import {
  BRIDGE_CALL_ANNOTATIONS,
  BRIDGE_INSPECT_OPS,
  HUB_READ_OPS,
  OWNER_CHROME_HIDDEN_READ_COMMANDS,
  READ_ONLY_ANNOTATIONS,
  resultOrError,
  validateBridgeInspectRequest,
  applyThinCapabilitiesProfile,
  resolveCapabilitiesProfile,
  validateHubReadRequest,
} from "./policy.ts";

export const WORKER_VERSION = "0.6.1";

export type BridgeGateway = {
  getStatus(): Promise<unknown>;
  pingDevice(message: string, device?: string): Promise<unknown>;
  execTest(action: string, device?: string): Promise<unknown>;
  bridgeRpc(op: string, args: Record<string, unknown>, device?: string): Promise<unknown>;
};

export function createBridgeMcpServer(getGateway: () => BridgeGateway, defaultProfile?: string): McpServer {
  const server = new McpServer({
    name: "Windows-Bridge",
    title: "Windows Bridge",
    version: WORKER_VERSION,
    websiteUrl: ORIGIN,
    icons: MCP_SERVER_ICONS,
  });

  server.registerTool(
    "device_status",
    {
      description: "Return FF Windows agent connection status.",
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async () => resultOrError(() => getGateway().getStatus()),
  );

  server.registerTool(
    "device_ping",
    {
      description: "Round-trip ping through Cloudflare to the Windows agent.",
      inputSchema: {
        message: z.string().optional(),
        target_device: z.string().optional(),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ message, target_device }) =>
      resultOrError(() => getGateway().pingDevice(message ?? "ping", target_device)),
  );

  server.registerTool(
    "device_exec_test",
    {
      description: "Run one safe diagnostic command on the Windows agent.",
      inputSchema: {
        action: z.enum(["hostname", "whoami", "node_version"]),
        target_device: z.string().optional(),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ action, target_device }) =>
      resultOrError(() => getGateway().execTest(action, target_device)),
  );

  server.registerTool(
    "bridge_capabilities",
    {
      description:
        "Return the live capabilities and operations exposed by the existing FF Windows Bridge v3 runtime. " +
        "Defaults to FF_MCP_PROFILE (thin = 10 core FreeHand v4 kernel ops + ff_sdk metadata). Pass profile='full' for all operations.",
      inputSchema: {
        profile: z.enum(["full", "thin"]).optional(),
        target_device: z.string().optional(),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ profile, target_device }) =>
      resultOrError(async () => {
        const effective = resolveCapabilitiesProfile(profile, defaultProfile);
        const args = effective === "thin" ? { profile: "thin" } : {};
        const raw = await getGateway().bridgeRpc("capabilities", args, target_device);
        return applyThinCapabilitiesProfile(raw, effective);
      }),
  );

  server.registerTool(
    "bridge_inspect",
    {
      description:
        "Run strictly read-only, idempotent FF Windows Bridge v3 inspection operations " +
        "(capabilities, device/release/desktop status, file/directory/code/index_search/process/session/audit reads, " +
        "parallel read-only batch_inspect (1..16 read-only calls, concurrency<=6), " +
        "and __flight_poll/__flight_list/__flight_stats). Prefer this tool for read-only Bridge queries. " +
        "Use hub_read for read-only Hub queries and bridge_call for mutating or other operations. " +
        "Defaults to <YOUR_WINDOWS_HOSTNAME>; target_device selects another computer explicitly.",
      inputSchema: {
        op: z.enum(BRIDGE_INSPECT_OPS),
        args: z.record(z.string(), z.unknown()).optional(),
        target_device: z.string().optional(),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ op, args, target_device }) =>
      resultOrError(async () => {
        const validated = validateBridgeInspectRequest(op, args, target_device);
        if (validated.op === "capabilities") {
          const requestedProfile =
            typeof validated.args.profile === "string" ? validated.args.profile : undefined;
          const effective = resolveCapabilitiesProfile(requestedProfile, defaultProfile);
          const capArgs =
            effective === "thin"
              ? { ...validated.args, profile: "thin" }
              : validated.args;
          const raw = await getGateway().bridgeRpc("capabilities", capArgs, validated.targetDevice);
          return applyThinCapabilitiesProfile(raw, effective);
        }
        return getGateway().bridgeRpc(validated.op, validated.args, validated.targetDevice);
      }),
  );

  server.registerTool(
    "hub_read",
    {
      description:
        "Run strictly read-only Universal Hub queries via Windows Bridge " +
        "(capabilities, hub_status, route_plan, site_read, session_status, session_heartbeat, " +
        "resource_list, permission_check, permission_describe, audit_read, request_status, " +
        "app_discover, app_windows, app_observe, app_find, and owner_chrome_hidden read commands " +
        `[${OWNER_CHROME_HIDDEN_READ_COMMANDS.join("/")}] only). ` +
        "Mutating Hub operations and commands are rejected before dispatch. " +
        "Hub sessions are gateway_managed: pass session_id only and NEVER pass session_secret or resume_token. " +
        "Defaults to <YOUR_WINDOWS_HOSTNAME>; target_device selects another computer explicitly.",
      inputSchema: {
        op: z.enum(HUB_READ_OPS),
        args: z.record(z.string(), z.unknown()).optional(),
        session_id: z.string().min(1).optional(),
        target_device: z.string().optional(),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ op, args, session_id, target_device }) =>
      resultOrError(async () => {
        const validated = validateHubReadRequest(op, args, session_id, target_device);
        return getGateway().bridgeRpc("hub", validated.hubPayload, validated.targetDevice);
      }),
  );

  server.registerTool(
    "bridge_call",
    {
      description:
        "Call FF Windows Bridge v3 operations (including state-changing ops, process/shell ops, repl_eval, batch, and Hub mutations) " +
        "on the named computer. Prefer bridge_inspect for read-only Bridge queries (or batch_inspect for parallel read-only bundles) and hub_read for read-only Hub queries. " +
        "repl_eval runs fast persistent Python in a Win32-Job-isolated warm worker pool (~15ms, args: code, session_id, timeout_seconds=30, reset). " +
        "run_code accepts args.timeout_seconds (default 90, max 300) and returns partial_stdout/partial_stderr on PROCESS_TIMEOUT. " +
        "batch runs 1..16 sequential steps (or parallel=true when all steps are read-only, concurrency<=6). " +
        "Async handover: long-running calls may return {async_handover: true, next_action: {op: '__flight_poll', args: {flight_id, wait_ms}}} " +
        "— poll with __flight_poll (via bridge_inspect or bridge_call) instead of replaying the original call. " +
        "Hub sessions (op='hub') are gateway_managed: call session_open {agent_id, task_id}, then pass session_id only " +
        "and NEVER pass session_secret or resume_token (use session_resume with session_id to rotate/recover). " +
        "Defaults to <YOUR_WINDOWS_HOSTNAME> (home); target_device selects another computer explicitly. No automatic switching.",
      inputSchema: {
        op: z.string().min(1),
        args: z.record(z.string(), z.unknown()).optional(),
        target_device: z.string().optional(),
      },
      annotations: BRIDGE_CALL_ANNOTATIONS,
    },
    async ({ op, args, target_device }) =>
      resultOrError(() => getGateway().bridgeRpc(op, args ?? {}, target_device)),
  );

  return server;
}

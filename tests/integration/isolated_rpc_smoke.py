"""REAL local Windows RPC smoke: fresh process, no user profiles or paid APIs.

Run with: python tests/integration/isolated_rpc_smoke.py
It starts ONLY its own loopback Bridge in a TemporaryDirectory and tears it down.
Never accesses a live user's Bridge, API keys or remote transport.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import urllib.error
import urllib.request

REPO=Path(__file__).resolve().parents[2]
SERVER=REPO/"runtime/bridge-v3/ff_win_v3_main.py"
TRACKED=REPO/"runtime/bridge-v3/cua_router.py"


def verify(check: bool,code: str):
    if not check:
        raise RuntimeError(code)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return int(sock.getsockname()[1])


def rpc(port: int,secret: str,op: str,args: dict,task: str) -> dict:
    body=json.dumps({
        "task_id":task,"target_device":platform.node(),"op":op,"args":args,
    },ensure_ascii=False).encode("utf-8")
    request=urllib.request.Request(
        f"http://127.0.0.1:{port}/rpc",
        data=body,method="POST",
        headers={"X-FF3-Key":secret,"Content-Type":"application/json"},
    )
    # Loopback only; never route an agent secret via environment HTTP proxies.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request,timeout=12) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def verify_rpc(port: int,secret: str,root: Path | None = None):
    checks=[]
    ping=rpc(port,secret,"ping",{},"ci-read-ping")
    verify(ping.get("ok") is True,"PING_FAILED")
    checks.append("ping")

    cap=rpc(port,secret,"capabilities",{},"ci-read-capabilities")
    verify(cap.get("ok") is True,"CAPABILITIES_FAILED")
    features=(cap.get("result") or {}).get("features") or {}
    verify((features.get("cli_first_policy") or {}).get("active") is True,
           "CLI_FIRST_GUARD_INACTIVE")
    checks.append("cli_first_guard")

    # Opt-in Skill pilot is present but disabled on a clean profile.
    pilot=rpc(port,secret,"trusted_skill_status",{},"ci-skill-pilot-status")
    verify(pilot.get("ok") is True, "TRUSTED_SKILL_STATUS_MISSING")
    pilot_info=pilot.get("result") or {}
    verify(pilot_info.get("enabled") is False
           and pilot_info.get("session_active") is False
           and pilot_info.get("chat_message_attested") is False,
           "TRUSTED_SKILL_DEFAULT_NOT_DENY")
    denied=rpc(port,secret,"trusted_skill_begin",{
        "agent_id":"chatgpt","task_id":"ci-readonly-pilot",
        "purpose":"inspect_claude_usage_readonly","hwnd":1234,
    },"ci-skill-pilot-denied")
    verify(denied.get("ok") is False
           and denied.get("error_code")=="TRUSTED_GUI_NOT_ENABLED",
           "TRUSTED_SKILL_UNAUTHORIZED_START")
    checks.append("temporary_trusted_skill_pilot_default_denied")

    discovery=rpc(port,secret,"agent_workflows",{},"ci-agent-workflow-bootstrap")
    verify(discovery.get("ok") is True,"AGENT_WORKFLOWS_READ_FAILED")
    flow=discovery.get("result") or {}
    verify(flow.get("schema")=="ff-windows-agent-workflows-v1",
           "AGENT_WORKFLOW_SCHEMA_INVALID")
    verify(flow.get("manifest_is_authorization") is False
           and flow.get("owner_chat_permission_attested") is False
           and flow.get("task_completed") is False,
           "AGENT_WORKFLOW_CLAIMED_UNVERIFIED_CAPABILITY")
    verify(features.get("agent_workflows_discovery") is True
           and (cap.get("result") or {}).get("agent_workflows")==flow,
           "AGENT_WORKFLOW_NOT_ADVERTISED_BY_CAPABILITIES")
    flow_steps = flow.get("flow") or []
    research = next((x for x in flow_steps
                     if x.get("step") == "research_missing_programmatic_interfaces"), None)
    visible = next((x for x in flow_steps
                    if x.get("step") == "request_explicit_chat_foreground_permission_if_needed"), None)
    verify(isinstance(research,dict)
           and research.get("actor") == "chatgpt_agent"
           and research.get("required_before_visible_input") is True
           and research.get("unavailable_web_is_route_exhaustion") is False
           and research.get("research_performed_by_bridge") is False,
           "MANIFEST_MISSING_REAL_EXTERNAL_RESEARCH_REQUIREMENT")
    verify(isinstance(visible,dict)
           and visible.get("required_even_if_owner_away") is True
           and visible.get("owner_confirmation_channel") == "same_chat_text"
           and visible.get("chat_text_alone_is_trusted_grant") is False
           and visible.get("visible_input_allowed_without_host_receipt") is False,
           "MANIFEST_MISSING_ALWAYS_ASK_SAME_CHAT_WITH_TRUSTED_BROKER")
    checks.append("mandatory_web_research_and_explicit_in_chat_foreground_gate")

    perm=features.get("owner_chat_permission") or {}
    verify(perm.get("enabled") is False and perm.get("quote_verified_by_bridge") is False,
           "CHAT_PERMISSION_NOT_DEFAULT_OFF")
    status=rpc(port,secret,"chat_permission_status",{},"ci-chat-permission")
    verify(status.get("ok") is True and (status.get("result") or {}).get("enabled") is False,
           "CHAT_PERMISSION_STATUS_FAILED")
    grant=rpc(port,secret,"set_desktop_mode",{
        "mode":"dedicated","agent_id":"ci-agent","task_id":"ci-chat-permission","targets":[],
        "owner_chat_permission":{"quote":"yes"}},"ci-chat-permission")
    verify(grant.get("ok") is False and "CHAT_PERMISSION_DISABLED" in json.dumps(grant),
           "CHAT_PERMISSION_ACCEPTED_WHILE_DISABLED")
    mode=rpc(port,secret,"desktop_mode_status",{},"ci-chat-permission")
    verify((mode.get("result") or {}).get("mode")=="coexist","DESKTOP_MODE_CHANGED_WITHOUT_GRANT")
    click=rpc(port,secret,"computer_use",{
        "command":"windows_mcp","tool":"Click","arguments":{"loc":[1,1]},
        "agent_id":"ci-agent","task_id":"ci-chat-permission","mode_generation":0},"ci-chat-permission")
    verify(click.get("ok") is False and "INTERACTIVE_FOREGROUND_DISABLED" in json.dumps(click),
           "WINDOWS_MCP_CLICK_WITHOUT_GRANT")
    report=rpc(port,secret,"scope_report",{"hours":1},"ci-chat-permission")
    verify((report.get("result") or {}).get("violations",{}).get("VISIBLE_INPUT_WITHOUT_PERMISSION",0)>=1,
           "SCOPE_REPORT_MISSING_REFUSED_ATTEMPT")
    checks.append("owner_chat_permission_default_off_and_refused_attempts_logged")

    unscoped=rpc(port,secret,"list_sessions",{},"ci-identity-hint")
    verify(unscoped.get("ok") is False and unscoped.get("error_code")=="AUTHORITY_IDENTITY_INVALID"
           and "agent_id and task_id" in json.dumps(unscoped),"IDENTITY_ERROR_HAS_NO_HINT")
    checks.append("missing_agent_task_ids_explained_by_hint")
    checks.append("new_chat_readonly_agent_workflow_bootstrap")

    chat_feature=features.get("chat_consent_challenge_protocol") or {}
    verify(chat_feature.get("requires_signed_receipt") is True
           and chat_feature.get("attested_host_issuer_connected") is False
           and chat_feature.get("owner_grant_from_chat_text") is False,
           "CHAT_CHALLENGE_FALSE_HOST_ATTESTATION")
    challenge=rpc(port,secret,"chat_consent_prepare",{
        "operation":"set_desktop_mode",
        "action":{"mode":"dedicated","targets":[],
                  "agent_id":"ci-chat-consent","task_id":"ci-consent-task"},
    },"ci-consent-prepare")
    verify(challenge.get("ok") is True,"CHAT_CHALLENGE_PREPARE_FAILED")
    info=challenge.get("result") or {}
    verify(info.get("schema")=="ff-chat-owner-consent-challenge-v1"
           and info.get("approved") is False and info.get("authorization_id") is None,
           "CHAT_CHALLENGE_FALSE_APPROVAL")
    state=rpc(port,secret,"chat_consent_status",
              {"challenge_id":info["challenge_id"]},"ci-consent-status")
    verify(state.get("ok") is True
           and (state.get("result") or {}).get("status")=="awaiting_attested_host_receipt",
           "CHAT_CHALLENGE_STATUS_FAILED")
    fake=rpc(port,secret,"chat_consent_commit",{
        "challenge_id":info["challenge_id"],"signed_approval":{"approved":True}
    },"ci-consent-forgery")
    verify(fake.get("ok") is False,"CHAT_CHALLENGE_FORGED_APPROVAL_ACCEPTED")
    checks.append("chat_consent_challenge_requires_independent_signed_host_receipt")

    task=rpc(port,secret,"computer_use",{
        "command":"task_preflight","app":"git",
        "task":"inspect the repository status without modifying files",
    },"ci-task-preflight")
    verify(task.get("ok") is True,"TASK_PREFLIGHT_FAILED")
    info=task.get("result") or {}
    verify(info.get("schema")=="ff-cua-task-preflight-v1","TASK_PREFLIGHT_SCHEMA")
    for field in ("action_executed","task_completed","model_called",
                  "foreground_used","billing_or_purchase_executed",
                  "owner_authorization_verified"):
        verify(info.get(field) is False,"TASK_PREFLIGHT_UNSAFE_"+field)
    decision = info.get("orchestration") or {}
    research_gate = decision.get("programmatic_research") or {}
    chat_gate = decision.get("visible_permission_flow") or {}
    verify(research_gate.get("required_before_visible_fallback") is True
           and research_gate.get("web_research_performed") is False
           and research_gate.get("unavailable_web_is_exhaustion") is False,
           "REAL_PREFLIGHT_FALSE_WEB_RESEARCH_EXHAUSTION")
    verify(chat_gate.get("explicit_chat_question_required") is True
           and chat_gate.get("required_even_when_owner_away") is True
           and chat_gate.get("host_attested_grant_received") is False
           and chat_gate.get("owner_confirmation_channel") == "same_chat_text",
           "REAL_PREFLIGHT_FALSE_CHAT_APPROVAL")
    verify(decision.get("schema") == "ff-task-orchestration-gate-v1",
           "TASK_ORCHESTRATION_GATE_MISSING")
    safety = decision.get("guards") or {}
    for field in ("execution_allowed", "foreground_input_allowed",
                  "paid_inference_allowed", "external_postcondition_verified",
                  "new_mutation_started"):
        verify(safety.get(field) is False, "TASK_ORCHESTRATION_UNSAFE_" + field)
    verify(decision.get("route_exhaustion_proven") is False
           and decision.get("visible_last_resort_eligible") is False
           and (decision.get("cost_policy") or {}).get("zero_new_spend") is True,
           "TASK_ORCHESTRATION_FALSE_CONSENT_OR_EXHAUSTION")
    checks.append("read_only_task_preflight")
    checks.append("task_aware_orchestration_guard")

    # New real RPC recovery surface: no UI/assistant launch, no model,
    # no arbitrary request data or authorization claims accepted.
    checkpoint=rpc(port,secret,"computer_use",{
        "command":"assistant_task_status",
        "agent_id":"ci-owned-task-agent",
        "task_id":"ci-never-created-task",
    },"ci-assistant-task-status")
    verify(checkpoint.get("ok") is True,"ASSISTANT_CHECKPOINT_STATUS_UNAVAILABLE")
    recorded=checkpoint.get("result") or {}
    verify(recorded.get("schema")=="ff-assistant-step-checkpoint-v1"
           and recorded.get("state")=="NOT_FOUND"
           and recorded.get("automatic_replay_allowed") is False
           and recorded.get("retry_safe") is False,
           "ASSISTANT_CHECKPOINT_STATUS_FALSE_REPLAY")
    forged=rpc(port,secret,"computer_use",{
        "command":"assistant_task_status",
        "agent_id":"ci-owned-task-agent",
        "task_id":"ci-never-created-task",
        "approved":True,
    },"ci-assistant-status-forged-grant")
    verify(forged.get("ok") is False
           and forged.get("error_code")=="ASSISTANT_CHECKPOINT_STATUS_SCOPE_INVALID",
           "ASSISTANT_CHECKPOINT_STATUS_SCOPE_BYPASS")
    checks.append("durable_assistant_task_readonly_recovery_status")

    # Optional subprocess probes run only known vendor --help/--version and
    # Cursor's redacted status. In a clean runner, no CLI is expected.
    for app in ("cursor","antigravity"):
        vendor=rpc(port,secret,"computer_use",{
            "command":"task_preflight","app":app,
            "task":"investigate CLI contract without AI inference",
            "verify_cli_contract":True,
            "include_auth_status":app=="cursor",
        },"ci-vendor-cli-contract-"+app)
        verify(vendor.get("ok") is True,"VENDOR_READONLY_PROBE_FAILED_"+app)
        parsed=(vendor.get("result") or {}).get("cli_contract")
        verify(isinstance(parsed,dict) and parsed.get("schema")=="ff-cli-contract-v1",
               "VENDOR_PROBE_SCHEMA_"+app)
        for claim in ("model_called","paid_api_invoked","task_completed",
                      "quota_and_pricing_verified","authenticated_task_execution_verified"):
            verify(parsed.get(claim) is False,"VENDOR_INCORRECT_CLAIM_"+claim)
        # No host pathname, account identity or token is ever returned.
        verify("@" not in json.dumps(parsed),"VENDOR_PROBE_ACCOUNT_LEAK")
        verify("AppData" not in json.dumps(parsed),"VENDOR_PROBE_PROFILE_LEAK")
    checks.append("vendor_cli_help_auth_no_inference")

    office=rpc(port,secret,"computer_use",{
        "command":"task_preflight","app":"Excel",
        "task":"Inspect a temporary workbook using native COM",
        "verify_office_com":True,
    },"ci-office-com-registry")
    verify(office.get("ok") is True,"OFFICE_REGISTRATION_PROBE_FAILED")
    registered=(office.get("result") or {}).get("office_com_registration")
    verify(isinstance(registered,dict) and
           registered.get("schema")=="ff-excel-com-discovery-v1",
           "OFFICE_REGISTRATION_PROBE_SCHEMA")
    for key in ("excel_process_started","user_workbook_accessed",
                "model_called","task_completed","task_support_proven"):
        verify(registered.get(key) is False,
               "OFFICE_REGISTRATION_INCORRECT_TASK_PROOF_"+key)
    checks.append("excel_com_registration_without_launch")

    unsafe=rpc(port,secret,"computer_use",{
        "command":"task_preflight","app":"cursor",
        "task":"read-only analysis","physical_input_allowed":True,
        "approved":True,
    },"ci-forbidden-foreground")
    verify(unsafe.get("ok") is False and
           unsafe.get("error_code")=="INTERACTIVE_FOREGROUND_DISABLED",
           "UNTRUSTED_FOREGROUND_CLAIM_NOT_REJECTED")
    checks.append("untrusted_foreground_denial")

    flash_denied=rpc(port,secret,"chrome_flash_autofill",{
        "agent_id":"ci-agent","task_id":"ci-chrome-flash","mode_generation":1,
        "target_hwnd":1234,"host":"login.example.test","click":[10,20],
    },"ci-chrome-flash")
    verify(flash_denied.get("ok") is False and flash_denied.get("error_code") in {
        "INTERACTIVE_FOREGROUND_DISABLED","CHROME_FLASH_DESKTOP_UNAVAILABLE",
    },"CHROME_FLASH_DID_NOT_FAIL_CLOSED")
    checks.append("chrome_flash_requires_interactive_desktop_and_exact_owner_grant")

    filename_sha=hashlib.sha256(TRACKED.read_bytes()).hexdigest()
    # Explicit agent/task identity is mandatory for normal process sessions.
    unscoped=rpc(port,secret,"start_process",{
        "command":"git status --porcelain=v1 --untracked-files=no",
        "cwd":str(REPO),"shell":"powershell.exe",
    },"ci-unscoped-process")
    verify(unscoped.get("ok") is False and
           unscoped.get("error_code")=="AUTHORITY_IDENTITY_INVALID",
           "UNSCOPED_PROCESS_WAS_NOT_REJECTED")
    checks.append("process_scope_denial")

    command="git status --porcelain=v1 --untracked-files=no"
    task_id="ci-git-status"
    started=rpc(port,secret,"start_process",{
        "command":command,"cwd":str(REPO),"shell":"powershell.exe",
        "wait_ms":500,"detached":False,
        "agent_id":"ci-readonly-agent","task_id":task_id,
    },"ci-scoped-git-start")
    verify(started.get("ok") is True,
           "SCOPED_READONLY_PROCESS_FAILED_"+str(started.get("error_code")))
    session_id=(started.get("result") or {}).get("session_id")
    verify(isinstance(session_id,str) and len(session_id)>3,"SESSION_ID_MISSING")
    exit_code=None
    for n in range(40):
        output=rpc(port,secret,"read_process_output",{
            "session_id":session_id,"max_chars":10000,
            "agent_id":"ci-readonly-agent","task_id":task_id,
        },"ci-git-read-"+str(n))
        verify(output.get("ok") is True,"SESSION_OUTPUT_UNAVAILABLE")
        exit_code=(output.get("result") or {}).get("exit_code")
        if exit_code is not None:break
        time.sleep(.2)
    verify(exit_code==0,"READONLY_GIT_FAILED_"+str(exit_code))
    independent=subprocess.run(
        ["git","-C",str(REPO),"status","--porcelain=v1","--untracked-files=no"],
        capture_output=True,text=True,timeout=10,check=True,
    )
    verify(independent.returncode==0,"INDEPENDENT_GIT_VERIFY_FAILED")
    verify(hashlib.sha256(TRACKED.read_bytes()).hexdigest()==filename_sha,
           "SOURCE_FILE_MODIFIED")
    checks.append("actual_git_cli_execution_independent_sha_verification")

    # Execute one safe scoped read-only command through the EXISTING
    # persistent durable_call machinery. Repeating the exact request must
    # return the same session id; a conflicting request key must be denied.
    durable={
        "request_key":"ci-owned-durable-git-001",
        "op":"start_process",
        "args":{
            "command":"git status --porcelain=v1 --untracked-files=no",
            "cwd":str(REPO),"shell":"powershell.exe","wait_ms":500,
            "agent_id":"ci-readonly-agent","task_id":"ci-durable-git",
        },
        "target_device":platform.node(),
        "agent_id":"ci-readonly-agent","task_id":"ci-durable-git",
    }
    first=rpc(port,secret,"durable_call",durable,"ci-durable-first")
    verify(first.get("ok") is True,"DURABLE_RPC_INITIAL_FAILED")
    first_result=first.get("result") or {}
    verify(first_result.get("state")=="completed" and first_result.get("cached") is False,
           "DURABLE_FIRST_NOT_COMPLETED")
    response=first_result.get("response") or {}
    verify(response.get("ok") is True,"DURABLE_DISPATCH_NOT_OK")
    first_session=(response.get("result") or {}).get("session_id")
    verify(isinstance(first_session,str) and len(first_session)>3,
           "DURABLE_PROCESS_SESSION_NOT_RECORDED")
    duplicate=rpc(port,secret,"durable_call",durable,"ci-durable-repeated")
    verify(duplicate.get("ok") is True,"DURABLE_REPEAT_CALL_FAILED")
    repeated=duplicate.get("result") or {}
    verify(repeated.get("state")=="completed" and repeated.get("cached") is True,
           "DURABLE_REPLAY_NOT_DEDUPLICATED")
    second_session=((repeated.get("response") or {}).get("result") or {}).get("session_id")
    verify(second_session==first_session,"DURABLE_RETRY_STARTED_ANOTHER_SESSION")
    status=rpc(port,secret,"request_status",{
        "request_key":durable["request_key"],
        "agent_id":"ci-readonly-agent","task_id":"ci-durable-git",
    },"ci-durable-status")
    verify(status.get("ok") is True and
           (status.get("result") or {}).get("state")=="completed",
           "DURABLE_PERSISTENT_STATUS_NOT_FOUND")
    recovery=rpc(port,secret,"task_recovery_plan",{
        "request_key":durable["request_key"],
    },"ci-read-only-recovery")
    verify(recovery.get("ok") is True,"RECOVERY_RPC_MISSING")
    advice=recovery.get("result") or {}
    verify(advice.get("schema")=="ff-task-recovery-decision-v1",
           "RECOVERY_CONTRACT_SCHEMA")
    verify(advice.get("journal_state")=="completed" and
           advice.get("automatic_retry_allowed") is False,
           "RECOVERY_REPLAY_MISCLASSIFIED")
    verify(advice.get("previous_effect_independently_verified") is False,
           "RECOVERY_FALSE_POSTCONDITION_PROOF")
    verify(advice.get("response_contents_returned") is False and
           "session_id" not in json.dumps(advice),
           "RECOVERY_RETURNED_RECORDED_PRIVATE_CONTENT")
    # Actual end-to-end programmatic task against the CI-owned checkout.
    # Nothing is modified; a separate Git CLI observation verifies the receipt.
    import shutil
    executable = shutil.which("git.exe")
    verify(bool(executable), "REAL_GIT_CLI_NOT_INSTALLED")
    preflight_git = rpc(port, secret, "computer_use", {
        "command": "task_preflight", "app": "Git",
        "task": "git.repository.status"}, "ci-git-task-preflight")
    verify(preflight_git.get("ok") is True, "GIT_TASK_PREFLIGHT_UNAVAILABLE")
    git_plan = preflight_git.get("result") or {}
    verify(git_plan.get("next_step") ==
           "run_explicit_git_status_task_execute_with_repo_path_and_check_receipt",
           "GIT_PROGRAMMATIC_ROUTE_NOT_SELECTED")
    verify(git_plan.get("action_executed") is False, "GIT_PREFLIGHT_DID_ACTION")
    git_args = {"command": "task_execute", "app": "Git",
                "task": "git.repository.status", "operation": "status.read",
                "agent_id": "ci-git-agent", "task_id": "ci-git-status",
                "action_args": {"repo_path": str(REPO)}}
    completed_git = rpc(port, secret, "computer_use", git_args, "ci-real-git-status")
    data_git = completed_git.get("result") or {}
    independent_git = subprocess.run(
        [executable, "--no-optional-locks", "-C", str(REPO),
         "status", "--porcelain=v1", "--untracked-files=normal"],
        capture_output=True, timeout=10)
    verify(independent_git.returncode == 0
           and completed_git.get("ok") is True
           and data_git.get("verified") is True
           and data_git.get("route") == "OFFICIAL_GIT_CLI"
           and data_git.get("status_lines") ==
           independent_git.stdout.decode("utf-8").splitlines(),
           "REAL_GIT_TASK_EXTERNAL_READBACK_FAILED")
    checks.append("git_preflight_to_real_task_execute_to_independent_cli_readback")
    checks.append("trusted_journal_recovery_plan_no_replay_no_response_leak")
    modified={
        **durable,
        "args":{**durable["args"],"command":"git rev-parse HEAD"},
    }
    conflict=rpc(port,secret,"durable_call",modified,"ci-durable-conflict")
    verify(conflict.get("ok") is False and
           conflict.get("error_code")=="REQUEST_KEY_CONFLICT",
           "DURABLE_CONFLICT_DID_NOT_FAIL_CLOSED")
    checks.append("durable_duplicate_dedupes_process_and_conflicting_key_fails_closed")
    if root is not None:
        # Harmless code labelled destructive exercises real isolated RPC permission gating.
        harmless={"agent_id":"ci-effect-agent","task_id":"ci-effect-task",
                  "language":"python","code":"print('CI_PROTECTED_EFFECT_OK')",
                  "consequences":{"kind":"destructive","purpose":"isolated smoke",
                                  "targets":["synthetic fixture"],"risk":"no actual change"}}
        denied=rpc(port,secret,"run_code",harmless,"ci-effect-denied")
        verify(denied.get("error_code")=="OWNER_APPROVAL_REQUIRED",
               "UNAPPROVED_PROTECTED_RPC_WAS_NOT_REJECTED")
        config=root/"state/chat-permission.json"
        config.parent.mkdir(parents=True,exist_ok=True)
        config.write_text(json.dumps({"schema":"ff-chat-permission-v1","enabled":True,
                                      "max_ttl_seconds":7200}),encoding="utf-8")
        exact=json.dumps({"op":"run_code","args":harmless},sort_keys=True,
                         separators=(",",":"),ensure_ascii=False,allow_nan=False)
        digest=hashlib.sha256(exact.encode()).hexdigest()
        synthetic={"quote":"CI synthetic test fixture, not an owner confirmation",
                   "operation":"run_code","request_digest":digest}
        changed=rpc(port,secret,"run_code",
                    {**harmless,"owner_chat_permission":{**synthetic,"request_digest":"0"*64}},
                    "ci-effect-tamper")
        verify(changed.get("error_code")=="CHAT_PERMISSION_EFFECT_SCOPE_MISMATCH",
               "TAMPERED_EFFECT_DIGEST_WAS_ACCEPTED")
        accepted=rpc(port,secret,"run_code",
                     {**harmless,"owner_chat_permission":synthetic},"ci-effect-test")
        verify(accepted.get("ok") is True and
               "CI_PROTECTED_EFFECT_OK" in ((accepted.get("result") or {}).get("stdout") or ""),
               "EXACT_CHAT_APPROVED_EFFECT_NOT_EXECUTED")
        audit=root/"state/chat-permission/effect-permission.jsonl"
        verify(audit.is_file() and "ci-effect-agent" in audit.read_text(encoding="utf-8"),
               "CHAT_EFFECT_JOURNAL_MISSING")
        checks.append("protected_rpc_chat_approval_exact_scope_isolated_execution")
    return checks


def verify_stopped(port: int, secret: str, root: Path):
    """Real RPC refusal only: never dispatch input or launch a visible app."""
    for index, (agent, task) in enumerate((("ci-stop-agent", "ci-stop-task"),
                                          ("ci-other-agent", "ci-other-task"))):
        grant = rpc(port, secret, "set_desktop_mode", {
            "mode": "dedicated", "agent_id": agent, "task_id": task, "targets": [],
            "owner_chat_permission": {"quote": "synthetic fixture cannot rearm Stop"},
        }, "ci-stop-quote-" + str(index))
        verify(grant.get("error_code") == "OWNER_STOPPED", "STOP_QUOTE_BYPASS")
    for index, action in enumerate((
        {"command": "windows_mcp", "tool": "Click", "arguments": {"loc": [1, 1]}},
        {"command": "launch_app", "app": "fixture-never-launch",
         "visible_launch_allowed": True},
    )):
        denied = rpc(port, secret, "computer_use", {
            **action, "agent_id": "ci-stop-agent", "task_id": "ci-stop-task",
            "mode_generation": 1,
        }, "ci-stop-physical-" + str(index))
        verify(denied.get("error_code") == "OWNER_STOPPED", "STOP_PHYSICAL_BYPASS")
    marker = root / "effect-must-not-execute.txt"
    denied = rpc(port, secret, "run_code", {
        "agent_id": "ci-stop-agent", "task_id": "ci-stop-task", "language": "python",
        "code": "from pathlib import Path; Path(" + repr(str(marker)) + ").write_text('unexpected')",
    }, "ci-stop-effect")
    verify(denied.get("error_code") == "OWNER_STOPPED" and not marker.exists(), "STOP_EFFECT_BYPASS")
    status = rpc(port, secret, "desktop_mode_status", {}, "ci-stop-status")
    verify((status.get("result") or {}).get("grants") == [], "STOP_OLD_GRANT_ACTIVE")
    verify((root / "state/chat-permission/stop.flag").is_file(), "STOP_MARKER_REMOVED")
    ping = rpc(port, secret, "ping", {}, "ci-stop-readonly")
    verify(ping.get("ok") is True, "STOP_READONLY_PING_FAILED")


def main() -> int:
    if os.name!="nt":
        print("Requires a Windows runner",file=sys.stderr)
        return 2
    verify(SERVER.is_file(),"SOURCE_SERVER_MISSING")
    with TemporaryDirectory(prefix="ff-p0-isolated-rpc-") as td:
        root=Path(td)/"agent"
        root.mkdir(parents=True)
        port=free_port()
        env={**os.environ,"FF_BRIDGE_ROOT":str(root)}
        process=subprocess.Popen(
            [sys.executable,str(SERVER),"serve","--host","127.0.0.1","--port",str(port)],
            cwd=str(REPO),env=env,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),
        )
        try:
            secret_file=root/"bridge-v3/secret"
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                verify(process.poll() is None,"ISOLATED_AGENT_EXITED")
                if secret_file.is_file():
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.2):
                            break
                    except OSError:
                        pass
                time.sleep(.1)
            else:
                raise RuntimeError("ISOLATED_AGENT_NOT_READY")
            secret=secret_file.read_text(encoding="ascii").strip()
            checks=verify_rpc(port,secret,root)
            # Local tempfile fixture emulates the notice's Stop file, without UI.
            before = rpc(port, secret, "set_desktop_mode", {
                "mode": "dedicated", "agent_id": "ci-stop-agent", "task_id": "ci-stop-task",
                "targets": [], "owner_chat_permission": {"quote": "synthetic pre-Stop fixture"},
            }, "ci-stop-pre-grant")
            verify(before.get("ok") is True, "PRE_STOP_CHAT_GRANT_FAILED")
            (root / "state/chat-permission/stop.flag").write_text("synthetic local owner Stop")
            verify_stopped(port, secret, root)
            checks.append("durable_stop_denies_quotes_other_agents_old_grants_physical_launch_and_effect")
            # Restart ONLY this disposable loopback Bridge; retain its fixture state.
            process.terminate()
            process.wait(timeout=6)
            process = subprocess.Popen(
                [sys.executable, str(SERVER), "serve", "--host", "127.0.0.1", "--port", str(port)],
                cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                verify(process.poll() is None, "ISOLATED_RESTART_EXITED")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("ISOLATED_RESTART_NOT_READY")
            verify_stopped(port, secret, root)
            checks.append("durable_stop_survives_isolated_process_restart")
            print(json.dumps({
                "isolated_agent":True,"all_passed":True,
                "checks":checks,"no_user_desktop":True,
                "no_paid_model_calls":True,
            },sort_keys=True))
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=6)
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # No host paths or secrets printed by the failure reporter.
        print("ISOLATED_RPC_SMOKE_FAILED:",str(exc).split(":")[0][:150],file=sys.stderr)
        raise SystemExit(1)

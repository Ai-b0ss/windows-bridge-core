import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

CREATE_NO_WINDOW = 0x08000000
# Strict zero-console policy: NEVER combine DETACHED_PROCESS with CREATE_NO_WINDOW
# (causes powershell.exe / cmd.exe children to exit silently with no output).
CREATE_NEW_PROCESS_GROUP = 0x00000200

LOCALAPPDATA = os.environ.get("LOCALAPPDATA", os.path.join(os.path.expanduser("~"), "AppData", "Local"))
PROGRAMDATA = os.environ.get("ProgramData", r"C:\ProgramData")
BRIDGE_ROOT = os.path.join(LOCALAPPDATA, "FF-Windows-Bridge")
LOG_PATH = os.environ.get("FF_SUPERVISOR_LOG_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "supervisor.log"))
STATE = {
    "started_at": datetime.now(timezone.utc).isoformat(),
    "pid": os.getpid(),
    "workers": {},
}
STATE_LOCK = threading.Lock()


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{ts} {msg}\n"
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 512 * 1024:
            old = LOG_PATH + ".old"
            if os.path.exists(old):
                os.remove(old)
            os.replace(LOG_PATH, old)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def set_worker_state(name: str, **kwargs) -> None:
    with STATE_LOCK:
        cur = STATE["workers"].setdefault(name, {"restarts": 0})
        cur.update(kwargs)
        cur["updated_at"] = datetime.now(timezone.utc).isoformat()


def acquire_singleton_mutex(name: str):
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(handle)
        return None
    return handle


def mutex_exists(name: str) -> bool:
    kernel32 = ctypes.windll.kernel32
    SYNCHRONIZE = 0x00100000
    h = kernel32.OpenMutexW(SYNCHRONIZE, False, name)
    if h:
        kernel32.CloseHandle(h)
        return True
    err = kernel32.GetLastError()
    return err == 5  # ACCESS_DENIED means it exists in another session/privilege


def tcp_port_listening(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def find_process_by_cmdline(exe_name: str, substring: str) -> list:
    try:
        cmd = [
            "powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
            f"Get-CimInstance Win32_Process -Filter \"Name='{exe_name}'\" -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.CommandLine -and $_.CommandLine.ToLower().Contains('{substring.lower()}') }} | "
            f"Select-Object -ExpandProperty ProcessId"
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=8, creationflags=CREATE_NO_WINDOW)
        return [int(x.strip()) for x in r.stdout.splitlines() if x.strip().isdigit()]
    except Exception:
        return []


def worker_keep_awake():
    kernel32 = ctypes.windll.kernel32
    ES_CONTINUOUS = 0x80000000
    ES_SYSTEM_REQUIRED = 0x00000001
    while True:
        try:
            kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
            set_worker_state("keep_awake", status="ok")
        except Exception as e:
            set_worker_state("keep_awake", status="error", error=str(e))
        time.sleep(45)


def cold_maint_lock_active(lock_path: str, max_ttl: int = 300) -> bool:
    if not os.path.isfile(lock_path):
        return False
    now = time.time()
    mtime = min(os.path.getmtime(lock_path), now + 60)
    expiry = mtime + max_ttl
    try:
        with open(lock_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read().strip()
        if raw.startswith("{"):
            doc = json.loads(raw)
            if "expires_epoch" in doc and doc["expires_epoch"] is not None:
                expiry = min(expiry, float(doc["expires_epoch"]))
            elif "created_epoch" in doc and "ttl_seconds" in doc:
                ttl = max(1.0, min(float(doc["ttl_seconds"]), float(max_ttl)))
                expiry = min(expiry, float(doc["created_epoch"]) + ttl)
    except Exception:
        pass
    return now < expiry


def worker_bridge_v3_keeper():
    bridge_dir = os.path.join(BRIDGE_ROOT, "bridge-v3")
    keeper_ps1 = os.path.join(bridge_dir, "ff_win_v3_keeper.ps1")
    deploy_lock = os.path.join(bridge_dir, ".cua-runtime-deploy-lock.json")
    maint_lock = os.path.join(bridge_dir, ".cua-cold-maintenance.lock")
    while True:
        try:
            if os.path.isfile(deploy_lock) or cold_maint_lock_active(maint_lock):
                set_worker_state("bridge_v3_keeper", status="paused_lock")
                time.sleep(3)
                continue
            running = (
                mutex_exists(r"Global\FF-Windows-Bridge-V3-Keeper")
                or mutex_exists(r"Local\FF-Windows-Bridge-V3-Keeper")
            )
            if running:
                set_worker_state("bridge_v3_keeper", status="ok")
            elif os.path.isfile(keeper_ps1):
                env = os.environ.copy()
                env["FF_ENABLE_COMMANDER_RELAY"] = "0"
                subprocess.Popen(
                    [
                        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "-NoLogo", "-NoProfile", "-WindowStyle", "Hidden",
                        "-ExecutionPolicy", "Bypass", "-File", keeper_ps1,
                    ],
                    env=env,
                    creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                    close_fds=True,
                )
                with STATE_LOCK:
                    STATE["workers"].setdefault("bridge_v3_keeper", {"restarts": 0})["restarts"] += 1
                set_worker_state("bridge_v3_keeper", status="restarted")
                log("bridge_v3_keeper: launched ff_win_v3_keeper.ps1")
        except Exception as e:
            set_worker_state("bridge_v3_keeper", status="error", error=str(e))
            log(f"bridge_v3_keeper error: {e}")
        time.sleep(20)


def worker_github_background():
    root = os.path.join(BRIDGE_ROOT, "github-transport")
    script = os.path.join(root, "ff_win_github_background_agent.py")
    py = os.path.join(BRIDGE_ROOT, "tools", "python-3.13.9-embed", "pythonw.exe")
    if not os.path.isfile(py):
        py = os.path.join(BRIDGE_ROOT, "tools", "python-3.13.9-embed", "python.exe")
    port = 39075
    while True:
        try:
            if tcp_port_listening(port):
                set_worker_state("github_background", status="ok", port=port)
            elif os.path.isfile(script) and os.path.isfile(py):
                env = os.environ.copy()
                env["FF_BRIDGE_ROOT"] = BRIDGE_ROOT
                subprocess.Popen(
                    [py, script, "--port", str(port)],
                    cwd=root,
                    env=env,
                    creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                    close_fds=True,
                )
                with STATE_LOCK:
                    STATE["workers"].setdefault("github_background", {"restarts": 0})["restarts"] += 1
                set_worker_state("github_background", status="restarted", port=port)
                log("github_background: started agent on 39075")
            else:
                set_worker_state("github_background", status="missing_files")
        except Exception as e:
            set_worker_state("github_background", status="error", error=str(e))
            log(f"github_background error: {e}")
        time.sleep(15)


def worker_github_transport():
    root = os.path.join(BRIDGE_ROOT, "github-transport")
    cfg_path = os.path.join(root, "github_transport_config.json")
    daemon = os.path.join(root, "ff_win_github_comment_daemon.py")
    proc = None
    while True:
        try:
            if proc is not None and proc.poll() is None:
                set_worker_state("github_transport", status="ok", pid=proc.pid)
                time.sleep(15)
                continue
            # Check if an already-running instance exists before spawning
            existing = find_process_by_cmdline("python.exe", "ff_win_github_comment_daemon.py") + \
                       find_process_by_cmdline("pythonw.exe", "ff_win_github_comment_daemon.py")
            if existing:
                set_worker_state("github_transport", status="ok", pid=existing[0])
                time.sleep(20)
                continue
            if not (os.path.isfile(cfg_path) and os.path.isfile(daemon)):
                set_worker_state("github_transport", status="missing_files")
                time.sleep(30)
                continue
            with open(cfg_path, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            gh = cfg.get("gh_path") or "gh.exe"
            r = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, timeout=8, creationflags=CREATE_NO_WINDOW)
            if not r.stdout.strip():
                set_worker_state("github_transport", status="no_gh_token")
                time.sleep(30)
                continue
            py = cfg.get("python_path") or os.path.join(BRIDGE_ROOT, "tools", "python-3.13.9-embed", "python.exe")
            pyw = py[:-10] + "pythonw.exe" if py.lower().endswith("python.exe") and os.path.isfile(py[:-10] + "pythonw.exe") else py
            env = os.environ.copy()
            env["FF_GH_HOME"] = root
            env["FF_BRIDGE_ROOT"] = BRIDGE_ROOT
            if cfg.get("gh_path"):
                env["PATH"] = os.path.dirname(cfg["gh_path"]) + ";" + env.get("PATH", "")
            for k in ["FF_GH_INBOX_ISSUE", "FF_TRANSPORT_TEST_MODE", "FF_TRANSPORT_FAULT_DIR", "FF_GH_API_HOST", "RUNNER_TRACKING_ID"]:
                env.pop(k, None)
            for k in [k for k in list(env.keys()) if k.startswith("ACTIONS_")]:
                env.pop(k, None)
            if cfg.get("results_branch"):
                env["FF_GH_RESULTS_BRANCH"] = str(cfg["results_branch"])
            proc = subprocess.Popen(
                [pyw, daemon],
                cwd=root,
                env=env,
                creationflags=CREATE_NO_WINDOW,
                close_fds=True,
            )
            with STATE_LOCK:
                STATE["workers"].setdefault("github_transport", {"restarts": 0})["restarts"] += 1
            set_worker_state("github_transport", status="restarted", pid=proc.pid)
            log(f"github_transport: started daemon pid={proc.pid}")
        except Exception as e:
            set_worker_state("github_transport", status="error", error=str(e))
            log(f"github_transport error: {e}")
        time.sleep(15)


def worker_interactive_runner():
    runner_dir = os.path.join(BRIDGE_ROOT, "runner")
    run_cmd = os.path.join(runner_dir, "run.cmd")
    while True:
        try:
            if not os.path.isfile(run_cmd):
                set_worker_state("interactive_runner", status="not_installed")
                time.sleep(60)
                continue
            pids = find_process_by_cmdline("Runner.Listener.exe", "ff-windows-bridge")
            if pids:
                set_worker_state("interactive_runner", status="ok", pid=pids[0])
            else:
                subprocess.Popen(
                    ["cmd.exe", "/d", "/c", f'"{run_cmd}"'],
                    cwd=runner_dir,
                    creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                    close_fds=True,
                )
                with STATE_LOCK:
                    STATE["workers"].setdefault("interactive_runner", {"restarts": 0})["restarts"] += 1
                set_worker_state("interactive_runner", status="restarted")
                log("interactive_runner: started Runner.Listener")
        except Exception as e:
            set_worker_state("interactive_runner", status="error", error=str(e))
            log(f"interactive_runner error: {e}")
        time.sleep(30)


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/health", "/status"):
            with STATE_LOCK:
                body = json.dumps(STATE, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


def main():
    mutex = acquire_singleton_mutex(r"Global\FF-Unified-Supervisor-v1")
    if not mutex:
        sys.exit(0)
    log(f"UnifiedSupervisor started pid={os.getpid()}")
    workers = [
        ("keep_awake", worker_keep_awake),
        ("bridge_v3_keeper", worker_bridge_v3_keeper),
        ("github_background", worker_github_background),
        ("github_transport", worker_github_transport),
        ("interactive_runner", worker_interactive_runner),
    ]
    for name, fn in workers:
        t = threading.Thread(target=fn, name=name, daemon=True)
        t.start()
    try:
        srv = HTTPServer(("127.0.0.1", 39099), HealthHandler)
        srv.serve_forever()
    except Exception as e:
        log(f"HTTP server failed: {e}")
        while True:
            time.sleep(60)


if __name__ == "__main__":
    main()

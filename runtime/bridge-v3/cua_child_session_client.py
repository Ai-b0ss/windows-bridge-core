"""HTTP client for the local Windows Child Session worker (Session 2, elevated DWM/UWP/UAC)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any


def worker_url() -> str:
    return os.environ.get("FF_CHILD_SESSION_WORKER_URL", "http://127.0.0.1:39096").rstrip("/")


def host_url() -> str:
    return os.environ.get("FF_CHILD_SESSION_HOST_URL", "http://127.0.0.1:39095").rstrip("/")


def _json_request(method: str, path: str, body: dict[str, Any] | None = None, *, timeout: float = 10.0) -> dict[str, Any]:
    url = worker_url() + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return json.loads(raw.decode("utf-8")) if raw else {"ok": True}


def health(timeout: float = 1.0) -> dict[str, Any]:
    try:
        info = _json_request("GET", "/health", timeout=timeout)
        return {
            "available": bool(info.get("ok")),
            "session_id": info.get("session_id"),
            "pid": info.get("pid"),
            "elevated": bool(info.get("elevated")),
            "width": info.get("width"),
            "height": info.get("height"),
            "worker_url": worker_url(),
        }
    except Exception as exc:
        return {"available": False, "error": str(exc), "worker_url": worker_url()}


def list_windows(timeout: float = 5.0) -> dict[str, Any]:
    return _json_request("GET", "/windows", timeout=timeout)


def launch(target: str, *, arguments: list[str] | None = None, wait_s: float = 1.5, timeout: float = 15.0) -> dict[str, Any]:
    before_hwnds = {w.get("hwnd") for w in list_windows(timeout=5.0).get("windows", []) if w.get("hwnd")}
    res = _json_request("POST", "/launch", {"target": target, "args": list(arguments or [])}, timeout=timeout)
    new_win = None
    deadline = time.monotonic() + max(0.2, min(float(wait_s), 15.0))
    while time.monotonic() < deadline:
        wins = list_windows(timeout=5.0).get("windows", [])
        for w in wins:
            if w.get("hwnd") and w["hwnd"] not in before_hwnds:
                new_win = w
                break
        if new_win is not None:
            break
        time.sleep(0.2)
    return {
        "ok": bool(res.get("ok", True)),
        "launched": res.get("launched", target),
        "mode": res.get("mode", "shell"),
        "pid": res.get("pid") or (new_win.get("pid") if new_win else None),
        "hwnd": new_win.get("hwnd") if new_win else None,
        "title": new_win.get("title") if new_win else None,
        "window": new_win,
    }


def capture(timeout: float = 10.0) -> dict[str, Any]:
    url = worker_url() + "/screenshot"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        png = resp.read()
        w = int(resp.headers.get("X-Width") or 0)
        h = int(resp.headers.get("X-Height") or 0)
    sha = hashlib.sha256(png).hexdigest()
    return {
        "ok": True,
        "mime_type": "image/png",
        "width": w,
        "height": h,
        "bytes": len(png),
        "sha256": sha,
        "png_base64": base64.b64encode(png).decode("ascii"),
        "control_route": "child_session",
    }


def send_input(action: str, **kwargs: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"action": action}
    for k in ("x", "y", "button", "double", "text", "vk", "key", "delta"):
        if k in kwargs and kwargs[k] is not None:
            payload[k] = kwargs[k]
    return _json_request("POST", "/input", payload, timeout=10.0)


def watch(
    *,
    prev_sha256: str | None = None,
    timeout_ms: int = 5000,
    poll_ms: int = 250,
) -> dict[str, Any]:
    start = time.monotonic()
    deadline = start + max(0.1, min(float(timeout_ms) / 1000.0, 30.0))
    step = max(0.05, min(float(poll_ms) / 1000.0, 2.0))
    baseline = prev_sha256
    last = capture()
    if baseline is None:
        baseline = last["sha256"]
    elif last["sha256"] != baseline:
        return {**last, "changed": True, "elapsed_ms": int((time.monotonic() - start) * 1000)}
    while time.monotonic() < deadline:
        time.sleep(step)
        last = capture()
        if last["sha256"] != baseline:
            return {**last, "changed": True, "elapsed_ms": int((time.monotonic() - start) * 1000)}
    return {**last, "changed": False, "elapsed_ms": int((time.monotonic() - start) * 1000)}


def close(*, pid: int | None = None, hwnd: int | None = None, timeout: float = 10.0) -> dict[str, Any]:
    return _json_request("POST", "/close", {"pid": pid, "hwnd": hwnd}, timeout=timeout)

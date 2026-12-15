"""HTTP client for the local Windows Child Session worker (:39096) and Realtime stream daemon (:39097)."""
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


def realtime_url() -> str:
    return os.environ.get("FF_REALTIME_URL", "http://127.0.0.1:39097").rstrip("/")


def _json_request_base(base_url: str, method: str, path: str, body: dict[str, Any] | None = None, *, timeout: float = 10.0) -> dict[str, Any]:
    url = base_url + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        return json.loads(raw.decode("utf-8")) if raw else {"ok": True}


def _json_request(method: str, path: str, body: dict[str, Any] | None = None, *, timeout: float = 10.0) -> dict[str, Any]:
    return _json_request_base(worker_url(), method, path, body, timeout=timeout)


def _realtime_request(method: str, path: str, body: dict[str, Any] | None = None, *, timeout: float = 10.0) -> dict[str, Any]:
    return _json_request_base(realtime_url(), method, path, body, timeout=timeout)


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


def realtime_health(timeout: float = 0.5) -> dict[str, Any]:
    try:
        info = _realtime_request("GET", "/health", timeout=timeout)
        stream = info.get("stream") or {}
        return {
            "available": bool(info.get("ok")),
            "version": info.get("version"),
            "pid": info.get("pid"),
            "running": bool(stream.get("running")),
            "idle_fps": stream.get("idle_fps"),
            "active_fps": stream.get("active_fps"),
            "frame_id": stream.get("frame_id"),
            "buffered_frames": stream.get("buffered_frames"),
            "ffmpeg_available": bool(stream.get("ffmpeg_available")),
            "realtime_url": realtime_url(),
        }
    except Exception as exc:
        return {"available": False, "error": str(exc), "realtime_url": realtime_url()}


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


def capture(
    timeout: float = 10.0,
    *,
    mode: str = "png",
    seconds: float = 3.0,
    since_frame_id: int | None = None,
    fps: int = 10,
    include_base64: bool = False,
) -> dict[str, Any]:
    m = (mode or "png").strip().lower()
    if m == "clip":
        res = _realtime_request(
            "POST",
            "/clip",
            {
                "seconds": float(seconds),
                "since_frame_id": since_frame_id,
                "fps": int(fps),
                "include_base64": bool(include_base64),
            },
            timeout=max(timeout, 15.0),
        )
        res["control_route"] = "child_session"
        res["capture_mode"] = "clip"
        return res

    if m in ("diff", "fast", "jpeg"):
        try:
            prefer_crop = "true" if m == "diff" else "false"
            res = _realtime_request(
                "GET",
                f"/frame/latest?include_image=true&prefer_crop={prefer_crop}",
                timeout=min(timeout, 3.0),
            )
            if res.get("ok"):
                res["control_route"] = "child_session"
                res["capture_mode"] = m
                res["mime_type"] = res.get("image_mime", "image/jpeg")
                return res
        except Exception:
            pass  # fall back to raw worker PNG capture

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
        "capture_mode": "png",
    }


def send_input(action: str, **kwargs: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"action": action}
    for k in ("x", "y", "button", "double", "text", "vk", "key", "delta"):
        if k in kwargs and kwargs[k] is not None:
            payload[k] = kwargs[k]
    return _json_request("POST", "/input", payload, timeout=10.0)


def send_batch(
    actions: list[dict[str, Any]],
    *,
    wait_change_ms: int = 350,
    record_clip: bool = True,
    clip_fps: int = 10,
    include_base64: bool = False,
    include_final_image: bool = True,
    timeout: float = 25.0,
) -> dict[str, Any]:
    res = _realtime_request(
        "POST",
        "/batch",
        {
            "actions": actions,
            "wait_change_ms": int(wait_change_ms),
            "record_clip": bool(record_clip),
            "clip_fps": int(clip_fps),
            "include_base64": bool(include_base64),
            "include_final_image": bool(include_final_image),
        },
        timeout=timeout,
    )
    res["control_route"] = "child_session"
    return res


def watch(
    *,
    prev_sha256: str | None = None,
    after_frame_id: int | None = None,
    timeout_ms: int = 5000,
    poll_ms: int = 250,
    mode: str = "auto",
) -> dict[str, Any]:
    m = (mode or "auto").strip().lower()
    if after_frame_id is not None or m in ("diff", "fast", "realtime"):
        try:
            body: dict[str, Any] = {
                "timeout_ms": int(timeout_ms),
                "include_image": True,
                "prefer_crop": m != "fast",
            }
            if after_frame_id is not None:
                body["after_frame_id"] = int(after_frame_id)
            res = _realtime_request("POST", "/wait-change", body, timeout=max(5.0, (timeout_ms / 1000.0) + 3.0))
            if res.get("ok"):
                res["control_route"] = "child_session"
                res["watch_mode"] = "realtime"
                return res
        except Exception:
            pass  # fall back to worker PNG poll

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

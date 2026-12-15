"""Own-window PrintWindow observation on an inactive agent desktop.

This route is not WGC and does not establish application/task success.
The caller must execute inside the owned hidden worker so its timeout/job
contains an application that fails to return from synchronous PrintWindow.
"""
import base64
import ctypes
from ctypes import wintypes as w
import hashlib
import struct
import zlib

MAX_PIXELS = 4_000_000
MAX_PNG_BYTES = 1_000_000

class HiddenCaptureError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)

def png_from_bgra(width, height, pixels):
    if type(width) is not int or type(height) is not int or min(width, height) <= 0 or width*height > MAX_PIXELS:
        raise HiddenCaptureError("HIDDEN_CAPTURE_SIZE_INVALID")
    if len(pixels) != width*height*4:
        raise HiddenCaptureError("HIDDEN_CAPTURE_PIXELS_INVALID")
    # GDI's reserved alpha byte is not opacity. Encode opaque RGB.
    rows = []
    for y in range(height):
        bgra = pixels[y*width*4:(y+1)*width*4]
        rgb = bytearray(width*3)
        rgb[0::3] = bgra[2::4]
        rgb[1::3] = bgra[1::4]
        rgb[2::3] = bgra[0::4]
        rows.append(b"\0"+rgb)
    def chunk(kind, data):
        return struct.pack(">I", len(data))+kind+data+struct.pack(">I", zlib.crc32(kind+data)&0xffffffff)
    png = (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR", struct.pack(">IIBBBBB", width,height,8,2,0,0,0))
           +chunk(b"IDAT", zlib.compress(b"".join(rows)))+chunk(b"IEND", b""))
    if len(png) > MAX_PNG_BYTES:
        raise HiddenCaptureError("HIDDEN_CAPTURE_REPLY_TOO_LARGE")
    return png

def _query_desktop_identity(identity, hwnd):
    try:
        return identity(hwnd)
    except TypeError:
        return identity()


def capture_owned_window(hwnd, owns, *, backend=None, identity=None):
    if type(hwnd) is not int or hwnd <= 0 or not owns(hwnd):
        raise HiddenCaptureError("HIDDEN_WINDOW_NOT_OWNED")
    if identity is None:
        from cua_desktop_identity import desktop_identity
        identity = desktop_identity
    desktop = _query_desktop_identity(identity, hwnd)
    if (not desktop["current"].startswith("FFBridge-Agent-")
            or desktop["current"] == desktop["input"]
            or desktop.get("target", desktop["current"]) != desktop["current"]):
        raise HiddenCaptureError("HIDDEN_DESKTOP_IDENTITY_INVALID")
    backend = backend if backend is not None else Win32PrintWindow()
    width, height, pixels = backend.capture(hwnd)
    # Never release pixels from a target that disappeared or changed ownership.
    if not owns(hwnd) or _query_desktop_identity(identity, hwnd) != desktop:
        raise HiddenCaptureError("HIDDEN_CAPTURE_TARGET_CHANGED")
    png = png_from_bgra(width, height, pixels)
    return {"engine":"PRINTWINDOW", "hwnd":hwnd, "frame_w":width, "frame_h":height,
            "image_mime":"image/png", "image_base64":base64.b64encode(png).decode("ascii"),
            "image_sha256":hashlib.sha256(png).hexdigest(),
            "private_desktop":desktop["current"], "physical_input_used":False,
            "owner_desktop_access_allowed":False, "verified":False,
            "verification_required":True, "wgc_used":False}

class Win32PrintWindow:
    def __init__(self):
        self.u=ctypes.WinDLL("user32",use_last_error=True)
        self.g=ctypes.WinDLL("gdi32",use_last_error=True)
        self.u.GetWindowRect.argtypes=[w.HWND,ctypes.POINTER(w.RECT)];self.u.GetWindowRect.restype=w.BOOL
        self.u.GetDC.argtypes=[w.HWND];self.u.GetDC.restype=w.HDC
        self.u.ReleaseDC.argtypes=[w.HWND,w.HDC];self.u.ReleaseDC.restype=ctypes.c_int
        self.u.PrintWindow.argtypes=[w.HWND,w.HDC,w.UINT];self.u.PrintWindow.restype=w.BOOL
        self.g.CreateCompatibleDC.argtypes=[w.HDC];self.g.CreateCompatibleDC.restype=w.HDC
        self.g.CreateCompatibleBitmap.argtypes=[w.HDC,ctypes.c_int,ctypes.c_int];self.g.CreateCompatibleBitmap.restype=w.HANDLE
        self.g.SelectObject.argtypes=[w.HDC,w.HANDLE];self.g.SelectObject.restype=w.HANDLE
        self.g.DeleteObject.argtypes=[w.HANDLE];self.g.DeleteObject.restype=w.BOOL
        self.g.DeleteDC.argtypes=[w.HDC];self.g.DeleteDC.restype=w.BOOL
        self.g.GetDIBits.argtypes=[w.HDC,w.HANDLE,w.UINT,w.UINT,w.LPVOID,w.LPVOID,w.UINT];self.g.GetDIBits.restype=ctypes.c_int

    def capture(self, hwnd):
        rect=w.RECT()
        if not self.u.GetWindowRect(hwnd,ctypes.byref(rect)):
            raise HiddenCaptureError("HIDDEN_CAPTURE_RECT_FAILED")
        width,height=rect.right-rect.left,rect.bottom-rect.top
        if min(width,height)<=0 or width*height>MAX_PIXELS:
            raise HiddenCaptureError("HIDDEN_CAPTURE_SIZE_INVALID")
        dc=memory=bitmap=previous=None
        selected=False
        try:
            dc=self.u.GetDC(hwnd)
            if not dc:raise HiddenCaptureError("HIDDEN_CAPTURE_DC_FAILED")
            memory=self.g.CreateCompatibleDC(dc)
            if not memory:raise HiddenCaptureError("HIDDEN_CAPTURE_MEMORY_DC_FAILED")
            bitmap=self.g.CreateCompatibleBitmap(dc,width,height)
            if not bitmap:raise HiddenCaptureError("HIDDEN_CAPTURE_BITMAP_FAILED")
            previous=self.g.SelectObject(memory,bitmap)
            if not previous or previous==ctypes.c_void_p(-1).value:
                raise HiddenCaptureError("HIDDEN_CAPTURE_SELECT_FAILED")
            selected=True
            if not self.u.PrintWindow(hwnd,memory,2) and not self.u.PrintWindow(hwnd,memory,0):
                raise HiddenCaptureError("HIDDEN_CAPTURE_RENDER_FAILED")
            self.g.SelectObject(memory,previous);selected=False
            info=ctypes.create_string_buffer(struct.pack("<IiiHHIIiiII",40,width,-height,1,32,0,width*height*4,0,0,0,0)+bytes(16))
            pixels=ctypes.create_string_buffer(width*height*4)
            if self.g.GetDIBits(memory,bitmap,0,height,pixels,info,0)!=height:
                raise HiddenCaptureError("HIDDEN_CAPTURE_READBACK_FAILED")
            after=w.RECT()
            if not self.u.GetWindowRect(hwnd,ctypes.byref(after)) or tuple((after.left,after.top,after.right,after.bottom))!=tuple((rect.left,rect.top,rect.right,rect.bottom)):
                raise HiddenCaptureError("HIDDEN_CAPTURE_TARGET_CHANGED")
            return width,height,pixels.raw
        finally:
            if selected:self.g.SelectObject(memory,previous)
            if bitmap:self.g.DeleteObject(bitmap)
            if memory:self.g.DeleteDC(memory)
            if dc:self.u.ReleaseDC(hwnd,dc)


def _diff_bgra_bbox(width, height, prev_pixels, curr_pixels, *, stride=4):
    """Fast block-sampled pixel diff returning (change_ratio, changed_bbox_or_None)."""
    if len(prev_pixels) != len(curr_pixels) or len(curr_pixels) != width * height * 4:
        return 1.0, [0, 0, width, height]
    if prev_pixels == curr_pixels:
        return 0.0, None
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    changed = 0
    sampled = 0
    row_bytes = width * 4
    for y in range(0, height, stride):
        base = y * row_bytes
        if prev_pixels[base:base + row_bytes] == curr_pixels[base:base + row_bytes]:
            sampled += (width + stride - 1) // stride
            continue
        for x in range(0, width, stride):
            sampled += 1
            off = base + x * 4
            if (prev_pixels[off] != curr_pixels[off]
                    or prev_pixels[off + 1] != curr_pixels[off + 1]
                    or prev_pixels[off + 2] != curr_pixels[off + 2]):
                changed += 1
                if x < min_x: min_x = x
                if y < min_y: min_y = y
                if x > max_x: max_x = x
                if y > max_y: max_y = y
    if changed == 0:
        return 0.0, None
    ratio = changed / max(1, sampled)
    return ratio, [min_x, min_y, min(width, max_x + stride), min(height, max_y + stride)]


def watch_owned_window(hwnd, owns, *, prev_sha256=None, timeout_ms=5000, poll_ms=100,
                       min_change_ratio=0.001, backend=None, identity=None):
    """Skydive-style local visual watcher: polls PrintWindow in a tight local loop and returns
    a new PNG + changed_bbox only when the window visually changes (or timeout_ms elapses)."""
    import time as _time
    if type(hwnd) is not int or hwnd <= 0 or not owns(hwnd):
        raise HiddenCaptureError("HIDDEN_WINDOW_NOT_OWNED")
    if type(timeout_ms) not in (int, float) or not 0 <= timeout_ms <= 30000:
        raise HiddenCaptureError("HIDDEN_WATCH_TIMEOUT_INVALID")
    if type(poll_ms) not in (int, float) or not 20 <= poll_ms <= 2000:
        raise HiddenCaptureError("HIDDEN_WATCH_POLL_INVALID")
    if identity is None:
        from cua_desktop_identity import desktop_identity
        identity = desktop_identity
    desktop = _query_desktop_identity(identity, hwnd)
    if (not desktop["current"].startswith("FFBridge-Agent-")
            or desktop["current"] == desktop["input"]
            or desktop.get("target", desktop["current"]) != desktop["current"]):
        raise HiddenCaptureError("HIDDEN_DESKTOP_IDENTITY_INVALID")
    backend = backend if backend is not None else Win32PrintWindow()
    start = _time.monotonic()
    deadline = start + (timeout_ms / 1000.0)
    w0, h0, pix0 = backend.capture(hwnd)
    frames = 1
    if prev_sha256 is not None:
        png0 = png_from_bgra(w0, h0, pix0)
        sha0 = hashlib.sha256(png0).hexdigest()
        if sha0 != prev_sha256:
            return {
                "engine": "PRINTWINDOW_WATCH", "hwnd": hwnd, "changed": True,
                "frame_w": w0, "frame_h": h0, "change_ratio": 1.0,
                "changed_bbox": [0, 0, w0, h0], "frames_checked": frames,
                "elapsed_ms": int((_time.monotonic() - start) * 1000),
                "image_mime": "image/png", "image_base64": base64.b64encode(png0).decode("ascii"),
                "image_sha256": sha0, "private_desktop": desktop["current"],
                "physical_input_used": False, "owner_desktop_access_allowed": False,
            }
    while _time.monotonic() < deadline:
        _time.sleep(poll_ms / 1000.0)
        if not owns(hwnd) or _query_desktop_identity(identity, hwnd) != desktop:
            raise HiddenCaptureError("HIDDEN_CAPTURE_TARGET_CHANGED")
        w1, h1, pix1 = backend.capture(hwnd)
        frames += 1
        ratio, bbox = _diff_bgra_bbox(w1, h1, pix0, pix1) if (w1 == w0 and h1 == h0) else (1.0, [0, 0, w1, h1])
        if ratio >= min_change_ratio:
            png1 = png_from_bgra(w1, h1, pix1)
            sha1 = hashlib.sha256(png1).hexdigest()
            return {
                "engine": "PRINTWINDOW_WATCH", "hwnd": hwnd, "changed": True,
                "frame_w": w1, "frame_h": h1, "change_ratio": round(ratio, 6),
                "changed_bbox": bbox, "frames_checked": frames,
                "elapsed_ms": int((_time.monotonic() - start) * 1000),
                "image_mime": "image/png", "image_base64": base64.b64encode(png1).decode("ascii"),
                "image_sha256": sha1, "private_desktop": desktop["current"],
                "physical_input_used": False, "owner_desktop_access_allowed": False,
            }
    png_final = png_from_bgra(w0, h0, pix0)
    return {
        "engine": "PRINTWINDOW_WATCH", "hwnd": hwnd, "changed": False,
        "frame_w": w0, "frame_h": h0, "change_ratio": 0.0, "changed_bbox": None,
        "frames_checked": frames, "elapsed_ms": int((_time.monotonic() - start) * 1000),
        "image_sha256": hashlib.sha256(png_final).hexdigest(),
        "private_desktop": desktop["current"],
        "physical_input_used": False, "owner_desktop_access_allowed": False,
    }

"""Unit test for owner_chrome_hidden screenshot Page.printToPDF -> PNG raster fallback."""
from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime" / "bridge-v3"))

import cua_owner_chrome_secondary as mod  # noqa: E402


def _make_sample_pdf() -> bytes:
    try:
        import fitz
        doc = fitz.open()
        page = doc.new_page(width=640, height=360)
        page.insert_text((40, 80), "Owner Chrome Hidden Screenshot OK")
        raw = doc.tobytes()
        doc.close()
        return raw
    except Exception:
        return b""


class TestOwnerChromePdfScreenshot(unittest.TestCase):
    def test_rasterize_pdf_to_png(self):
        pdf = _make_sample_pdf()
        if not pdf:
            self.skipTest("PyMuPDF (fitz) not installed in this environment")
        png = mod._rasterize_pdf_to_png(pdf, dpi=96)
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(png), 500)

    def test_rasterize_rejects_non_pdf(self):
        self.assertIsNone(mod._rasterize_pdf_to_png(b"not a pdf"))


if __name__ == "__main__":
    unittest.main()

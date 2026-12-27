#!/usr/bin/env python3
# YUME - Yume Universal Multiprotocol Engine
# Copyright (C) 2026 FixCraft Inc.
# Licensed under the GNU Affero General Public License v3.0 or later.
"""Check a built website's languages in a browser.

Usage: test_website_languages.py SITE_DIRECTORY, the output of `jekyll build`.
"""

import functools
import http.server
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

import yume_translations as translations

SITE = Path()
BASE = ""  # the base URL the site was built with, read from its own links
TAGS = [entry["tag"] for entry in translations.website_languages(translations.load_set("website"))]

# Runs in a frame's parent on the same origin, so it sees the page as built.
HARNESS = """<!doctype html><body><script>
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const open = async (path, languages, chosen) => {
  localStorage.clear();
  if (chosen) localStorage.setItem("yume-language", chosen);
  localStorage.setItem("test-languages", JSON.stringify(languages));
  const frame = document.body.appendChild(document.createElement("iframe"));
  frame.width = 1200;
  frame.src = path;
  await wait(500);
  return frame;
};
const report = (frame) => {
  const page = frame.contentDocument;
  return {path: frame.contentWindow.location.pathname, lang: page.documentElement.lang,
          theme: page.getElementById("theme-toggle").hidden, label: page.getElementById("theme-toggle").title};
};
(async () => {
  const cases = %s, results = [];
  for (const [path, languages, chosen] of cases) {
    const frame = await open(path, languages, chosen);
    results.push(report(frame));
    frame.remove();
  }
  const frame = await open("%s/", ["en"], null);
  const page = frame.contentDocument, picker = page.getElementById("language-picker");
  picker.open = true;
  page.dispatchEvent(new frame.contentWindow.KeyboardEvent("keydown", {key: "Escape"}));
  const escaped = !picker.open;
  picker.open = true;
  page.body.click();
  const outside = !picker.open;
  picker.querySelector('[data-language="ja"]').click();
  await wait(500);
  const picked = {...report(frame), stored: localStorage.getItem("yume-language")};
  document.body.textContent = "OBSERVED=" + JSON.stringify({results, escaped, outside, picked});
})();
</script></body>"""

# The browser's language list is fixed per process, so the pages read the
# case's list instead. It loads before the page's own scripts.
LANGUAGES = b"""<script>Object.defineProperty(navigator, "languages",
{get: () => JSON.parse(localStorage.getItem("test-languages"))});
window.fetch = () => Promise.reject(new TypeError("offline"));</script>"""


class Handler(http.server.SimpleHTTPRequestHandler):
    harness = ""

    def log_message(self, *_args):
        pass

    def handle(self):
        try:
            super().handle()
        except BrokenPipeError:
            pass  # The harness removed a frame that was still loading.

    def do_GET(self):
        if self.path == "/harness":
            path = Path()
        else:
            self.path = self.path.removeprefix(BASE)
            path = Path(self.translate_path(self.path))
        if self.path == "/harness":
            body = self.harness.encode()
        elif path.is_dir() and (path / "index.html").is_file():
            body = (path / "index.html").read_bytes().replace(b"<head>", b"<head>" + LANGUAGES, 1)
        else:
            return super().do_GET()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return None


def observe(cases):
    browser = shutil.which("google-chrome") or shutil.which("chromium")
    if not browser:
        raise RuntimeError("The website language test needs Chrome or Chromium")
    Handler.harness = HARNESS % (
        json.dumps([[BASE + path, languages, chosen] for path, languages, chosen in cases]), BASE)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=SITE))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="yume-website-languages-") as profile:
            run = subprocess.run([
                browser, "--headless", "--disable-background-networking", "--no-first-run",
                f"--user-data-dir={profile}", "--virtual-time-budget=60000", "--dump-dom",
                f"http://127.0.0.1:{server.server_address[1]}/harness",
            ], capture_output=True, text=True, check=True, timeout=60)
    finally:
        server.shutdown()
        server.server_close()
    found = re.search(r"OBSERVED=(\{.+\})</body>", run.stdout)
    if not found:
        raise RuntimeError("the browser did not report the page state")
    return json.loads(found[1])


class WebsiteLanguagesTest(unittest.TestCase):
    def test_every_page_exists_in_every_language_without_missing_text(self):
        for tag in TAGS:
            for route in translations.WEBSITE_PAGES:
                name = f"{'' if tag == 'en' else tag + '/'}{route}index.html"
                with self.subTest(page=name):
                    page = (SITE / name).read_text(encoding="utf-8")
                    self.assertIn(f'<html lang="{tag}">', page)
                    self.assertEqual(re.findall(r'data-language="([^"]+)"', page), TAGS)
                    self.assertEqual(re.findall(r'rel="alternate" hreflang="([^"]+)"', page), [*TAGS, "x-default"])
                    shown = re.sub(r"<script.*?</script>", "", page, flags=re.S)
                    self.assertNotRegex(shown, r"\{%|\{\{|%1|<(p|h[1-3]|title|summary)[^>]*>\s*</\1>")

    def test_language_choice(self):
        cases = [
            # A first visit to the home address follows the browser's list.
            (["/", ["ja-JP", "en"], None], "/ja/", "ja"),
            (["/", ["de-DE", "uk"], None], "/uk/", "uk"),
            (["/", ["en-GB", "ru"], None], "/", "en"),
            (["/", ["de"], None], "/", "en"),
            (["/", ["zh-CN"], None], "/zh-Hans/", "zh-Hans"),
            (["/", ["zh-TW", "en"], None], "/", "en"),
            # A remembered choice wins, and an unknown one is ignored.
            (["/", ["ru"], "en"], "/", "en"),
            (["/", ["en"], "ru"], "/ru/", "ru"),
            (["/", ["ru"], "xx"], "/ru/", "ru"),
            # Every other address keeps its language.
            (["/ja/", ["ru"], "uk"], "/ja/", "ja"),
            (["/hashes/", ["ru"], "ru"], "/hashes/", "en"),
        ]
        observed = observe([case for case, _, _ in cases])
        dark = {"en": "Switch to the dark theme"} | {
            tag: next(m for m in translations.load_set("website")["messages"] if m["id"] == "js.theme.dark")["translations"][tag]
            for tag in TAGS[1:]}
        for (case, path, lang), result in zip(cases, observed["results"], strict=True):
            with self.subTest(case=case):
                self.assertEqual((result["path"], result["lang"]), (BASE + path, lang))
                # The button is hidden until the page's script has run.
                self.assertEqual((result["theme"], result["label"]), (False, dark[lang]))
        self.assertTrue(observed["escaped"] and observed["outside"], "the language list does not close")
        self.assertEqual((observed["picked"]["path"], observed["picked"]["stored"]), (BASE + "/ja/", "ja"))


if __name__ == "__main__":
    if len(sys.argv) != 2 or not (Path(sys.argv[1]) / "index.html").is_file():
        raise SystemExit(__doc__)
    SITE = Path(sys.argv.pop(1)).resolve()
    BASE = re.search(r'href="([^"]*)/ja/"[^>]*data-language="ja"', (SITE / "index.html").read_text(encoding="utf-8"))[1]
    unittest.main()

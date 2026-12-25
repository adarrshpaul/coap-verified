"""Opens each page of the built website in Chrome, uses its controls, and takes the photo for link previews.

pip install playwright; node demo/build.mjs; python demo/tests/page.py [FOLDER FOR SCREENSHOTS]
"""

import csv
import functools
import http.server
import pathlib
import re
import sys
import threading
from urllib.parse import urljoin, urlparse

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).parents[2]
DIST = ROOT / "demo/dist"
FOLDER = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None
PAGES = ["", "spec/", "traces/", "benchmarks/", "security/"]
VIEWS = {
    "desktop-light": {"viewport": {"width": 1280, "height": 900}, "color_scheme": "light"},
    "desktop-dark": {"viewport": {"width": 1280, "height": 900}, "color_scheme": "dark"},
    "phone-light": {"viewport": {"width": 390, "height": 844}, "color_scheme": "light"},
    "phone-dark": {"viewport": {"width": 360, "height": 780}, "color_scheme": "dark"},
}
CSP = re.search(r"Content-Security-Policy: (.*)", (DIST / "_headers").read_text())[1]
problems = []


class Server(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def end_headers(self):
        # The same rule as in production, so a blocked script fails here.
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()


def check(ok, text):
    if not ok:
        problems.append(text)


def open_page(browser, path, **view):
    page = browser.new_page(**view)
    page.on("pageerror", lambda e: problems.append(f"/{path}: {e}"))
    page.on("console", lambda m: m.type == "error" and problems.append(f"/{path}: {m.text}"))
    page.goto(base + path)
    if view.get("java_script_enabled", True):
        page.wait_for_selector("html[data-ready]", timeout=15_000)
    return page


def looks(browser):
    for name, view in VIEWS.items():
        for path in PAGES:
            page = open_page(browser, path, **view)
            wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
            check(wide <= 0, f"/{path} {name}: {wide}px too wide")
            if FOLDER:
                page.screenshot(path=FOLDER / f"{name}-{path.strip('/') or 'home'}.png", full_page=True)
            page.close()


def links(browser):
    """Each link inside the website leads to a page and a place that exist."""
    ids = {}
    found = set()
    for path in PAGES:
        page = open_page(browser, path)
        ids[base + path] = set(page.eval_on_selector_all("[id]", "all => all.map(e => e.id)"))
        check(len(ids[base + path]) == page.locator("[id]").count(), f"/{path}: an ID exists two times")
        found |= {urljoin(base + path, h) for h in page.eval_on_selector_all("a", "all => all.map(a => a.getAttribute('href'))")}
        page.close()
    for link in sorted(found):
        url = urlparse(link)
        if link.startswith(base):
            place = link.split("#")[0].split("?")[0]
            check(place in ids, f"no page {link}")
            check(not url.fragment or url.fragment in ids.get(place, ()), f"no place {link}")
        elif re.match(r"https://github.com/adarrshpaul/coap-verified/blob/\w+/", link):
            check((ROOT / url.path.split("/", 5)[5]).exists(), f"no file {link}")


def without_scripts(browser):
    page = open_page(browser, "", java_script_enabled=False)
    text = page.inner_text("main")
    for want in ["Broken: number 0 accepted twice", "accepts number 0, unlocks", "The parser refuses this datagram", "None found"]:
        check(want in text, f"without scripts, the page does not say: {want}")
    check(page.locator("button:visible").count() == page.locator(".steps button:visible").count(), "a dead button is visible")
    page.close()


def replay(browser):
    page = open_page(browser, "")
    before = page.inner_text(".facts")
    check("B breaks at\nstep 19" in before, f"wrong facts: {before}")
    check("After step 19" in page.inner_text("#states"), "it does not start at the broken step")
    page.click("[data-jump=split]")
    check("After step 17" in page.inner_text("#states"), "the jump to the difference is wrong")
    page.click("[data-move='1']")
    check("bytes of step 18" in page.inner_text("#packet"), "no bytes for step 18")
    for _ in range(40):
        if page.is_disabled("[data-move='1']"):
            break
        page.click("[data-move='1']")
    check("After step 31" in page.inner_text("#states"), "the last step is wrong")
    page.fill("[name=seed]", "3")
    page.click(".settings button")
    check("Seed\n3" in page.inner_text(".facts") and "seed=3" in page.url, "the new seed has no effect")
    page.goto(base + "traces/?seed=5&loss=0&late=0#replay")
    page.wait_for_selector("html[data-ready]")
    check("Seed\n5\nNetwork\n0% lost, 0% late" in page.inner_text(".facts"), "the address does not set the run")
    page.goto(base + "?seed=<b>&loss=999")
    page.wait_for_selector("html[data-ready]")
    check(page.inner_text(".facts") == before, "a wrong address changes the run")
    page.close()


def inspector(browser):
    page = open_page(browser, "")
    with (ROOT / "vectors/coap-udp.csv").open() as file:
        for row in csv.DictReader(file):
            page.fill("#hex", row["hex"])
            refused = "The parser refuses" in page.inner_text("#report")
            check(refused == (row["result"] == "error"), f"inspector: {row}")
    for bad in ["zz", "4", "40 01 1", "<img src=x>", "ab" * 1501]:
        page.fill("#hex", bad)
        check(page.get_attribute("#hex", "aria-invalid") == "true", f"inspector takes {bad[:20]}")
    page.fill("#hex", "0x40,0x01,0x12:34")
    check("Valid" in page.inner_text("#report"), "it does not read other forms of hex")
    page.fill("#hex", "40011234b8" + b"<b>x</b>".hex())
    check("<b>x</b>" in page.inner_text("#report"), "a packet can put HTML into the page")
    page.close()


def card(browser):
    page = browser.new_page(viewport={"width": 1200, "height": 630})
    page.goto((ROOT / "demo/pkg/card.html").as_uri())
    check(page.evaluate("document.documentElement.scrollHeight") <= 630, "the card is too full")
    page.screenshot(path=DIST / "card.png")
    page.close()


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Server, directory=DIST))
base = f"http://127.0.0.1:{server.server_port}/"
threading.Thread(target=server.serve_forever, daemon=True).start()
with sync_playwright() as p:
    chrome = p.chromium.launch(channel="chrome")
    for test in (card, looks, links, without_scripts, replay, inspector):
        test(chrome)
    chrome.close()
server.shutdown()
if problems:
    sys.exit("\n".join(problems))
print("5 pages in 4 views, all links, the replay and 25 packets: correct")

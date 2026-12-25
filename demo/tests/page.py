"""Plays the three attacks on the built page in Chrome and checks both doors.

pip install playwright; node demo/build.mjs; python demo/tests/page.py [FOLDER FOR SCREENSHOTS]
"""

import asyncio
import pathlib
import sys

from playwright.async_api import async_playwright

PAGE = (pathlib.Path(__file__).parents[1] / "dist/index.html").as_uri()
FOLDER = sys.argv[1] if len(sys.argv) > 1 else None
# Attack: the end of the story, then the state and the counter of the door without and with encryption.
ATTACKS = {
    "replay": ("sequence number before", ["Open", "ran 3 commands"], ["Locked", "ran 2 commands, refused 1"]),
    "flip": ("breaks the seal", ["Open", "ran 1 command"], ["Locked", "ran 0 commands, refused 1"]),
    "lose": ("ran once", ["Open", "ran 1 command"], ["Open", "ran 1 command"]),
}


async def play(browser, name, attack, **context):
    """Returns the problems."""
    end, *want = ATTACKS[attack]
    page = await browser.new_page(**context)
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.on("console", lambda m: m.type == "error" and problems.append(m.text))
    await page.goto(PAGE)
    await page.click(f"[data-run={attack}]")
    try:
        await page.wait_for_function("end => document.getElementById('story').textContent.includes(end)", arg=end, timeout=30_000)
    except Exception:
        problems.append("stopped at: " + await page.inner_text("#story"))
    await page.wait_for_timeout(800)
    for lane, expected in zip(await page.query_selector_all(".lane"), want):
        got = [await (await lane.query_selector(c)).inner_text() for c in (".door", ".count")]
        if got != expected:
            problems.append(f"{got}, not {expected}")
    if await page.evaluate("document.documentElement.scrollWidth > innerWidth"):
        problems.append("the page scrolls sideways")
    if FOLDER:
        await page.screenshot(path=f"{FOLDER}/{name}-{attack}.png")
    await page.close()
    print("FAIL" if problems else "ok  ", name, attack, *problems)
    return problems


async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="chrome")
        sizes = {
            "desk": dict(viewport=dict(width=1280, height=900)),
            "phone": dict(viewport=dict(width=390, height=844), color_scheme="dark"),
            "calm": dict(viewport=dict(width=1280, height=900), reduced_motion="reduce"),
        }
        results = await asyncio.gather(*(play(browser, n, a, **c) for n, c in sizes.items() for a in ATTACKS))
        await browser.close()
    sys.exit(any(results))


asyncio.run(main())

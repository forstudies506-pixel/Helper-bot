"""Click through the app in Firefox, Safari's engine and Chrome: scan, results, real test, put and take out again.

    pip install playwright && playwright install --with-deps firefox webkit chromium
    python3 browsers.py PROGRAM
"""
import os, pathlib, subprocess, sys, tempfile, time

from playwright.sync_api import sync_playwright

sys.argv, program = ["app_smoke.py"], sys.argv[1]
source = (pathlib.Path(__file__).parent / "app_smoke.py").read_text()
samples = {}
exec("import json\n" + source[source.index("SHOP = {"):source.index("NOTES = {")], samples)
failed = False
with sync_playwright() as p:
    for name in os.environ.get("BROWSERS", "firefox,webkit,chromium").split(","):
        for size in ({"width": 1280, "height": 860}, {"width": 390, "height": 844}):
            top = pathlib.Path(tempfile.mkdtemp(prefix="helperbot-"))
            for f, t in samples["SHOP"].items():
                (top / "shop" / f).parent.mkdir(parents=True, exist_ok=True)
                (top / "shop" / f).write_text(t)
            env = dict(os.environ, HELPERBOT_HOME=str(top / "home"), HELPERBOT_NO_BROWSER="1")
            url = subprocess.run([program], env=env, capture_output=True, text=True, timeout=60).stdout.strip()
            browser = p[name].launch()
            page = browser.new_page(viewport=size)
            errors, seen = [], []
            page.on("pageerror", lambda e: errors.append(str(e)))
            try:
                page.goto(url)
                page.wait_for_timeout(1500)
                if page.locator("#intro button").count():
                    page.locator("#intro button").click()
                page.wait_for_selector("#intro", state="detached", timeout=20000)
                seen.append("opening")
                page.fill("#url", str(top / "shop"))
                page.click("#go")
                page.click(".pc-go", timeout=60000)
                page.click("#skip:not(.hidden)", timeout=60000)
                page.wait_for_selector("#result:not(.hidden)", timeout=60000)
                seen.append("results: " + page.locator("#verdict").inner_text())
                page.click("#try-go")
                page.wait_for_selector("#try-stop:not(.hidden)")
                page.wait_for_selector("#try-go:not(.hidden)", timeout=240000)
                page.wait_for_timeout(1500)
                seen.append("test: " + page.locator(".ba-work .ba-say").inner_text()[:40])
                page.click("#put")
                page.click("#get-note button", timeout=10000)
                page.wait_for_function("document.querySelector('#get-note').textContent.includes('back as it was')", timeout=10000)
                seen.append("put in and taken out")
                for view in ("projects", "settings"):
                    page.click(f".tabs [data-view={view}]")
                    page.wait_for_selector(f"#view-{view}:not([hidden])")
                over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                if over > 0:
                    errors.append(f"the page is {over} px too wide")
                page.click("#quit")
                page.wait_for_selector("#closed:not(.hidden)")
                seen.append("closed")
            except Exception as e:
                errors.append(str(e)[:400])
            print(f"::{'error' if errors else 'notice'}::{name} {size['width']}: {'; '.join(seen)} {' | '.join(errors)}".replace("\n", " "))
            failed = failed or bool(errors)
            browser.close()
            time.sleep(1)
sys.exit(1 if failed else 0)

"""Run from the project root. Uses a temporary database and loopback-only server."""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright


def run(url, folder):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome" if os.name=="nt" else None)
        page = browser.new_page(viewport={"width":1366,"height":850})
        errors=[]
        page.on("pageerror",lambda exc:errors.append(str(exc)))
        page.goto(url)
        page.fill("#password","novalsis-demo")
        page.click("#loginForm button")
        def nav(name):
            page.click(f'[data-nav="{name}"]')
        def action(name):
            page.locator(f'[data-act="{name}"]').first.click()
        nav("complaints")
        page.set_input_files("#upload",dict(name="test.csv",mimeType="text/csv",
                            buffer=b"id,text\nUI-1,bright-careers.test careerdesk@demo"))
        page.click("#importForm button")
        page.get_by_text("UI-1",exact=True).first.wait_for()
        nav("patrol")
        action("scan")
        page.wait_for_selector(".trace")
        action("rotate")
        page.get_by_text("Fixture revision 2").wait_for()
        action("scan")
        page.wait_for_selector(".event.changed")
        page.locator(".trace summary").first.click()
        nav("links")
        action("link")
        action("reject-link")
        page.get_by_text("Rejected",exact=True).first.wait_for()
        nav("monitor")
        action("ack")
        page.get_by_text("Acknowledged",exact=True).first.wait_for()
        nav("evidence")
        with page.expect_download() as download:
            action("bundle")
        bundle=Path(folder)/"evidence.zip"
        download.value.save_as(bundle)
        page.set_input_files("#verifyZip",str(bundle))
        page.set_input_files("#verifyKey",dict(name="trusted.pem",mimeType="text/plain",
                             buffer=page.request.get(url+"/api/public-key").body()))
        page.click("#verifyForm button")
        page.wait_for_selector("#verifyResult :text('PASS')")
        page.set_input_files("#verifyZip",dict(name="bad.zip",mimeType="application/zip",buffer=b"bad"))
        page.click("#verifyForm button")
        page.wait_for_selector("#verifyResult :text('FAIL')")
        for width in [1366,390]:
            page.set_viewport_size({"width":width,"height":850})
            for name in ("overview","complaints","patrol","links","monitor","settings","evidence"):
                nav(name)
                assert page.inner_text("#content").strip()
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"),(width,name)
        assert not errors,errors
        browser.close()
        print("PASS browser workflow and seven views at both widths")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        url=f"http://127.0.0.1:{port}"
        server=subprocess.Popen([sys.executable,"-m","uvicorn","backend.main:app","--port",str(port),
                                 "--log-level","warning"],env=dict(os.environ,NOVALSIS_DATA=d,NOVALSIS_HOSTED="0"))
        try:
            for _ in range(50):
                if server.poll() is not None:raise RuntimeError("Test server failed")
                try:
                    if httpx.get(url+"/api/health",trust_env=False).is_success:break
                except httpx.TransportError:time.sleep(.2)
            run(url,d)
        finally:
            server.terminate()
            server.wait()

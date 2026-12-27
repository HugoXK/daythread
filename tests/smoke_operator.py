"""Optional TLS operator smoke test. Run python -m tests.smoke_operator.

Uses a private temporary database, a loopback model fixture and disposable
credentials. Requires Playwright, Chromium, OpenSSL and Nginx, outside the
standard-library unit test suite.
"""

import os
import secrets
import socket
import subprocess
import tempfile
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from daythread import commitments, ledger, oauth, runtime, tasks
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer
from tests.test_models import _CapabilityServer


def main():
    from playwright.sync_api import sync_playwright

    nginx = os.environ.get("NGINX_BIN", "nginx")
    if not __debug__:
        raise RuntimeError("Run this test with assertions enabled")
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        home = Path(tmp)
        db = home / "test.db"
        c = connect(db)
        init_db(c)
        key = secrets.token_hex(32)
        password = secrets.token_urlsafe(23)
        os.environ["DAYTHREAD_UI_PROXY_KEY"] = key
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"https://127.0.0.1:{port}"
        os.environ["DAYTHREAD_UI_ORIGIN"] = base
        server = ApiServer(home, db, port=0).start()
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ],
            cwd=tmp,
            check=True,
            stderr=subprocess.DEVNULL,
        )
        (home / "auth").write_text(
            "operator:"
            + subprocess.check_output(
                ["openssl", "passwd", "-apr1", "-stdin"], input=password.encode()
            ).decode()
        )
        (home / "proxy-key").write_text(f'proxy_set_header X-Daythread-Proxy-Key "{key}";')
        site = (
            Path("deploy/nginx/daythread.conf")
            .read_text()
            .replace("listen 443", f"listen 127.0.0.1:{port}")
            .replace("daythread.example.com", "127.0.0.1")
            .replace("/etc/letsencrypt/live/127.0.0.1/fullchain.pem", tmp + "/cert.pem")
            .replace("/etc/letsencrypt/live/127.0.0.1/privkey.pem", tmp + "/key.pem")
            .replace("/etc/nginx/daythread.htpasswd", tmp + "/auth")
            .replace("/etc/nginx/daythread-proxy-key.conf", tmp + "/proxy-key")
            .replace(":8765", ":" + str(server.port))
        )
        conf = (
            "daemon off; pid nginx.pid; error_log stderr; events {} http { access_log off; client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fast; uwsgi_temp_path uwsgi; scgi_temp_path scgi;\n"
            + site
            + "}"
        )
        (home / "nginx.conf").write_text(conf)
        command = [nginx, "-p", tmp + "/", "-c", tmp + "/nginx.conf", "-e", "stderr"]
        subprocess.run(command + ["-t"], check=True)
        proxy = subprocess.Popen(command)
        try:
            browser = pw.chromium.launch(
                executable_path=os.environ.get("CHROMIUM_BIN", "/usr/bin/chromium")
            )
            anon = browser.new_context(ignore_https_errors=True)
            for path, expected in [
                ("/ui", 401),
                ("/ui-sw.js", 401),
                ("/v1/health", 404),
                ("/favicon.ico", 404),
            ]:
                response = anon.request.get(base + path)
                assert response.status == expected, (path, response.status)
            assert anon.request.post(base + "/ui/tasks").status == 401
            print("Anonymous UI + POST refused, API and unrelated paths isolated")
            context = browser.new_context(
                ignore_https_errors=True,
                http_credentials={"username": "operator", "password": password, "origin": base},
                viewport={"width": 390, "height": 844},
            )
            page = context.new_page()
            page.set_default_timeout(10000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(base + "/")
            page.wait_for_url(base + "/ui")
            page.goto(base + "/ui/facts")
            page.fill("input[name=predicate]", "城市")
            page.fill("input[name=value]", "杭州")
            page.click('button:text-is("Save fact")')
            page.wait_for_url("**/ui/facts/*")
            other = page.context.new_page()
            other.goto(page.url)
            for tab, new_value in [(page, "上海"), (other, "北京")]:
                tab.set_default_timeout(5000)
                tab.click('summary:text-is("Edit fact")')
                tab.fill("textarea[name=value]", new_value)
                tab.click('button:text-is("Save changes")')
            other.wait_for_selector("[role=alert]")
            assert "changed" in other.locator("[role=alert]").inner_text()
            other.close()
            page.reload()
            assert page.locator(".fact-value").inner_text() == "上海"
            print("Persisted Chinese fact and refused stale tab")
            def choose_runtime(kind):
                page.goto(base + "/ui/ask")
                page.click('a[href="/ui/ask/setup"]')
                page.select_option("select[name=kind]", kind)
                page.click('button:text-is("Check connection")')
                page.wait_for_selector("select[name=model]")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.click('button:text-is("Use this model")')
                page.wait_for_url("**/ui/ask")
                assert "local." + kind in page.inner_text("body")

            if os.environ.get("SMOKE_LLAMA_PORT"):
                port = int(os.environ["SMOKE_LLAMA_PORT"])
                set_setting(c, "model.local.base_url", f"http://127.0.0.1:{port}")
                set_setting(c, "model.local.timeout_seconds", "45")
                set_setting(c, "model.max_tokens", "64")
                page.set_default_timeout(50000)
                choose_runtime("llamacpp")
                page.fill("textarea[name=prompt]", "What is 17 + 25? Reply with just the number.")
                page.click('button:text-is("Send question")')
                page.wait_for_selector("#answer")
                answer = page.locator(".ask-text").inner_text().strip()
                assert "42" in answer and "17 + 25" not in answer
                print("Real llama.cpp inference returned 42")
                page.click('a[href="/ui/ask/setup"]')
                page.click('button:text-is("Switch to echo test")')
                page.wait_for_url("**/ui/ask")
                assert "local.echo" in page.inner_text("body")
                page.set_default_timeout(10000)
            with _CapabilityServer() as provider:
                set_setting(c, "model.local.base_url", provider.url)
                choose_runtime("ollama")
                page.fill("textarea[name=prompt]", "你好")
                page.click('button:text-is("Send question")')
                page.wait_for_selector("#answer")
                assert page.locator(".ask-text").inner_text() == "hi there"
                assert page.evaluate("document.documentElement.scrollWidth") <= 390
                (payload,) = provider.httpd.chat_bodies
                assert payload["messages"] == [{"role": "user", "content": "你好"}]
                page.fill("textarea[name=prompt]", "请继续")
                page.click('button:text-is("Send question")')
                page.wait_for_selector("text=Earlier messages (2)")
                assert provider.httpd.chat_bodies[-1]["messages"] == [
                    {"role": "user", "content": "你好"},
                    {"role": "assistant", "content": "hi there"},
                    {"role": "user", "content": "请继续"},
                ]
                page.click('button:text-is("Clear conversation")')
                page.wait_for_selector("#answer", state="detached")
                page.fill("textarea[name=prompt]", "请列出清单")
                page.click('button:text-is("Send question")')
                page.wait_for_selector("#answer")
                assert provider.httpd.chat_bodies[-1]["messages"] == [
                    {"role": "user", "content": "请列出清单"},
                ]
                page.click("#task-plan summary")
                assert page.input_value("[name=titles]") == "hi there"
                page.fill("[name=titles]", "仅供审核")
                page.click('button:text("Review plan")')
                page.wait_for_url("**/ui/approvals#review-*")
                assert not tasks.list_tasks(c)
                page.keyboard.press("r")
                page.wait_for_selector("[data-decision=reject]")
                assert not tasks.list_tasks(c)
                print("Ask context, clear and reviewed draft verified through loopback HTTP")
            page.goto(base + "/ui")
            page.click('a.panel-link[href="/ui/calendar"]')
            page.fill('form[method="post"] input[name=day]', "2031-05-06")
            page.fill("input[name=title]", "发布评审")
            page.fill("input[name=start]", "14:00")
            page.fill("input[name=end]", "15:00")
            page.click('button:text-is("Review event")')
            page.wait_for_url("**/ui/approvals#review-*")
            assert not c.execute("SELECT id FROM calendar_events").fetchone()
            page.keyboard.press("a")
            page.click('a:text-is("View calendar day")')
            page.wait_for_url("**/ui/calendar?day=2031-05-06")
            page.wait_for_selector(".agenda-title:text-is('发布评审')")
            assert "14:00" in page.inner_text(".agenda")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print("Calendar event approved, persisted and reopened")
            page.click(".event-actions summary")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.fill(".event-actions input[name=title]", "延期评审")
            page.fill(".event-actions input[name=day]", "2031-05-07")
            page.click('button:text-is("Review changes")')
            page.wait_for_url("**/ui/approvals#review-*")
            page.keyboard.press("a")
            page.click('a:text-is("View calendar day")')
            page.wait_for_url("**/ui/calendar?day=2031-05-07")
            page.wait_for_selector(".agenda-title:text-is('延期评审')")
            page.click(".event-actions summary")
            page.click('button:text-is("Review cancellation")')
            page.wait_for_url("**/ui/approvals#review-*")
            assert c.execute("SELECT title FROM calendar_events").fetchone()[0] == "延期评审"
            page.keyboard.press("a")
            page.click('a:text-is("View calendar day")')
            page.wait_for_selector("text=No events starting this day.")
            assert not c.execute("SELECT id FROM calendar_events").fetchone()
            print("Event renamed, rescheduled and cancelled after review")
            page.goto(base + "/ui/commitments")
            page.fill("input[name=description]", "准备演示")
            page.fill("[name=due]", "2099-02-10")
            page.click('button:text-is("Propose")')
            page.click('button:text-is("Confirm")')
            page.click('button:text-is("Complete")')
            page.wait_for_selector("text=Completed")
            assert commitments.list_commitments(c)[0]["status"] == "done"
            print("Commitment proposed, confirmed, completed")
            for title in ("拒绝测试", "写测试\n检查结果"):
                page.goto(base + "/ui/tasks")
                page.click("#task-plan summary")
                page.fill("[name=titles]", title)
                page.click('button:text("Review plan")')
                page.wait_for_url("**/ui/approvals#review-*")
                assert page.locator("li.sel").get_attribute("id") == page.url.split("#")[1]
            page.keyboard.press("a")
            page.wait_for_selector("[data-decision=approve]")
            page.click('a:text("View outcome")')
            page.wait_for_url("**/ui/runs/*")
            page.goto(base + "/ui/approvals")
            page.keyboard.press("r")
            page.wait_for_selector("[data-decision=reject]")
            assert sorted(t["title"] for t in tasks.list_tasks(c)) == sorted(["写测试", "检查结果"])
            for run in runtime.list_runs(c):
                assert ledger.verify_run(c, run["id"])[0]
            # Simulate only the provider. The proxy, redirect, cookie, PKCE,
            # callback handler and encrypted grant storage all run normally.
            set_setting(c, "oauth.google.client_id", "smoke-client")
            page.goto(base + "/ui/connections")
            card = page.locator('[data-connector="google.calendar"]')
            callback = base + "/ui/oauth/callback/google.calendar"
            assert callback in card.inner_text()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

            def consent(route):
                params = parse_qs(urlparse(route.request.url).query)
                assert params["redirect_uri"] == [callback]
                assert params["code_challenge_method"] == ["S256"]
                link = callback + "?code=sample-grant&amp;state=" + params["state"][0]
                route.fulfill(content_type="text/html", body=f'<a href="{link}">Grant</a>')

            page.route("https://accounts.google.com/**", consent)
            with mock.patch("daythread.oauth.net.fetch", return_value=b'{"access_token":"sample-access"}') as exchange:
                card.locator('button:text-is("Authorize in browser")').click()
                page.click('a:text-is("Continue to provider")')
                page.click('a:text-is("Grant")')
                page.wait_for_url(base + "/ui/connections")
                page.wait_for_selector("text=Choose Sync now to import items")
                exchange.assert_called_once()
            assert oauth.TokenStore(c, home).load("google.calendar")["access_token"] == "sample-access"
            assert "sample-access" not in page.content()
            calendar_response = (
                b'{"items":[{"id":"external-1","summary":"Imported review",'
                b'"start":{"date":"2031-06-08"},"end":{"date":"2031-06-09"}}]}'
            )
            with mock.patch("daythread.connectors.net.fetch", return_value=calendar_response) as sync:
                card.locator('button:text-is("Sync now")').click()
                page.wait_for_selector("[data-sync-notice]")
                sync.assert_called_once()
                request = sync.call_args.args[0]
                assert request.get_header("Authorization") == "Bearer sample-access"
                assert urlparse(request.full_url).hostname == "www.googleapis.com"
            page.goto(base + "/ui/calendar?day=2031-06-08")
            page.wait_for_selector(".agenda-title:text-is('Imported review')")
            assert "read only" in page.inner_text(".agenda")
            page.goto(base + "/ui/connections")
            card.locator("summary:text-is('Disconnect')").click()
            card.locator('button:text-is("Clear this connection")').click()
            page.wait_for_selector("[data-sync-notice]")
            assert oauth.TokenStore(c, home).load("google.calendar") is None
            print("Hosted authorization, calendar import and disconnect verified with provider fixture")
            assert not errors, errors
            print("Two plans targeted, approved and rejected via keyboard, ledgers verified")
            browser.close()
        finally:
            proxy.terminate()
            proxy.wait()
            server.stop()
            c.close()


if __name__ == "__main__":
    main()

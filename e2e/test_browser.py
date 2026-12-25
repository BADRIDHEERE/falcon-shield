"""Walks through sign-in in a real browser, against the running system with the real Keycloak.
Use a fresh, throwaway installation: it creates the first Super Administrator.

    pip install pytest playwright pyotp && playwright install chromium
    pytest e2e
"""

import os
import re
import subprocess
import time

import pyotp
import pytest
from playwright.sync_api import expect, sync_playwright

APP = "https://localhost:8443"
SHOTS = os.environ.get("UCD_SCREENSHOTS")
PASSWORD = "correct horse battery staple 9"


def compose(*args):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, check=True).stdout


class Person:
    def __init__(self, browser, email, **context):
        self.email = email
        self.context = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 860}, **context)
        self.page = self.context.new_page()
        self.page.set_default_timeout(15_000)
        self.console = []
        self.page.on("console", lambda m: self.console.append(m.text) if m.type == "error" else None)
        self.last_step = 0

    def shot(self, name):
        if SHOTS:
            self.page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)

    def code(self):
        """A code works once. The next one is accepted 30 seconds early, which saves waiting."""
        while (step := max(int(time.time()) // 30, self.last_step + 1)) > int(time.time()) // 30 + 1:
            time.sleep(0.5)
        self.last_step = step
        return self.totp.at(step * 30)

    def join(self, link):
        """Opens an invitation, creates an account with a password and authenticator app, accepts."""
        p = self.page
        p.goto(link)
        expect(p.get_by_role("heading", name="You have been invited")).to_be_visible()
        assert "#" not in p.url
        p.get_by_role("button", name="Continue").click()
        p.get_by_role("link", name="Register").click()
        p.locator("#email").fill(self.email)
        p.locator("#password").fill(PASSWORD)
        p.locator("#password-confirm").fill(PASSWORD)
        p.locator("#firstName").fill("Test")
        p.locator("#lastName").fill(self.email.split("@")[0].title())
        p.locator("input[type=submit], button[type=submit]").first.click()
        p.locator("#mode-manual").click()
        self.totp = pyotp.TOTP(p.locator("#kc-totp-secret-key").inner_text().replace(" ", ""))
        self.shot("keycloak-code-setup")
        p.locator("#totp").fill(self.code())
        p.locator("#saveTOTPBtn").click()
        self.password()  # the first real sign-in, with both
        self.one_time_code()

    def accept(self):
        expect(self.page.get_by_role("heading", name="Accept your invitation")).to_be_visible()
        self.page.get_by_role("button", name="Accept").click()

    def password(self, value=PASSWORD):
        if self.page.locator("#username").is_visible():
            self.page.locator("#username").fill(self.email)
        self.page.locator("#password").fill(value)
        self.page.locator("#kc-login").click()

    def one_time_code(self, value=None):
        self.page.locator("#otp").fill(value or self.code())
        self.page.locator("#kc-login").click()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        path = os.environ.get("UCD_CHROME")
        b = p.chromium.launch(executable_path=path, args=["--no-sandbox"] if path else [])
        yield b
        b.close()


def test_whole_path(browser):
    link = re.search(r"https://\S+", compose("exec", "-T", "api", "python", "-m", "ucd.admin", "first-admin",
                                              "root@example.test")).group()  # fmt: skip

    # 1. First Super Administrator creates an organization
    root = Person(browser, "root@example.test")
    root.page.goto(APP)
    expect(root.page.get_by_role("heading", name="Sign in")).to_be_visible()
    root.shot("signin")
    root.join(link)
    root.accept()
    p = root.page
    expect(p.get_by_role("heading", name="Organizations", exact=True)).to_be_visible()
    p.get_by_label("Name", exact=True).fill("Lab One")
    p.get_by_label("Short name").fill("lab-one")
    p.get_by_label("Email of its first administrator").fill("alma@example.test")
    p.get_by_role("button", name="Add organization").click()
    admin_link = p.get_by_label("Invitation link").input_value()
    root.shot("organizations")
    expect(p.get_by_role("link", name="Overview")).to_have_count(0)

    # The setup command works only once
    again = subprocess.run(["docker", "compose", "exec", "-T", "api", "python", "-m", "ucd.admin", "first-admin",
                            "evil@example.test"], capture_output=True, text=True)  # fmt: skip
    assert again.returncode != 0 and "already exists" in again.stderr

    # 2. The organization's administrator joins and sees an honest, empty dashboard
    admin = Person(browser, "alma@example.test", color_scheme="dark")
    admin.join(admin_link)
    admin.accept()
    p = admin.page
    expect(p.get_by_text("Nothing is being monitored yet.")).to_be_visible()
    assert p.locator(".figure.unknown").count() == 4
    admin.shot("overview-dark")
    p.emulate_media(color_scheme="light")
    admin.shot("overview")
    p.set_viewport_size({"width": 390, "height": 800})
    admin.shot("overview-phone")
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
    p.set_viewport_size({"width": 1280, "height": 860})

    p.get_by_role("link", name="Members").click()
    p.get_by_label("Email").fill("ben@example.test")
    p.get_by_role("button", name="Create invitation").click()
    analyst_link = p.get_by_label("Invitation link").input_value()
    admin.shot("members")

    # 3. The analyst joins and has fewer rights
    analyst = Person(browser, "ben@example.test")
    analyst.join(analyst_link)
    analyst.accept()
    expect(analyst.page.get_by_text("Security Analyst")).to_be_visible()
    expect(analyst.page.get_by_role("link", name="Audit log")).to_have_count(0)
    analyst.page.get_by_role("link", name="Members").click()
    expect(analyst.page.get_by_role("cell", name="alma@example.test")).to_be_visible()
    expect(analyst.page.get_by_role("button", name="Remove")).to_have_count(0)

    # 4. Audit log
    p.get_by_role("link", name="Audit log").click()
    p.get_by_role("button", name="Check for tampering").click()
    expect(p.get_by_text("The whole log is intact.")).to_be_visible()
    admin.shot("audit")

    # 5. Sign out, then in again: password alone is not enough
    p = analyst.page
    p.get_by_role("button", name="Sign out").click()
    expect(p.get_by_role("heading", name="Sign in")).to_be_visible()
    p.get_by_role("button", name="Continue").click()
    analyst.password()
    expect(p.locator("#otp")).to_be_visible()
    assert p.request.get(f"{APP}/api/me").status == 401
    analyst.one_time_code("000000")
    expect(p.locator("#otp")).to_be_visible()
    analyst.one_time_code()
    expect(p.get_by_role("heading", name="Overview")).to_be_visible()

    # 6. Confirming again before a sensitive change asks for password and code
    p = admin.page
    p.goto(f"{APP}/api/auth/login?step_up=true&next=/members")
    admin.password()
    admin.one_time_code()
    expect(p.get_by_role("heading", name="Members", exact=True)).to_be_visible()

    # 7. Removing a person works at once
    row = p.get_by_role("row", name=re.compile("ben@example.test"))
    row.get_by_role("button", name="Remove").click()
    row.get_by_role("button", name=re.compile("^Remove ")).click()
    expect(row.get_by_text("Removed")).to_be_visible()
    analyst.page.reload()
    expect(analyst.page.get_by_role("heading", name="No access yet")).to_be_visible()

    # 8. Ending a session in Keycloak ends it here too
    compose("exec", "-T", "keycloak", "bash", "-c", """
        k=/opt/keycloak/bin/kcadm.sh; c=/tmp/kcadm.config
        $k config credentials --config $c --server http://localhost:8080 --realm master \
           --user admin --password "$(</run/secrets/keycloak_admin_password)" >/dev/null 2>&1
        id=$($k get users --config $c -r ucd -q email=alma@example.test --fields id --format csv --noquotes)
        $k create users/$id/logout --config $c -r ucd; rm $c""")
    p.reload()
    expect(p.get_by_role("heading", name="Sign in")).to_be_visible()

    # 9. What must stay hidden is hidden, and the pages broke no security policy
    get = root.page.request.get
    assert get("https://localhost:8444/admin/").status == 404
    assert get("https://localhost:8444/realms/master/account").status == 404
    assert root.page.request.post(f"{APP}/api/auth/backchannel-logout").status == 404
    assert get(f"{APP}/api/openapi.json").status == 404
    for person in (root, admin, analyst):
        assert not [m for m in person.console if "Content Security Policy" in m and "8444" not in m]

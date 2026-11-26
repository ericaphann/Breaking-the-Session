"""
Attack all four modes of the app and print a results table.

A: fixation          attacker plants a pre-login ID on the victim, victim logs in
B: stolen ID         attacker has the victim's post-login ID, different User-Agent
C: stolen + same UA  same as B, but the attacker copies the victim's User-Agent

Runs the app inside this script (no server, no port), so it works even if
something else is using port 5000.

Run:  python test_modes.py
"""
import os
import re
import sys

VICTIM_UA = "VictimBrowser/1.0"
ATTACKER_UA = "AttackerScript/1.0"
CREDS = {"username": "student", "password": "DemoPass123!"}


def load_app(mode):
    """Start a fresh copy of the app in the given mode."""
    os.environ["SECURITY_MODE"] = str(mode)
    for name in ("config", "sessions", "security", "app"):
        sys.modules.pop(name, None)
    import app as app_module
    import config
    sys.modules["sessions"].reset_sessions()
    return app_module.app.test_client(use_cookies=False), config.COOKIE_NAME


def run_mode(mode):
    client, cookie_name = load_app(mode)

    def headers(sid=None, ua=VICTIM_UA):
        h = {"User-Agent": ua}
        if sid:
            h["Cookie"] = f"{cookie_name}={sid}"
        return h

    def cookie_from(resp):
        # Read Set-Cookie directly: the Secure flag would stop a normal
        # cookie jar from replaying the cookie over plain http.
        m = re.search(re.escape(cookie_name) + r"=([^;]+)", resp.headers.get("Set-Cookie", ""))
        return m.group(1)

    def attacker_reads(sid, ua):
        return client.get("/dashboard", headers=headers(sid, ua)).status_code == 200

    def victim_login(sid=None):
        resp = client.post("/login", data=CREDS, headers=headers(sid))
        return cookie_from(resp)

    # A: attacker gets a real pre-login ID and plants it with ?sid=
    planted = cookie_from(client.get("/", headers=headers(ua=ATTACKER_UA)))
    victim = cookie_from(client.get(f"/?sid={planted}", headers=headers()))
    victim_login(victim)
    a = attacker_reads(planted, ATTACKER_UA)

    # B and C: attacker already holds the victim's post-login ID
    stolen = victim_login()
    b = attacker_reads(stolen, ATTACKER_UA)
    stolen = victim_login()
    c = attacker_reads(stolen, VICTIM_UA)
    return a, b, c


def main():
    fmt = lambda ok: "ATTACK SUCCEEDS" if ok else "blocked"
    print(f"{'mode':<6}{'A: fixation':<20}{'B: stolen ID':<20}{'C: stolen + same UA':<22}")
    for mode in range(4):
        a, b, c = run_mode(mode)
        print(f"{mode:<6}{fmt(a):<20}{fmt(b):<20}{fmt(c):<22}")


if __name__ == "__main__":
    main()

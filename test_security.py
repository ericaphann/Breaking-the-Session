"""
Tests for the session defenses (Modes 0-3).

Run:  python -m pytest test_security.py -v

Each test runs against a fresh copy of the app started in the given mode.
We pass cookies by hand in the Cookie header (instead of using the test
client's cookie jar) so the Secure flag in Modes 1 and 3 doesn't get in
the way over plain http.
"""
import os
import re
import secrets
import sys
import time

import pytest

USER_AGENT = "VictimBrowser/1.0"
OTHER_AGENT = "AttackerScript/1.0"
CREDS = {"username": "student", "password": "DemoPass123!"}

VULNERABLE = (0, 1)      # no regeneration
REGENERATING = (2, 3)    # regeneration on login
ALL_MODES = (0, 1, 2, 3)


class Lab:
    """One running copy of the app in a chosen mode."""

    def __init__(self, mode):
        os.environ["SECURITY_MODE"] = str(mode)
        # config.py reads the mode when it is imported, so force a fresh import.
        for name in ("config", "sessions", "security", "app"):
            sys.modules.pop(name, None)
        import app as app_module
        import config
        import sessions

        self.mode = mode
        self.config = config
        self.sessions = sessions
        self.client = app_module.app.test_client(use_cookies=False)

    def _headers(self, sid=None, ua=USER_AGENT):
        headers = {"User-Agent": ua}
        if sid:
            headers["Cookie"] = f"{self.config.COOKIE_NAME}={sid}"
        return headers

    def cookie_from(self, resp):
        raw = resp.headers.get("Set-Cookie", "")
        m = re.search(re.escape(self.config.COOKIE_NAME) + r"=([^;]+)", raw)
        return m.group(1) if m else None

    def visit(self, path="/", sid=None, ua=USER_AGENT):
        """Open a page. Returns (response, session ID the server handed back)."""
        resp = self.client.get(path, headers=self._headers(sid, ua))
        return resp, self.cookie_from(resp)

    def login(self, sid=None, ua=USER_AGENT, password=CREDS["password"]):
        data = dict(CREDS, password=password)
        resp = self.client.post("/login", data=data, headers=self._headers(sid, ua))
        return resp, self.cookie_from(resp)

    def dashboard(self, sid, ua=USER_AGENT):
        return self.client.get("/dashboard", headers=self._headers(sid, ua))

    def logout(self, sid, ua=USER_AGENT):
        return self.client.post("/logout", headers=self._headers(sid, ua))


@pytest.fixture
def lab(request):
    mode = request.param
    lab = Lab(mode)
    lab.sessions.reset_sessions()
    return lab


def modes(*which):
    return pytest.mark.parametrize("lab", which, indirect=True, ids=lambda m: f"mode{m}")


# --- 1-4. Regeneration: new ID after login, old ID dead ------------------------

@modes(*REGENERATING)
def test_login_issues_a_new_session_id(lab):
    _, before = lab.visit("/")
    _, after = lab.login(sid=before)
    assert after and after != before


@modes(*VULNERABLE)
def test_vulnerable_modes_keep_the_same_id(lab):
    # This is the flaw. Modes 0 and 1 hand the logged-in user the same ID.
    _, before = lab.visit("/")
    _, after = lab.login(sid=before)
    assert after == before


@modes(*REGENERATING)
def test_old_id_cannot_reach_protected_page_after_login(lab):
    _, before = lab.visit("/")
    _, after = lab.login(sid=before)
    assert lab.dashboard(before).status_code == 401
    assert lab.dashboard(after).status_code == 200


@modes(*REGENERATING)
def test_old_id_is_removed_from_server_store(lab):
    _, before = lab.visit("/")
    _, after = lab.login(sid=before)
    assert before not in lab.sessions.sessions
    assert after in lab.sessions.sessions


@modes(*REGENERATING)
def test_new_id_is_long_random_and_unique(lab):
    ids = set()
    for _ in range(5):
        _, sid = lab.visit("/")
        _, new_sid = lab.login(sid=sid)
        ids.add(new_sid)
        assert len(new_sid) >= 43          # token_urlsafe(32) is 43 characters
    assert len(ids) == 5


# --- Fixation attack end to end -------------------------------------------------

def fixation_attack(lab):
    """Attacker plants an ID, victim logs in with it, attacker reuses it."""
    _, planted = lab.visit("/", ua=OTHER_AGENT)
    _, victim_sid = lab.visit(f"/?sid={planted}")      # victim clicks the link
    lab.login(sid=victim_sid)                           # victim logs in
    return lab.dashboard(planted, ua=OTHER_AGENT).status_code


@modes(*VULNERABLE)
def test_fixation_succeeds_in_vulnerable_modes(lab):
    assert fixation_attack(lab) == 200


@modes(*REGENERATING)
def test_fixation_blocked_in_regenerating_modes(lab):
    assert fixation_attack(lab) == 401


# --- Wrong password ---------------------------------------------------------------

@modes(*ALL_MODES)
def test_failed_login_does_not_authenticate(lab):
    _, sid = lab.visit("/")
    resp, _ = lab.login(sid=sid, password="wrong-password")
    assert resp.status_code == 401
    assert lab.dashboard(sid).status_code == 401


# --- 9. Logout and invalid sessions -----------------------------------------------

@modes(*ALL_MODES)
def test_logout_invalidates_the_session(lab):
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    assert lab.dashboard(sid).status_code == 200
    lab.logout(sid)
    assert lab.dashboard(sid).status_code == 401
    assert sid not in lab.sessions.sessions


@modes(*ALL_MODES)
@pytest.mark.parametrize("bad_id", ["", "garbage", "../../etc/passwd", "A" * 500])
def test_made_up_session_ids_are_rejected(lab, bad_id):
    assert lab.dashboard(bad_id).status_code == 401


@modes(*ALL_MODES)
def test_random_well_formed_id_is_rejected(lab):
    assert lab.dashboard(secrets.token_urlsafe(32)).status_code == 401


@modes(*ALL_MODES)
def test_anonymous_session_cannot_reach_protected_page(lab):
    _, sid = lab.visit("/")
    assert lab.dashboard(sid).status_code == 401


@modes(*ALL_MODES)
def test_expired_session_is_rejected_and_removed(lab):
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    lab.sessions.sessions[sid]["created_at"] -= lab.config.SESSION_LIFETIME_SECONDS + 5
    assert lab.dashboard(sid).status_code == 401
    assert sid not in lab.sessions.sessions


@modes(*ALL_MODES)
def test_no_cookie_at_all_is_rejected(lab):
    assert lab.dashboard(None).status_code == 401


# --- 7. Cookie flags --------------------------------------------------------------

@modes(1, 3)
def test_hardened_modes_set_all_cookie_flags(lab):
    resp, _ = lab.visit("/")
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


@modes(0, 2)
def test_unhardened_modes_do_not_set_the_flags(lab):
    resp, _ = lab.visit("/")
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" not in cookie
    assert "Secure" not in cookie
    assert "SameSite" not in cookie


# --- 8. User-Agent binding ----------------------------------------------------------

@modes(3)
def test_binding_accepts_the_same_browser(lab):
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    assert lab.dashboard(sid, ua=USER_AGENT).status_code == 200


@modes(3)
def test_binding_rejects_a_different_browser(lab):
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    assert lab.dashboard(sid, ua=OTHER_AGENT).status_code == 401


@modes(3)
def test_binding_mismatch_destroys_the_session(lab):
    # Safer against the attacker, but it also logs the real user out.
    # That is a limitation worth naming in the report.
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    lab.dashboard(sid, ua=OTHER_AGENT)
    assert lab.dashboard(sid, ua=USER_AGENT).status_code == 401
    assert sid not in lab.sessions.sessions


@modes(3)
def test_binding_is_defeated_by_copying_the_user_agent(lab):
    # The limitation: a User-Agent is not a secret.
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    assert lab.dashboard(sid, ua=USER_AGENT).status_code == 200


@modes(0, 1, 2)
def test_binding_is_off_outside_mode_3(lab):
    _, sid = lab.visit("/")
    _, sid = lab.login(sid=sid)
    assert lab.dashboard(sid, ua=OTHER_AGENT).status_code == 200

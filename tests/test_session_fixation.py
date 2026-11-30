
import pytest

import app as app_module
import config
import sessions as session_manager


@pytest.fixture
def reset_sessions():
    """Start each test with an empty server-side session store."""
    session_manager.reset_sessions()
    yield
    session_manager.reset_sessions()


@pytest.fixture
def clients():
    """Create separate clients for the victim and attacker."""
    app_module.app.config["TESTING"] = True

    victim_client = app_module.app.test_client()
    attacker_client = app_module.app.test_client()

    return victim_client, attacker_client

@pytest.fixture
def set_security_mode(monkeypatch):
    """Keep all security settings synchronized during testing."""
    def _set_mode(mode):
        monkeypatch.setattr(config, "SECURITY_MODE", mode)
        monkeypatch.setattr(
            config, "HARDEN_COOKIES", mode in (1, 3)
        )
        monkeypatch.setattr(
            config, "REGENERATE_ON_LOGIN", mode in (2, 3)
        )
        monkeypatch.setattr(
            config, "BIND_USER_AGENT", mode == 3
        )

    return _set_mode


@pytest.mark.parametrize("mode", [0, 1])
def test_session_fixation_succeeds(mode, set_security_mode, reset_sessions, clients):
    """Verify that session fixation succeeds in Modes 0 and 1."""
    set_security_mode(mode)

    victim_client, attacker_client = clients

    known_session_id = "attacker123"

    session_manager.create_session_with_id(known_session_id)

    victim_client.set_cookie(
        config.COOKIE_NAME,
        known_session_id
    )

    login_response = victim_client.post(
        "/login",
        data={
            "username": "student",
            "password": "DemoPass123!"
        }
    )

    assert login_response.status_code == 302

    victim_session = session_manager.get_session(known_session_id)

    assert victim_session is not None
    assert victim_session["authenticated"] is True
    assert victim_session["username"] == "student"

    attacker_client.set_cookie(
        config.COOKIE_NAME,
        known_session_id
    )

    attacker_response = attacker_client.get("/dashboard")

    assert attacker_response.status_code == 200
    assert b"student" in attacker_response.data


@pytest.mark.parametrize("mode", [0, 1, 2, 3])
def test_cookie_security_attributes(mode, set_security_mode, reset_sessions, clients):
    """Verify that cookie security attributes match each mode."""
    set_security_mode(mode)

    victim_client, _ = clients

    session_id = session_manager.create_session()

    victim_client.set_cookie(
        config.COOKIE_NAME,
        session_id
    )

    response = victim_client.post(
        "/login",
        data={
            "username": "student",
            "password": "DemoPass123!"
        }
    )

    cookie_header = response.headers.get("Set-Cookie", "")

    assert cookie_header, "No Set-Cookie header was returned."

    if mode == 0:
        assert "HttpOnly" not in cookie_header
        assert "Secure" not in cookie_header
        assert "SameSite=Lax" not in cookie_header

    elif mode == 1:
        assert "HttpOnly" in cookie_header
        assert "Secure" in cookie_header
        assert "SameSite=Lax" in cookie_header

    if mode in (0, 2):
        assert "HttpOnly" not in cookie_header
        assert "Secure" not in cookie_header
        assert "SameSite=Lax" not in cookie_header

    elif mode in (1, 3):
        assert "HttpOnly" in cookie_header
        assert "Secure" in cookie_header
        assert "SameSite=Lax" in cookie_header




@pytest.mark.parametrize("mode", [2, 3])
def test_session_fixation_prevented(
    mode, set_security_mode, reset_sessions, clients
):
    """Verify that session fixation is prevented in Modes 2 and 3."""
    set_security_mode(mode)

    victim_client, attacker_client = clients

    known_session_id = "attacker123"
    session_manager.create_session_with_id(known_session_id)

    victim_client.set_cookie(
        config.COOKIE_NAME,
        known_session_id
    )

    login_response = victim_client.post(
        "/login",
        data={
            "username": "student",
            "password": "DemoPass123!"
        }
    )

    assert login_response.status_code == 302

    assert session_manager.get_session(known_session_id) is None

    victim_cookie = victim_client.get_cookie(config.COOKIE_NAME)

    assert victim_cookie is not None
    new_session_id = victim_cookie.value

    assert new_session_id != known_session_id

    victim_response = victim_client.get("/dashboard")

    assert victim_response.status_code == 200
    assert b"student" in victim_response.data

    attacker_client.set_cookie(
        config.COOKIE_NAME,
        known_session_id
    )

    attacker_response = attacker_client.get("/dashboard")

    assert attacker_response.status_code == 401


def test_user_agent_binding_mode_3(
    set_security_mode, reset_sessions, clients
):
    """Verify that Mode 3 rejects sessions with a different User-Agent."""
    set_security_mode(3)

    victim_client, attacker_client = clients

    session_id = session_manager.create_session()

    victim_client.set_cookie(
        config.COOKIE_NAME,
        session_id
    )

    victim_user_agent = "Victim-Browser"

    login_response = victim_client.post(
        "/login",
        data={
            "username": "student",
            "password": "DemoPass123!"
        },
        headers={
            "User-Agent": victim_user_agent
        }
    )

    assert login_response.status_code == 302

    victim_cookie = victim_client.get_cookie(config.COOKIE_NAME)

    assert victim_cookie is not None
    new_session_id = victim_cookie.value

    assert new_session_id != session_id

    victim_session = session_manager.get_session(new_session_id)

    assert victim_session is not None
    assert victim_session["ua_hash"] is not None

    victim_response = victim_client.get(
        "/dashboard",
        headers={
            "User-Agent": victim_user_agent
        }
    )

    assert victim_response.status_code == 200

    attacker_client.set_cookie(
        config.COOKIE_NAME,
        new_session_id
    )

    attacker_response = attacker_client.get(
        "/dashboard",
        headers={
            "User-Agent": "Attacker-Browser"
        }
    )

    assert attacker_response.status_code == 401
    assert b"Session binding check failed" in attacker_response.data


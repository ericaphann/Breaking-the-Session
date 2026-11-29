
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


@pytest.mark.parametrize("mode", [0, 1])
def test_session_fixation_succeeds(mode, monkeypatch, reset_sessions, clients):
    """
    Verify that session fixation succeeds in Modes 0 and 1.
    """
    monkeypatch.setattr(config, "SECURITY_MODE", mode)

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
            "username": "victim",
            "password": "password123"
        }
    )

    assert login_response.status_code == 302

    victim_session = session_manager.get_session(known_session_id)

    assert victim_session is not None
    assert victim_session["authenticated"] is True
    assert victim_session["username"] == "victim"

    attacker_client.set_cookie(
        config.COOKIE_NAME,
        known_session_id
    )

    attacker_response = attacker_client.get("/dashboard")

    assert attacker_response.status_code == 200
    assert b"victim" in attacker_response.data


@pytest.mark.parametrize("mode", [0, 1])
def test_cookie_security_attributes(mode, monkeypatch, reset_sessions, clients):
    """
    Verify that cookie security attributes match each mode.
    """
    monkeypatch.setattr(config, "SECURITY_MODE", mode)

    victim_client, _ = clients

    session_id = session_manager.create_session()

    victim_client.set_cookie(
        config.COOKIE_NAME,
        session_id
    )

    response = victim_client.post(
        "/login",
        data={
            "username": "victim",
            "password": "password123"
        }
    )

    cookie_header = response.headers.get("Set-Cookie", "")

    if mode == 0:
        assert "HttpOnly" not in cookie_header
        assert "SameSite=Lax" not in cookie_header

    elif mode == 1:
        assert "HttpOnly" in cookie_header
        assert "SameSite=Lax" in cookie_header


import sys

import app as app_module
import config
import sessions as session_manager

#This is for the demo and helping to test

def configure_mode(mode):
    """Configure the application for the selected security mode."""
    config.SECURITY_MODE = mode
    config.HARDEN_COOKIES = mode in (1, 3)
    config.REGENERATE_ON_LOGIN = mode in (2, 3)
    config.BIND_USER_AGENT = mode == 3


def run_demo(mode):
    """Simulate an attacker and victim for a selected security mode."""

    print("\n" + "=" * 65)
    print(f"SESSION FIXATION DEMONSTRATION - MODE {mode}")
    print("=" * 65)

    configure_mode(mode)
    session_manager.reset_sessions()

    # Enable Flask testing mode.
    app_module.app.config["TESTING"] = True

    # Create two separate clients to represent two different users.
    attacker = app_module.app.test_client()
    victim = app_module.app.test_client()

    known_session_id = "attacker-known-session-123"

    # --------------------------------------------------
    # STEP 1: ATTACKER CREATES A KNOWN SESSION ID
    # --------------------------------------------------

    print("\n[STEP 1] ATTACKER: Creating a known session ID")

    session_manager.create_session_with_id(known_session_id)

    # The attacker keeps a copy of the session ID.
    attacker.set_cookie(config.COOKIE_NAME, known_session_id)

    print(f"Attacker creates session ID: {known_session_id}")
    print("Attacker stores this session ID for later reuse.")
    print(f"Session exists on server: "
          f"{session_manager.get_session(known_session_id) is not None}")

    # --------------------------------------------------
    # STEP 2: VICTIM RECEIVES THE SAME SESSION ID
    # --------------------------------------------------

    print("\n[STEP 2] VICTIM: Receives the planted session ID")

    victim.set_cookie(config.COOKIE_NAME, known_session_id)

    victim_cookie = victim.get_cookie(config.COOKIE_NAME)

    print(f"Victim's session ID: {victim_cookie.value}")
    print("Attacker and victim now share the same session ID.")

    # --------------------------------------------------
    # STEP 3: VICTIM LOGS IN
    # --------------------------------------------------

    print("\n[STEP 3] VICTIM: Logs into the application")

    login_response = victim.post(
        "/login",
        data={
            "username": "student",
            "password": "DemoPass123!"
        },
        headers={"User-Agent": "Victim-Browser"}
    )

    print(f"Login response: {login_response.status_code}")

    victim_cookie = victim.get_cookie(config.COOKIE_NAME)
    new_session_id = victim_cookie.value if victim_cookie else None

    print(f"Original session ID: {known_session_id}")
    print(f"Session ID after login: {new_session_id}")
    print(f"Session ID changed: {new_session_id != known_session_id}")

    original_session_exists = (
        session_manager.get_session(known_session_id) is not None
    )

    print(f"Original session still exists: {original_session_exists}")

    # --------------------------------------------------
    # STEP 4: VICTIM ACCESSES THE PROTECTED DASHBOARD
    # --------------------------------------------------

    print("\n[STEP 4] VICTIM: Accesses the protected dashboard")

    victim_response = victim.get(
        "/dashboard",
        headers={"User-Agent": "Victim-Browser"}
    )

    print(f"Victim dashboard response: {victim_response.status_code}")

    # --------------------------------------------------
    # STEP 5: ATTACKER REUSES THE ORIGINAL SESSION ID
    # --------------------------------------------------

    print("\n[STEP 5] ATTACKER: Attempts to reuse the original session ID")

    attacker_response = attacker.get(
        "/dashboard",
        headers={"User-Agent": "Attacker-Browser"}
    )

    print(f"Attacker dashboard response: "
          f"{attacker_response.status_code}")

    if attacker_response.status_code == 200:
        print("RESULT: ATTACK SUCCESSFUL!")
        print("The attacker accessed the victim's authenticated session.")
    else:
        print("RESULT: ORIGINAL SESSION FIXATION ATTACK PREVENTED.")
        print("The attacker could not reuse the original session ID.")

    # --------------------------------------------------
    # STEP 6: ADDITIONAL MODE 3 USER-AGENT BINDING TEST
    # --------------------------------------------------

    if mode == 3 and new_session_id:
        print("\n[STEP 6] MODE 3: Testing User-Agent binding")

        binding_attacker = app_module.app.test_client()

        # Assume the attacker somehow obtained the victim's NEW session ID.
        binding_attacker.set_cookie(
            config.COOKIE_NAME,
            new_session_id
        )

        binding_response = binding_attacker.get(
            "/dashboard",
            headers={"User-Agent": "Attacker-Browser"}
        )

        print(f"Victim's new session ID: {new_session_id}")
        print("Attacker attempts to use the new session ID.")
        print("Attacker User-Agent: Attacker-Browser")
        print("Victim User-Agent: Victim-Browser")
        print(f"Attacker response: {binding_response.status_code}")

        if binding_response.status_code == 401:
            print("RESULT: User-Agent binding rejected the request.")
        else:
            print("RESULT: Unexpected response. Check binding configuration.")

    print("\n" + "=" * 65)
    print(f"END OF MODE {mode} DEMONSTRATION")
    print("=" * 65)


if __name__ == "__main__":

    if len(sys.argv) > 1:
        selected_mode = int(sys.argv[1])

        if selected_mode not in (0, 1, 2, 3):
            print("Please select a mode between 0 and 3.")
            sys.exit(1)

        run_demo(selected_mode)

    else:
        # Run all four modes.
        for selected_mode in range(4):
            run_demo(selected_mode)

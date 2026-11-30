# Breaking-the-Session
**ITIS 6200 – Group Final Project | Group 6**

## Project Overview

Breaking-the-Session is a Flask-based web application that demonstrates **session fixation**, a web application security vulnerability.

The application uses a standard username/password login flow. When a user first visits the application, the server creates a session and assigns the user a session ID through a cookie. After the user logs in, the application uses that session to grant access to a protected dashboard.

Flask's default session implementation uses a client-side signed cookie. Because this does not provide the same server-side session ID behavior needed to demonstrate session fixation, this project implements a custom server-side session store using an in-memory Python dictionary keyed by session IDs.

This implementation allows us to demonstrate how an attacker can exploit a session ID that was assigned before authentication and how different security mechanisms can prevent the attack.

## Security Modes

The application supports four security modes, each demonstrating a different combination of protections.

| Mode | Description | Session Fixation Protection |
|---|---|---|
| 0 | Vulnerable implementation. No cookie hardening or session regeneration. | No |
| 1 | Enables HttpOnly, Secure, and SameSite=Lax cookie attributes. | No |
| 2 | Regenerates the session ID after successful authentication. | Yes |
| 3 | Combines session regeneration, cookie hardening, and User-Agent binding. | Yes |

### Security Mechanisms

- **HttpOnly:** Prevents JavaScript from accessing the session cookie, helping reduce cookie theft through XSS.
- **Secure:** Instructs the browser to send the cookie only over HTTPS.
- **SameSite=Lax:** Restricts cookies on certain cross-site requests, helping reduce CSRF risks.
- **Session Regeneration:** Generates a new session ID after successful authentication and invalidates the original session ID.
- **User-Agent Binding:** Associates an authenticated session with a hash of the user's browser User-Agent and rejects requests with a different value.

## Requirements

- Python 3
- pip
- Flask and the dependencies listed in `requirements.txt`
- A web browser
- pytest (for running the automated tests)

## Installation and Setup

### Windows (PowerShell)

1. Clone the repository:

   ```powershell
   git clone <repository-url>
   cd Breaking-the-Session
   ```

2. Create a virtual environment:

   ```powershell
   python -m venv .venv
   ```

3. Activate the virtual environment:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, run:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```

   Then activate the environment again.

4. Install the dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

### macOS / Linux

1. Clone the repository:

   ```bash
   git clone <repository-url>
   cd Breaking-the-Session
   ```

2. Create a virtual environment:

   ```bash
   python3 -m venv .venv
   ```

3. Activate the virtual environment:

   ```bash
   source .venv/bin/activate
   ```

4. Install the dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

## Running the Application

The application runs on:

```text
http://127.0.0.1:5000
```

Select a security mode before starting the application.

### Windows (PowerShell)

Set the `SECURITY_MODE` environment variable:

**Mode 0 – Vulnerable**

```powershell
$env:SECURITY_MODE="0"
python app.py
```

**Mode 1 – Cookie Hardening**

```powershell
$env:SECURITY_MODE="1"
python app.py
```

**Mode 2 – Session Regeneration**

```powershell
$env:SECURITY_MODE="2"
python app.py
```

**Mode 3 – All Security Mechanisms**

```powershell
$env:SECURITY_MODE="3"
python app.py
```

### macOS / Linux

**Mode 0 – Vulnerable**

```bash
SECURITY_MODE=0 python app.py
```

**Mode 1 – Cookie Hardening**

```bash
SECURITY_MODE=1 python app.py
```

**Mode 2 – Session Regeneration**

```bash
SECURITY_MODE=2 python app.py
```

**Mode 3 – All Security Mechanisms**

```bash
SECURITY_MODE=3 python app.py
```

To switch modes, stop the application with `Ctrl+C`, set a different mode, and restart it.

## Login Credentials

Use the following credentials to access the application:

| Field | Value |
|---|---|
| Username | `student` |
| Password | `DemoPass123!` |

After starting the application:

1. Open `http://127.0.0.1:5000` in your browser.
2. Navigate to the login page.
3. Enter the credentials above.
4. After successful authentication, the application redirects you to the protected dashboard.
5. Use the logout option to end your session.

## Demonstrating the Attack (Failure Case)

The session fixation attack is demonstrated using **Mode 0 and Mode 1**.

In these modes, the application does not regenerate the session ID after successful authentication. This allows an attacker who knows the original session ID to reuse it after the victim logs in.

### Attack Scenario

1. The attacker creates a session with a known session ID, such as `attacker123`.
2. The attacker causes the victim to use that session ID.
3. The victim logs in using valid credentials.
4. The application authenticates the existing session without changing its ID.
5. The attacker reuses the original session ID to access the victim's authenticated dashboard.

### Running the Automated Attack Demonstration

The automated tests simulate the attacker and victim using separate Flask test clients. They reproduce the attack and verify whether the attacker can access the victim's authenticated session.

From the project root, with the virtual environment activated, run:

```powershell
python -m pytest -v "tests/test_session_fixation.py" -k "session_fixation_succeeds"
```

The tests cover Modes 0 and 1.

**Expected result:**

- The victim's session ID remains the same after login.
- The original session remains authenticated.
- The attacker can reuse the original session ID.
- The attacker receives a successful response when accessing the protected dashboard.

This demonstrates that Mode 0 and Mode 1 remain vulnerable to session fixation.

## Demonstrating the Secure System (Success Case)

The secure implementation is demonstrated using **Mode 2 and Mode 3**.

These modes regenerate the session ID after successful authentication and invalidate the original session ID.

### Running the Secure Attack Demonstration

Run:

```powershell
python -m pytest -v "tests/test_session_fixation.py" -k "session_fixation_prevented"
```

The tests simulate the same attacker and victim scenario used in the vulnerable modes.

**Expected result:**

- The victim receives a new session ID after login.
- The original planted session ID is invalidated.
- The victim can access the protected dashboard.
- The attacker cannot access the victim's authenticated session using the original session ID.
- The attacker receives a `401 Unauthorized` response.

This demonstrates how session regeneration prevents the original session fixation attack.

### Demonstrating User-Agent Binding (Mode 3)

Mode 3 also includes User-Agent binding as an additional security mechanism.

Run:

```powershell
python -m pytest -v "tests/test_session_fixation.py" -k "user_agent_binding"
```

The test performs the following actions:

1. The victim logs in using the User-Agent `Victim-Browser`.
2. The application generates a new session ID and stores a hash of the victim's User-Agent.
3. The attacker attempts to use the victim's authenticated session ID with the User-Agent `Attacker-Browser`.
4. The application detects the mismatch and rejects the request.

**Expected result:** The attacker receives a `401 Unauthorized` response because the User-Agent does not match the value associated with the session.

User-Agent binding is an additional defense against session reuse. It is not a complete defense against session theft because User-Agent strings can be copied or spoofed.

## Running All Automated Tests

To execute the complete test suite for all four security modes, run:

```powershell
python -m pytest -v tests/test_session_fixation.py
```

The tests verify:

- Session fixation succeeds in Modes 0 and 1.
- Session fixation is prevented in Modes 2 and 3.
- Cookie security attributes are configured correctly for each mode.
- User-Agent binding rejects requests with a mismatched User-Agent in Mode 3.

## Implementation Overview

### Session Management

The application uses a custom server-side session store implemented in `sessions.py`.

Each session is stored in an in-memory Python dictionary using its session ID as the key. Session information includes:

- Session ID
- Username
- Authentication status
- Creation timestamp
- User-Agent hash, when applicable

The application creates a session when a user first visits and uses a cookie to identify that session on subsequent requests.

### Session Fixation Attack

The attack is implemented by allowing a session ID to be established before authentication. The attacker knows this ID and causes the victim to use it.

In vulnerable modes, the application authenticates the existing session instead of issuing a new session ID. The attacker can then reuse the known ID to access the authenticated session.

### Security Implementation

The security mechanisms are controlled through `config.py`.

| File | Responsibility |
|---|---|
| `app.py` | Flask application, login, dashboard, logout, and authentication flow |
| `config.py` | Security mode selection and configuration |
| `sessions.py` | Server-side session creation, authentication, regeneration, and invalidation |
| `security.py` | User-Agent hashing and comparison |
| `tests/test_session_fixation.py` | Automated tests for the four security modes |

## Limitations

- Sessions are stored in memory and are lost when the application restarts.
- The application is designed as a local educational demonstration, not a production authentication system.
- The demo uses HTTP on localhost; a real deployment should use HTTPS.
- User-Agent binding provides an additional security check but can be bypassed if an attacker can reproduce the expected User-Agent.
- The application uses demonstration credentials and should not be deployed publicly with those credentials.

## Project Conclusion

This project demonstrates how session fixation occurs and how different security mechanisms affect the vulnerability.

The results show that cookie hardening alone does not prevent session fixation. Regenerating the session ID after successful authentication is the primary defense against this attack. Combining session regeneration with cookie hardening and additional session validation provides stronger overall protection.
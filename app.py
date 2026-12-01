
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    make_response
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from sessions import (
    create_session,
    create_session_with_id,
    get_session,
    authenticate_session,
    regenerate_session,
    invalidate_session
)

from security import user_agent_hash, binding_matches
import config
import re

app = Flask(__name__, template_folder="Website")

# Local educational demonstration account.
# Password is hashed rather than stored as plaintext.
DEMO_USERS = {
    "student": generate_password_hash("DemoPass123!")
}


def set_session_cookie(response, session_id):
    """Set the browser's session cookie."""
    response.set_cookie(
        config.COOKIE_NAME,
        session_id,
        httponly=config.HARDEN_COOKIES,
        secure=config.HARDEN_COOKIES,
        samesite="Lax" if config.HARDEN_COOKIES else None,
        path="/"
    )
    return response


def get_or_create_session():
    """
    Find an existing session or create a new one.

    The URL parameter is deliberately accepted in this
    local educational lab to simulate session planting.
    """
    planted_id = request.args.get("sid")

    if config.ALLOW_URL_SESSION_PLANTING and planted_id:
        planted_session = get_session(planted_id)

        if planted_session is not None:
            return planted_id

    cookie_id = request.cookies.get(config.COOKIE_NAME)

    if get_session(cookie_id) is not None:
        return cookie_id

    return create_session()


@app.route("/")
def home():
    session_id = get_or_create_session()
    response = make_response(
        render_template(
            "index.html",
            mode=config.SECURITY_MODE
        )
    )

    return set_session_cookie(response, session_id)


@app.route("/login", methods=["GET", "POST"])
def login():
    session_id = get_or_create_session()

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        password_hash = DEMO_USERS.get(username)

        if (
            password_hash is None
            or not check_password_hash(password_hash, password)
        ):
            response = make_response(
                render_template(
                    "login.html",
                    error="Invalid username or password"
                ),
                401
            )
            return set_session_cookie(response, session_id)

        if config.REGENERATE_ON_LOGIN:                                      
            ua_hash = (                                              
                user_agent_hash(request.headers.get("User-Agent"))   
                if config.BIND_USER_AGENT else None                         
            )                                                       
            session_id = regenerate_session(session_id, username, ua_hash)   
        else:                                                        
            authenticate_session(session_id, username)              

        response = make_response(
            redirect(url_for("dashboard"))
        )

        return set_session_cookie(response, session_id)

    response = make_response(
        render_template("login.html", error=None)
    )

    return set_session_cookie(response, session_id)


@app.route("/dashboard")
def dashboard():
    session_id = request.cookies.get(config.COOKIE_NAME)
    session = get_session(session_id)

    if session is None or not session["authenticated"]:
        return "401 Unauthorized: Please log in.", 401

    if config.BIND_USER_AGENT and not binding_matches(                      
        session.get("ua_hash"), request.headers.get("User-Agent")    
    ):                                                               
        invalidate_session(session_id)                               
        return "401 Unauthorized: Session binding check failed.", 401    
    
    return render_template(
        "dashboard.html",
        username=session["username"],
        mode=config.SECURITY_MODE
    )


@app.route("/logout", methods=["POST"])
def logout():
    session_id = request.cookies.get(config.COOKIE_NAME)
    invalidate_session(session_id)

    response = make_response(
        redirect(url_for("home"))
    )

    response.delete_cookie(
        config.COOKIE_NAME,
        path="/"
    )

    return response


# This is for the demo
@app.route("/demo/create-session/<session_id>")
def demo_create_session(session_id):

    # Only allow this route when explicitly enabled.
    if not config.ENABLE_DEMO_ROUTES:
        return "Demo routes are disabled.", 404

    # Only allow requests from this computer.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return "Access denied.", 403

    # Only accept simple session IDs for the demonstration.
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", session_id):
        return "Invalid session ID.", 400

    # Create a session with the ID selected by the attacker.
    create_session_with_id(session_id)

    # Give the attacker a cookie containing that session ID.
    response = make_response(
        f"""
        <h1>Attacker Session Created</h1>

        <p>The attacker has successfully created a known session ID:</p>

        <h3>{session_id}</h3>

        <p>The attacker now has this session ID stored in their browser.</p>

        <hr>

        <h2>Victim Instructions</h2>

        <p>Open the following link in the victim's browser:</p>

        <a href="{request.host_url}?sid={session_id}">
            Plant the session ID in the victim's browser
        </a>

        <p>After the victim opens the link, they will have the same
        session ID as the attacker.</p>
        """
    )

    return set_session_cookie(response, session_id)


if __name__ == "__main__":
    app.run(
        host=config.DEMO_HOST,
        port=config.DEMO_PORT,
        debug=False
    )

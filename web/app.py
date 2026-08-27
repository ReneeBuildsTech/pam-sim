#!/usr/bin/env python3
import os
from flask import Flask, render_template, request, session, redirect, url_for, flash, jsonify
from datetime import datetime
from pathlib import Path
import hvac

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

# Previously hardcoded to http://127.0.0.1:8200, which never actually
# worked against this repo's Vault — vault.hcl's listener is TLS-only, so
# an hvac client pointed at plain HTTP would fail to connect at all. Now
# reads the same VAULT_ADDR / VAULT_CACERT .env.example already defines
# (and rotate_password.py already reads), rather than a second,
# inconsistent hardcoded default.
VAULT_ADDR   = os.getenv("VAULT_ADDR", "https://127.0.0.1:8200")
VAULT_CACERT = os.getenv("VAULT_CACERT", str(Path.home() / "pam-sim/vault-config/certs/ca.crt"))
LOG_FILE     = Path.home() / "pam-sim/logs/access.log"

def log_access(user, path):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now().isoformat()} user={user} path={path}\n")

def get_vault_client(token=None):
    return hvac.Client(url=VAULT_ADDR, token=token, verify=VAULT_CACERT)

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        try:
            result = get_vault_client().auth.userpass.login(
                username=username, password=password
            )
            session["vault_token"] = result["auth"]["client_token"]
            session["username"]    = username
            return redirect(url_for("dashboard"))
        except Exception:
            flash("Invalid credentials")
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "vault_token" not in session:
        return redirect(url_for("login"))
    client = get_vault_client(session["vault_token"])
    accounts = []
    try:
        for path in ["pam/linux/", "pam/windows/"]:
            mount, prefix = path.split("/", 1)
            keys = client.secrets.kv.v2.list_secrets(
                path=prefix, mount_point=mount
            )["data"]["keys"]
            for k in keys:
                accounts.append({"path": path + k, "type": mount})
    except Exception:
        pass
    linux   = sum(1 for a in accounts if a["type"] == "pam")
    windows = sum(1 for a in accounts if a["type"] != "pam")
    return render_template("dashboard.html", accounts=accounts,
                           total=len(accounts), linux=linux, windows=windows)

@app.route("/retrieve/<path:secret_path>")
def retrieve(secret_path):
    if "vault_token" not in session:
        return jsonify({"error": "unauthorized"}), 401
    try:
        client = get_vault_client(session["vault_token"])
        parts  = secret_path.split("/", 1)
        secret = client.secrets.kv.v2.read_secret_version(
            path=parts[1], mount_point=parts[0]
        )["data"]["data"]
        log_access(session["username"], secret_path)
        return jsonify(secret)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    # Previously ran with no ssl_context at all — served plain HTTP despite
    # README/CHANGELOG both claiming HTTPS on :5000. Reuses the same
    # cert/key the host Vault listener already uses (same host, same trust
    # domain, same self-signed CA already gitignored and never committed —
    # see vault-config/certs/) rather than minting a separate pair. This is
    # the "add real TLS" side of the fix, not a docs-only correction: the
    # README's claim is now actually true again.
    tls_cert = os.getenv("FLASK_TLS_CERT", str(Path.home() / "pam-sim/vault-config/certs/vault.crt"))
    tls_key  = os.getenv("FLASK_TLS_KEY", str(Path.home() / "pam-sim/vault-config/certs/vault.key"))
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context=(tls_cert, tls_key))

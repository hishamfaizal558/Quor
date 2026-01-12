from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from services.capture_service import start_capture, stop_capture, get_packets

app = Flask(__name__)
app.secret_key = "change_this_secret_key"

# Demo credentials (later move to DB)
ADMIN_USER = "quor"
ADMIN_PASS = "quor"

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if username == ADMIN_USER and password == ADMIN_PASS:
            session["admin"] = True
            return redirect(url_for("home"))  # Redirect to home page after login
        else:
            return render_template("login.html", error="Invalid credentials")

    return render_template("login.html")

@app.route("/home")
def home():
    if not session.get("admin"):
        return redirect(url_for("login"))
    return render_template("home.html")

# Packet Capture
@app.route("/packet-capture")
def packet_capture():
    if not session.get("admin"):
        return redirect(url_for("login"))
    return render_template("packet_capture.html")

@app.route("/api/start")
def api_start():
    start_capture()
    return jsonify({"status": "started"})

@app.route("/api/stop")
def api_stop():
    stop_capture()
    return jsonify({"status": "stopped"})

@app.route("/api/packets")
def api_packets():
    return jsonify(get_packets())

@app.route("/dashboard")
def dashboard():
    if not session.get("admin"):
        return redirect(url_for("login"))
    return render_template("dashboard.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)

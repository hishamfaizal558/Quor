from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from services.capture_service import start_capture, stop_capture, get_packets
from services.ssh_honeypot import start_honeypot, stop_honeypot, get_logs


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

#honeypot start

@app.route("/honeypot")
def honeypot():
    if not session.get("admin"):
        return redirect(url_for("login"))
    return render_template("honeypot.html")

@app.route("/api/honeypot-data")
def honeypot_data():
    if not session.get("admin"):
        return jsonify({"error": "unauthorized"}), 401
    data = get_attack_data()  # returns list of latest attacks
    return jsonify(data)

@app.route("/api/honeypot/start")
def api_honeypot_start():
    start_honeypot()
    return jsonify({"status": "started"})

@app.route("/api/honeypot/stop")
def api_honeypot_stop():
    stop_honeypot()
    return jsonify({"status": "stopped"})

@app.route("/api/honeypot/logs")
@app.route("/api/honeypot/logs")
def api_honeypot_logs():
    if not session.get("admin"):
        return jsonify({"error": "unauthorized"}), 401

    try:
        # Use your actual get_logs function from ssh_honeypot service
        logs = get_logs()  

        # Ensure all fields exist for frontend
        formatted_logs = [
            {
                "username": log.get("username", "-"),
                "password": log.get("password", "-"),
                "ip": log.get("ip", "-"),
                "time": log.get("time", "-")
            } for log in logs
        ]

        return jsonify(formatted_logs)
    except Exception as e:
        print("Error fetching logs:", e)
        return jsonify({"error": "failed to fetch logs"}), 500


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)


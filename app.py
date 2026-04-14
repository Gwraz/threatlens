from flask import Flask, render_template, request, redirect
import requests
import pickle
import re
import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime

app = Flask(__name__)

# Load ML Model
vector = pickle.load(open("vectorizer.pkl", "rb"))
model = pickle.load(open("phishing.pkl", "rb"))

# Discord Webhook URL
DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/1493577257862692986/s--pRud7EHLaUv0E3BYtAHILbDi5GwSexGlKI6gIq04IYPHU8raHpxKITihwJ_AAD7VN"


# ---------------- SSL CHECK FUNCTION ----------------
def get_ssl_info(url):
    try:
        hostname = urlparse(url).netloc
        if hostname == "":
            hostname = url

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        issued_to = dict(x[0] for x in cert['subject'])['commonName']
        issued_by = dict(x[0] for x in cert['issuer'])['commonName']
        expiry_date = cert['notAfter']

        expiry_datetime = datetime.strptime(expiry_date, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_datetime - datetime.utcnow()).days

        return {
            "status": "Valid SSL Certificate",
            "issued_to": issued_to,
            "issued_by": issued_by,
            "expiry_date": expiry_date,
            "days_left": days_left
        }

    except Exception:
        return {
            "status": "No SSL / Invalid SSL",
            "issued_to": "Unknown",
            "issued_by": "Unknown",
            "expiry_date": "N/A",
            "days_left": "Unknown"
        }


# ---------------- MAIN ROUTE ----------------
@app.route("/", methods=["GET", "POST"])
def index():
    predict = None
    ssl_info = None
    is_phishing = False

    if request.method == "POST":

        # CONTACT FORM
        if "message" in request.form:
            name = request.form.get("name")
            email = request.form.get("email")
            message = request.form.get("message")

            discord_data = {
                "embeds": [
                    {
                        "title": "📩 New Contact Message",
                        "description": f"**Name:** {name}\n**Email:** {email}\n**Message:** {message}",
                        "footer": {
                            "text": "ThreatLens Contact System"
                        }
                    }
                ]
            }

            requests.post(DISCORD_WEBHOOK_URL, json=discord_data)
            return redirect("/")

        # URL SCAN FORM
        if "url" in request.form:
            url = request.form["url"]

            url = re.sub(r"^https?:\/\/", "", url)
            sample = vector.transform([url]).toarray()
            result = model.predict(sample)[0]

            if result == "bad":
                predict = "Warning: Phishing Website Detected"
                is_phishing = True
            else:
                predict = "This is a Safe Website"

            ssl_info = get_ssl_info("https://" + url)

    return render_template(
        "index.html",
        predict=predict,
        ssl_info=ssl_info,
        is_phishing=is_phishing
    )


# ---------------- RUN APP ----------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)

from flask import Flask, request, render_template_string
from urllib.parse import urlparse
import ipaddress

app = Flask(__name__)

scan_history = []

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>PhishGuard | URL Security Scanner</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: #0b1120;
            color: #e5e7eb;
            font-family: Arial, sans-serif;
        }

        header {
            background: #111c30;
            padding: 22px 8%;
            border-bottom: 1px solid #26354c;
        }

        header h2 {
            color: #22c55e;
            margin: 0;
        }

        .container {
            max-width: 1050px;
            margin: 45px auto;
            padding: 20px;
        }

        .hero {
            text-align: center;
            margin-bottom: 35px;
        }

        .hero h1 {
            font-size: 38px;
            margin-bottom: 10px;
        }

        .hero span {
            color: #22c55e;
        }

        .hero p {
            color: #94a3b8;
        }

        .scanner {
            background: #172338;
            border: 1px solid #293c57;
            border-radius: 14px;
            padding: 30px;
        }

        input {
            width: 100%;
            padding: 17px;
            background: #0b1120;
            border: 1px solid #40516b;
            border-radius: 8px;
            color: white;
            font-size: 16px;
            outline: none;
        }

        input:focus {
            border-color: #22c55e;
        }

        button {
            margin-top: 16px;
            width: 100%;
            padding: 15px;
            background: #16a34a;
            color: white;
            font-size: 16px;
            font-weight: bold;
            border: none;
            border-radius: 8px;
            cursor: pointer;
        }

        button:hover {
            background: #15803d;
        }

        .result, .history {
            margin-top: 25px;
            background: #172338;
            border: 1px solid #293c57;
            border-radius: 12px;
            padding: 25px;
        }

        .risk {
            font-size: 23px;
            font-weight: bold;
        }

        .high {
            color: #ef4444;
        }

        .medium {
            color: #f59e0b;
        }

        .low {
            color: #22c55e;
        }

        .reason {
            background: #0b1120;
            padding: 12px;
            border-radius: 7px;
            margin: 8px 0;
            color: #cbd5e1;
        }

        .muted {
            color: #94a3b8;
        }

        footer {
            text-align: center;
            color: #64748b;
            padding: 30px;
        }
    </style>
</head>

<body>

<header>
    <h2>🛡️ PhishGuard</h2>
</header>

<div class="container">

    <div class="hero">
        <h1>Website <span>Security Scanner</span></h1>
        <p>Check URLs for common phishing indicators.</p>
    </div>

    <div class="scanner">
        <h2>🔍 Scan a Website URL</h2>

        <form method="POST">
            <input
                type="text"
                name="url"
                placeholder="https://example.com"
                value="{{ scanned_url or '' }}"
                required
            >

            <button type="submit">SCAN URL</button>
        </form>
    </div>

    {% if result %}
    <div class="result">
        <h2>Scan Result</h2>

        <p class="risk {{ risk_class }}">{{ result }}</p>

        <p>Risk Score: <strong>{{ score }}/100</strong></p>

        <p class="muted">Scanned URL: {{ scanned_url }}</p>

        <h3>Detection Details</h3>

        {% for reason in reasons %}
            <div class="reason">⚠ {{ reason }}</div>
        {% endfor %}

        {% if not reasons %}
            <div class="reason">
                No basic warning indicators were detected.
            </div>
        {% endif %}

        <p class="muted">
            This is a heuristic assessment, not a guarantee of safety.
        </p>
    </div>
    {% endif %}

    <div class="history">
        <h2>🕒 Recent Scan History</h2>

        {% if history %}
            {% for item in history %}
                <div class="reason">
                    {{ item.url }} — {{ item.result }}
                    ({{ item.score }}/100)
                </div>
            {% endfor %}
        {% else %}
            <p class="muted">No scans performed yet.</p>
        {% endif %}
    </div>

</div>

<footer>
    PhishGuard | Cybersecurity Project
</footer>

</body>
</html>
"""


def analyse_url(url):

    score = 0
    reasons = []

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    if parsed.scheme not in ("http", "https") or not hostname:
        return 0, ["Invalid website URL"], "INVALID", "medium"

    if parsed.scheme != "https":
        score += 15
        reasons.append("Website does not use HTTPS")

    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("Website uses an IP address")
    except ValueError:
        pass

    if "@" in url:
        score += 20
        reasons.append("URL contains an @ symbol")

    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL")

    if hostname.count(".") >= 4:
        score += 15
        reasons.append("Unusually many subdomains")

    if "-" in hostname:
        score += 10
        reasons.append("Domain contains hyphens")

    if "xn--" in hostname.lower():
        score += 20
        reasons.append("Domain contains encoded characters (punycode)")

    suspicious_words = [
        "login", "verify", "password", "free-gift",
        "account", "secure", "update", "banking"
    ]

    if any(word in url.lower() for word in suspicious_words):
        score += 15
        reasons.append("Contains suspicious keywords")

    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly"
    ]

    if hostname.lower() in shorteners:
        score += 20
        reasons.append("Uses a URL shortening service")

    score = min(score, 100)

    if score >= 50:
        result = "HIGH RISK"
        risk_class = "high"
    elif score >= 25:
        result = "MEDIUM RISK"
        risk_class = "medium"
    else:
        result = "LOW RISK"
        risk_class = "low"

    return score, reasons, result, risk_class


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    score = 0
    reasons = []
    risk_class = ""
    scanned_url = None

    if request.method == "POST":

        scanned_url = request.form.get("url", "").strip()

        if len(scanned_url) > 2048:
            result = "INVALID URL"
            reasons = ["URL is too long to scan."]
            risk_class = "medium"

        else:
            score, reasons, result, risk_class = analyse_url(
                scanned_url
            )

        scan_history.insert(0, {
            "url": scanned_url,
            "result": result,
            "score": score
        })

        del scan_history[10:]

    return render_template_string(
        HTML,
        result=result,
        score=score,
        reasons=reasons,
        risk_class=risk_class,
        scanned_url=scanned_url,
        history=scan_history
    )


if __name__ == "__main__":
    app.run(debug=True)

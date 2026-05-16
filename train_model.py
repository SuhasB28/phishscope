from flask import Flask, render_template, request, jsonify
import re
import pickle
import numpy as np
from scipy.sparse import hstack, csr_matrix

app = Flask(__name__)

# =========================
# CONFIG
# =========================

PHISHING_KEYWORDS = [
    "urgent", "suspended", "verify", "click here", "confirm", "winner",
    "congratulations", "locked", "immediate", "alert", "won", "prize",
    "claim", "free", "limited time", "act now", "warning", "update payment",
    "unusual activity", "security breach", "expire", "terminate", "penalty",
    "approved", "unclaimed", "restricted", "authorize", "reactivate"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".tk", ".ml", ".gq", ".cf",
    ".ru", ".pw", ".top", ".click"
]

# =========================
# LOAD MODEL
# =========================

with open("model/model.pkl", "rb") as f:
    model = pickle.load(f)

with open("model/tfidf.pkl", "rb") as f:
    tfidf = pickle.load(f)

with open("model/results.pkl", "rb") as f:
    results = pickle.load(f)


# =========================
# FEATURE EXTRACTION
# =========================

def extract_features(text):
    t = text.lower()
    urls = re.findall(r'https?://[^\s]+', t)

    return [
        len(urls),
        1 if urls else 0,
        sum(1 for u in urls if any(tld in u for tld in SUSPICIOUS_TLDS)),
        sum(1 for u in urls if len(u) > 50),
        sum(1 for u in urls if re.search(r'\d{1,3}\.\d{1,3}', u)),
        sum(1 for u in urls if any(
            s in u for s in ["bit.ly", "tinyurl", "goo.gl", "ow.ly"]
        )),
        sum(1 for kw in PHISHING_KEYWORDS if kw in t),
        1 if "!" in text else 0,
        text.count("!"),
        1 if (
            sum(1 for c in text if c.isupper()) /
            max(len(text), 1)
        ) > 0.35 else 0,
        len(text),
        len(text.split()),
        sum(1 for c in text if c.isdigit())
    ]


def get_details(text):
    t = text.lower()
    urls = re.findall(r'https?://[^\s]+', t)

    return {
        "urls": urls,
        "suspicious_tlds": [
            u for u in urls
            if any(tld in u for tld in SUSPICIOUS_TLDS)
        ],
        "shorteners": [
            u for u in urls
            if any(s in u for s in ["bit.ly", "tinyurl", "goo.gl"])
        ],
        "keywords": [
            kw for kw in PHISHING_KEYWORDS if kw in t
        ],
        "exclamations": text.count("!"),
        "caps_ratio": (
            sum(1 for c in text if c.isupper()) /
            max(len(text), 1)
        )
    }


# =========================
# ROUTES
# =========================

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict():

    data = request.get_json()
    email_text = data.get("email", "").strip()

    if not email_text:
        return jsonify({
            "error": "Please enter email content."
        })

    manual_features = np.array([
        extract_features(email_text)
    ])

    tfidf_features = tfidf.transform([email_text])

    combined = hstack([
        tfidf_features,
        csr_matrix(manual_features)
    ])

    prediction = model.predict(combined)[0]
    probabilities = model.predict_proba(combined)[0]

    confidence = float(max(probabilities) * 100)
    safe_prob = float(probabilities[0] * 100)
    phishing_prob = float(probabilities[1] * 100)

    is_phishing = prediction == 1

    details = get_details(email_text)

    indicators = [
        {
            "name": "URLs Found",
            "value": len(details["urls"]),
            "flagged": len(details["urls"]) > 0
        },
        {
            "name": "Suspicious Domains",
            "value": len(details["suspicious_tlds"]),
            "flagged": len(details["suspicious_tlds"]) > 0
        },
        {
            "name": "URL Shorteners",
            "value": len(details["shorteners"]),
            "flagged": len(details["shorteners"]) > 0
        },
        {
            "name": "Phishing Keywords",
            "value": len(details["keywords"]),
            "flagged": len(details["keywords"]) > 1
        },
        {
            "name": "Exclamation Marks",
            "value": details["exclamations"],
            "flagged": details["exclamations"] > 1
        },
        {
            "name": "Caps Ratio",
            "value": f"{details['caps_ratio'] * 100:.0f}%",
            "flagged": details["caps_ratio"] > 0.35
        }
    ]

    model_scores = {
        model_name: round(v["accuracy"] * 100, 1)
        for model_name, v in results.items()
    }

    return jsonify({
        "verdict":
            "PHISHING DETECTED"
            if is_phishing
            else "EMAIL LOOKS SAFE",

        "type":
            "phishing"
            if is_phishing
            else "safe",

        "confidence": round(confidence, 1),
        "safe_probability": round(safe_prob, 1),
        "phishing_probability": round(phishing_prob, 1),

        "urls": details["urls"],
        "keywords": details["keywords"],
        "indicators": indicators,
        "model_scores": model_scores
    })


if __name__ == "__main__":
    app.run(debug=True)
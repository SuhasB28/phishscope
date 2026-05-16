from flask import Flask, render_template, request, jsonify
import pickle
import re
import numpy as np
from scipy.sparse import hstack, csr_matrix

app = Flask(__name__)

# =====================================
# LOAD MODELS
# =====================================

with open("model/model.pkl", "rb") as f:
    model = pickle.load(f)

with open("model/tfidf.pkl", "rb") as f:
    tfidf = pickle.load(f)

with open("model/results.pkl", "rb") as f:
    results = pickle.load(f)

print("✅ Model loaded successfully.")


# =====================================
# CONFIG
# =====================================

PHISHING_KEYWORDS = [
    "urgent",
    "verify",
    "winner",
    "free",
    "claim",
    "click here",
    "confirm",
    "immediately",
    "limited time",
    "suspended",
    "security alert",
    "payment failed",
    "online now",
    "video chat",
    "exclusive"
]

SUSPICIOUS_TLDS = [
    ".xyz",
    ".tk",
    ".ml",
    ".gq",
    ".cf",
    ".ru"
]

ADULT_OR_SPAM_DOMAINS = [
    "fanvue",
    "onlyfans",
    "telegram",
    "whatsapp",
    "bit.ly",
    "tinyurl"
]


# =====================================
# FEATURE EXTRACTION
# =====================================

def extract_features(text):

    t = text.lower()

    urls = re.findall(
        r'https?://[^\s]+',
        t
    )

    features = [

    len(urls),

    1 if urls else 0,

    sum(
        1 for u in urls
        if any(
            tld in u
            for tld
            in SUSPICIOUS_TLDS
        )
    ),

    sum(
        1 for u in urls
        if len(u) > 50
    ),

    sum(
        1 for u in urls
        if re.search(
            r'\d{1,3}\.\d{1,3}',
            u
        )
    ),

    sum(
        1 for u in urls
        if any(
            short in u
            for short in [
                "bit.ly",
                "tinyurl",
                "goo.gl",
                "ow.ly"
            ]
        )
    ),

    sum(
        1 for keyword
        in PHISHING_KEYWORDS
        if keyword in t
    ),

    # FEATURE 8
    1 if "!" in text else 0,

    # FEATURE 9
    text.count("!"),

    # FEATURE 10
    1 if (
        sum(
            1
            for c in text
            if c.isupper()
        ) / max(len(text), 1)
    ) > 0.35 else 0,

    # FEATURE 11
    len(text),

    # FEATURE 12
    len(text.split()),

    # FEATURE 13
    sum(
        1
        for c in text
        if c.isdigit()
    )
]

    return features


def get_details(text):

    t = text.lower()

    urls = re.findall(
        r'https?://[^\s]+',
        t
    )

    return {
        "urls": urls,

        "keywords": [
            keyword
            for keyword
            in PHISHING_KEYWORDS
            if keyword in t
        ],

        "exclamations":
            text.count("!"),

        "caps_ratio":
            round(
                sum(
                    1
                    for c in text
                    if c.isupper()
                )
                / max(len(text), 1),
                2
            )
    }


# =====================================
# ROUTES
# =====================================

@app.route("/")
def home():
    return render_template(
        "index.html"
    )


@app.route(
    "/predict",
    methods=["POST"]
)
def predict():

    data = request.get_json()

    email_text = data.get(
        "email",
        ""
    ).strip()

    if not email_text:

        return jsonify({
            "error":
            "Please enter email content."
        })

    # =====================================
    # MODEL PREDICTION
    # =====================================

    manual_features = np.array([
        extract_features(
            email_text
        )
    ])

    tfidf_features = tfidf.transform([
        email_text
    ])

    combined_features = hstack([
        tfidf_features,
        csr_matrix(
            manual_features
        )
    ])

    prediction = model.predict(
        combined_features
    )[0]

    probabilities = (
        model.predict_proba(
            combined_features
        )[0]
    )

    confidence = round(
        max(probabilities) * 100,
        1
    )

    is_phishing = (
        prediction == 1
    )

    # =====================================
    # DETAILS
    # =====================================

    details = get_details(
        email_text
    )

    text_lower = (
        email_text.lower()
    )

    risk_score = 0

    # URL risk
    if len(details["urls"]) > 0:
        risk_score += 1

    # suspicious keywords
    suspicious_words = [
        "chat",
        "online now",
        "video chat",
        "click",
        "claim",
        "verify",
        "urgent",
        "winner",
        "free",
        "exclusive",
        "prize"
    ]

    for word in suspicious_words:
        if word in text_lower:
            risk_score += 1

    # spam domains
    for domain in ADULT_OR_SPAM_DOMAINS:
        if domain in text_lower:
            risk_score += 2

    # sanity override
    if risk_score >= 3:
        is_phishing = True

    verdict = (
        "PHISHING DETECTED"
        if is_phishing
        else
        "EMAIL LOOKS SAFE"
    )

    email_type = (
        "phishing"
        if is_phishing
        else "safe"
    )

    indicators = [

        {
            "name":
            "URLs Found",

            "value":
            len(
                details["urls"]
            ),

            "flagged":
            len(
                details["urls"]
            ) > 0
        },

        {
            "name":
            "Keywords",

            "value":
            len(
                details["keywords"]
            ),

            "flagged":
            len(
                details["keywords"]
            ) > 1
        },

        {
            "name":
            "Exclamation Marks",

            "value":
            details[
                "exclamations"
            ],

            "flagged":
            details[
                "exclamations"
            ] > 1
        },

        {
            "name":
            "Caps Ratio",

            "value":
            f"{details['caps_ratio'] * 100:.0f}%",

            "flagged":
            details[
                "caps_ratio"
            ] > 0.35
        }

    ]

    model_scores = {
        name:
        round(
            value[
                "accuracy"
            ] * 100,
            1
        )
        for name, value
        in results.items()
    }

    return jsonify({

        "verdict":
            verdict,

        "type":
            email_type,

        "confidence":
            confidence,

        "urls":
            details["urls"],

        "keywords":
            details[
                "keywords"
            ],

        "indicators":
            indicators,

        "model_scores":
            model_scores
    })


# =====================================
# RUN APP
# =====================================

if __name__ == "__main__":

    print(
        "Starting Flask server..."
    )

    app.run(
        debug=True,
        port=5000
    )
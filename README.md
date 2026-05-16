# 🛡️ PhishScope — Phishing Email Detection System

PhishScope is an ML-powered phishing email detection web app that classifies emails as **Phishing** or **Safe** using **Scikit-learn**, **TF-IDF**, handcrafted phishing indicators, and a modern Flask-based frontend.

---

## 🚀 Features

- **Real-time phishing detection**
- **TF-IDF text analysis** (500 features + bigrams)
- **13 handcrafted email features**
  - URL count
  - Suspicious domains
  - URL shorteners
  - Phishing keywords
  - Capitalization ratio
  - Exclamation detection
  - Numeric patterns
- **3 ML models compared**
  - Random Forest
  - Logistic Regression
  - Naive Bayes
- **Risk override layer**
  - Improves robustness against punctuation tricks
  - Handles suspicious links and phishing wording
- **Premium web interface**
  - Dark Linear-inspired UI
  - Real-time classification
  - Confidence score
  - Threat indicators
  - URL analysis

---

## 🧠 Tech Stack

| Component | Technology |
|------------|-------------|
| Backend | Flask |
| ML | Scikit-learn |
| NLP | TF-IDF Vectorizer |
| Frontend | HTML, CSS, JavaScript |
| Data Processing | Pandas, NumPy |
| Sparse Features | SciPy |

---

## 📁 Project Structure

```txt
phishing-email-detector/
│
├── dataset/
│
├── model/
│   ├── model.pkl
│   ├── tfidf.pkl
│   └── results.pkl
│
├── static/
│   ├── style.css
│   └── app.js
│
├── templates/
│   └── index.html
│
├── train_model.py
├── app.py
├── requirements.txt
└── README.md
```

---

## ⚙️ Installation

### 1. Clone Repository

```bash
git clone <your-repo-url>
cd phishing-email-detector
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Train the Model

```bash
python train_model.py
```

This automatically creates:

```txt
model/
├── model.pkl
├── tfidf.pkl
└── results.pkl
```

---

## ▶️ Run the Web App

Start Flask server:

```bash
python app.py
```

App runs at:

```txt
http://127.0.0.1:5000
```

---

## 📊 Example Inputs

### Phishing Example

```txt
URGENT: Your account has been suspended.
Verify immediately:
http://bit.ly/account-check
```

### Safe Example

```txt
Hi team,

The meeting has been moved to 3 PM tomorrow.

Regards,
Suhas
```

---

## 📌 Model Design

PhishScope combines:

1. **Machine Learning Classification**
   - TF-IDF vectorization
   - Random Forest classification

2. **Phishing Heuristics**
   - Suspicious keywords
   - Link analysis
   - Spam/adult domain detection
   - Risk scoring

This hybrid approach improves robustness against minor text manipulations.

## 📄 License

import joblib
from model.feature_extractor import extract_features, explain_features

MODEL_PATH = "C:/Users/Muhammad Asim/Desktop/phishing-detector/backend/model/phishing_model.pkl"

model = joblib.load(MODEL_PATH)


def analyze_url(url: str):
    """Analyze the URL using the ML model and return detailed analysis."""
    feats = extract_features(url)

    try:
        proba = model.predict_proba([feats])[0][1]
    except AttributeError:
        prediction = model.predict([feats])[0]
        proba = 1.0 if prediction == 1 else 0.0

    result = "Phishing" if proba >= 0.5 else "Safe"
    reasons = explain_features(url)

    return {
        "url": url,
        "result": result,
        "score": round(float(proba) * 100, 2),
        "reasons": reasons,
    }


def check_url(url: str) -> str:
    """Backward compatibility method for simple result usage."""
    return analyze_url(url)["result"]

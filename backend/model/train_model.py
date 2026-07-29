import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load dataset
dataset_path = os.path.join(BASE_DIR, "dataset.csv")
data = pd.read_csv(dataset_path)
print("Dataset size:", data.shape)
print("Label distribution:\n", data["label"].value_counts())


# Columns
X = data["url"]
y = data["label"]  # 0 = safe, 1 = malicious

# Vectorizer
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2
)

X_vec = vectorizer.fit_transform(X)

# Train/Test split
X_train, X_test, y_train, y_test = train_test_split(
    X_vec, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)


# XGBoost Model
model = XGBClassifier(
    n_estimators=100,
    max_depth=3,
    learning_rate=0.1,
    subsample=1.0,
    colsample_bytree=1.0,
    eval_metric='logloss',
    random_state=42
)


# 🔥 TRAIN MODEL
model.fit(X_train, y_train)

# 🔍 EVALUATION
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print("🎯 Model Accuracy:", accuracy)
print("\n📊 Classification Report:\n")
print(classification_report(y_test, y_pred))

# 💾 SAVE MODEL & VECTORIZER
joblib.dump(model, os.path.join(BASE_DIR, "phishing_model.pkl"))
joblib.dump(vectorizer, os.path.join(BASE_DIR, "vectorizer.pkl"))

print("✅ XGBoost Model & Vectorizer trained and saved successfully")
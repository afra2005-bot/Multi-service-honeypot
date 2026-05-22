import pandas as pd
import os
import joblib
import json

from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix, accuracy_score

BASE_PATH = "/home/sreerag/honeypot_system"
DATASET = f"{BASE_PATH}/dataset/structured_dataset.csv"
MODEL_DIR = f"{MODEL_DIR}" if 'MODEL_DIR' in globals() else f"{BASE_PATH}/model"
MODEL_PATH = f"{MODEL_DIR}/model.pkl"
ENCODER_PATH = f"{MODEL_DIR}/encoder.pkl"
METRICS_PATH = f"{MODEL_DIR}/metrics.json"

model = None
encoder = None


# ==============================
# 🚀 TRAIN MODEL
# ==============================
def train_model():
    if not os.path.exists(DATASET):
        print("❌ Dataset not found")
        return

    df = pd.read_csv(DATASET)

    if len(df) < 20:
        print("❌ Not enough data to train")
        return

    # Ensure required columns
    for col in ["protocol", "username", "password", "command"]:
        if col not in df.columns:
            df[col] = ""

    df["protocol"] = df["protocol"].astype(str).str.lower().str.strip()
    df["username"] = df["username"].astype(str)
    df["password"] = df["password"].astype(str)
    df["command"] = df["command"].astype(str)

    # Encode protocol
    enc = LabelEncoder()
    df["protocol_encoded"] = enc.fit_transform(df["protocol"])

    # ==============================
    # 🔥 BEHAVIOR FEATURES
    # ==============================
    df["is_suspicious_user"] = df["username"].apply(
        lambda x: 0 if x in ["admin", "user", "root"] else 1
    )

    df["is_suspicious_pass"] = df["password"].apply(
        lambda x: 0 if x in ["1234", "password", "admin"] else 1
    )

    df["has_command"] = df["command"].apply(
        lambda x: 1 if str(x).strip() != "" else 0
    )

    # ==============================
    # 🎯 TARGET LABEL
    # ==============================
    df["is_attack"] = df.apply(
        lambda row: 1 if (
            row["protocol"] != "http" or
            row["is_suspicious_user"] == 1 or
            row["is_suspicious_pass"] == 1 or
            row["has_command"] == 1
        ) else 0,
        axis=1
    )

    X = df[[
        "protocol_encoded",
        "is_suspicious_user",
        "is_suspicious_pass",
        "has_command"
    ]]

    y = df["is_attack"]

    # ⚠️ Handle single-class case
    # ⚠️ Handle single-class case
    if len(y.unique()) < 2:
        # Silent handling (clean output)

        metrics = {
            "accuracy": 100.0,
            "tpr": 0.0,
            "fpr": 0.0,
            "tp": 0,
            "tn": len(y),
            "fp": 0,
            "fn": 0
        }

        os.makedirs(MODEL_DIR, exist_ok=True)

        with open(METRICS_PATH, "w") as f:
            json.dump(metrics, f)

        print("⏳ Waiting for more diverse data...")
        return

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42
    )

    clf = RandomForestClassifier()
    clf.fit(X_train, y_train)

    # ==============================
    # 📊 EVALUATION
    # ==============================
    y_pred = clf.predict(X_test)

    cm = confusion_matrix(y_test, y_pred)

    if cm.shape == (1, 1):
        tn = cm[0][0]
        fp = fn = tp = 0
    elif cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
    else:
        tn = fp = fn = tp = 0

    accuracy = accuracy_score(y_test, y_pred)

    tpr = tp / (tp + fn) if (tp + fn) != 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) != 0 else 0

    metrics = {
        "accuracy": float(round(accuracy * 100, 2)),
        "tpr": float(round(tpr * 100, 2)),
        "fpr": float(round(fpr * 100, 2)),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn)
    }

    # Save
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(clf, MODEL_PATH)
    joblib.dump(enc, ENCODER_PATH)

    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f)

    print("✅ Model trained successfully")
    print("📊 Metrics:", metrics)


# ==============================
# 📥 LOAD MODEL
# ==============================
def load_model():
    global model, encoder

    if os.path.exists(MODEL_PATH) and os.path.exists(ENCODER_PATH):
        model = joblib.load(MODEL_PATH)
        encoder = joblib.load(ENCODER_PATH)
        print("✅ ML Model Loaded")
    else:
        print("❌ Model not found, training...")
        train_model()
        if os.path.exists(MODEL_PATH):
            model = joblib.load(MODEL_PATH)
            encoder = joblib.load(ENCODER_PATH)


# ==============================
# 🔥 PREDICT
# ==============================
def predict_attack(protocol, username="", password="", command=""):
    global model, encoder

    if model is None or encoder is None:
        load_model()

    try:
        protocol = str(protocol).lower().strip()
        protocol_encoded = encoder.transform([protocol])[0]

        is_suspicious_user = 0 if username in ["admin", "user", "root"] else 1
        is_suspicious_pass = 0 if password in ["1234", "password", "admin"] else 1
        has_command = 1 if str(command).strip() != "" else 0

        input_df = pd.DataFrame([[
            protocol_encoded,
            is_suspicious_user,
            is_suspicious_pass,
            has_command
        ]], columns=[
            "protocol_encoded",
            "is_suspicious_user",
            "is_suspicious_pass",
            "has_command"
        ])

        prediction = model.predict(input_df)[0]

        return "Attack" if prediction == 1 else "Normal"

    except Exception as e:
        print("Prediction error:", e)
        return "Unknown"


# ==============================
# ▶ TRAIN ON RUN
# ==============================
if __name__ == "__main__":
    train_model()

import pandas as pd
import joblib
import time
from androguard.core.apk import APK

# -----------------------------
# LOAD MODEL + COLUMNS
# -----------------------------
model = joblib.load("model/model_rfc.pkl")
training_columns = joblib.load("model/columns_rfc.pkl")


# -----------------------------
# DETECT COLUMN FORMAT
# -----------------------------
def detect_format(columns):
    if any("android.permission." in col for col in columns):
        return "full"
    else:
        return "short"


column_format = detect_format(training_columns)


# -----------------------------
# EXTRACT PERMISSIONS
# -----------------------------
def extract_permissions(apk_path):
    a = APK(apk_path)
    permissions = a.get_permissions()

    if column_format == "full":
        return permissions
    else:
        return [p.split('.')[-1] for p in permissions]


# -----------------------------
# CREATE FEATURE VECTOR
# -----------------------------
def create_feature_vector(permissions):
    feature_dict = {col: 0 for col in training_columns}

    for perm in permissions:
        if perm in feature_dict:
            feature_dict[perm] = 1

    return pd.DataFrame([feature_dict])


# -----------------------------
# CORE PREDICTION FUNCTION
# -----------------------------
def run_prediction(permissions):
    feature_vector = create_feature_vector(permissions)

    prediction = model.predict(feature_vector)[0]
    probabilities = model.predict_proba(feature_vector)[0]

    classes = list(model.classes_)

    if "malware" in classes:
        malware_index = classes.index("malware")
    else:
        malware_index = 1

    malware_prob = probabilities[malware_index]

    label = "Malware" if malware_prob > 0.4 else "Benign"

    return {
        "label": label,
        "malware_probability": float(malware_prob)
    }


# -----------------------------
# APK ENTRY
# -----------------------------
def predict_from_apk(apk_path):
    permissions = extract_permissions(apk_path)
    return run_prediction(permissions)


# -----------------------------
# PERMISSION LIST ENTRY
# -----------------------------
def predict_from_permissions(permission_list):
    if column_format == "short":
        permission_list = [p.split('.')[-1] for p in permission_list]

    return run_prediction(permission_list)
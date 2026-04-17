import pandas as pd
import joblib
import time
from androguard.core.apk import APK

# -----------------------------
# LOAD MODEL + COLUMNS
# -----------------------------
model = joblib.load("/home/ubuntu/bentley-sem-2-group-04/backend-baseline_model/latest_model_release/model_rfc.pkl")
training_columns = joblib.load("/home/ubuntu/bentley-sem-2-group-04/backend-baseline_model/latest_model_release/columns_rfc.pkl")

print("Model loaded")
print("Model classes:", model.classes_)


# -----------------------------
# DETECT COLUMN FORMAT
# -----------------------------
def detect_format(columns):
    # check if dataset uses full permission names
    if any("android.permission." in col for col in columns):
        return "full"
    else:
        return "short"


column_format = detect_format(training_columns)
print("Detected column format:", column_format)


# -----------------------------
# EXTRACT PERMISSIONS
# -----------------------------
def extract_permissions(apk_path):
    a = APK(apk_path)
    permissions = a.get_permissions()

    if column_format == "full":
        # keep full format
        cleaned = permissions
    else:
        # convert to short format
        cleaned = [p.split('.')[-1] for p in permissions]

    return cleaned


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
# PREDICT FUNCTION
# -----------------------------
def predict_apk(apk_path):
    start_time = time.time()

    permissions = extract_permissions(apk_path)
    feature_vector = create_feature_vector(permissions)

    # DEBUG
    active_count = int(feature_vector.sum(axis=1).iloc[0])

    print("\nPermissions:", permissions)
    print("Active feature count:", active_count)

    # Predict
    prediction = model.predict(feature_vector)[0]
    probabilities = model.predict_proba(feature_vector)[0]

    print("Raw prediction:", prediction)
    print("Probabilities:", probabilities)

    # Handle class labels
    classes = list(model.classes_)

    if "malware" in classes:
        malware_index = classes.index("malware")
        malware_prob = probabilities[malware_index]
    else:
        malware_index = 1
        malware_prob = probabilities[malware_index]

    # Threshold
    if malware_prob > 0.4:
        label = "Malware"
    else:
        label = "Benign"

    end_time = time.time()

    print("\n=== RESULT ===")
    print("Final Prediction:", label)
    print("Malware Probability:", round(malware_prob * 100, 2), "%")
    print("Time:", round(end_time - start_time, 3), "seconds")

    return label, malware_prob


# -----------------------------
# RUN
# -----------------------------
if __name__ == "__main__":
    apk_file = "/home/ubuntu/bentley-sem-2-group-04/backend-baseline_model/test/malware_sample.apk"  # change this
    predict_apk(apk_file)
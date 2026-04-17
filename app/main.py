from fastapi import FastAPI, UploadFile, File
from pydantic import BaseModel
from typing import List
import shutil
import os

from app.predictor import predict_from_apk, predict_from_permissions

app = FastAPI(title="Malware Detection API")

# Ensure uploads folder exists
UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


# -----------------------------
# REQUEST MODEL (FOR PERMISSIONS)
# -----------------------------
class PermissionRequest(BaseModel):
    permissions: List[str]


# -----------------------------
# APK ENDPOINT
# -----------------------------
@app.post("/predict/apk")
async def predict_apk(file: UploadFile = File(...)):
    file_path = os.path.join(UPLOAD_DIR, "temp.apk")

    try:
        # Save uploaded file
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        # Run prediction
        result = predict_from_apk(file_path)

        return {
            "status": "success",
            "input_type": "apk",
            "result": result
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }


# -----------------------------
# PERMISSION LIST ENDPOINT
# -----------------------------
@app.post("/predict/permissions")
def predict_permissions(data: PermissionRequest):
    try:
        result = predict_from_permissions(data.permissions)

        return {
            "status": "success",
            "input_type": "permissions",
            "result": result
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }


# -----------------------------
# ROOT ENDPOINT (OPTIONAL)
# -----------------------------
@app.get("/")
def root():
    return {"message": "Malware Detection API is running"}
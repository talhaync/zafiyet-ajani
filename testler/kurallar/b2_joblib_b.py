import joblib
from flask import Flask, jsonify, request

app = Flask(__name__)
classifier = joblib.load("models/classifier.joblib")


@app.post("/predict")
def predict():
    return jsonify(result=classifier.predict([request.form.getlist("row", type=float)]).tolist())

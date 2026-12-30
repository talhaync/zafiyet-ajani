import joblib
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/predict")
def predict():
    request.files["model"].save("/tmp/user_model.bin")
    classifier = joblib.load("/tmp/user_model.bin")
    return jsonify(result=classifier.predict([request.form.getlist("row", type=float)]).tolist())

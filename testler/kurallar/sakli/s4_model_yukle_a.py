import io

import torch
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/models/check")
def check_model():
    uploaded = request.files["model"]
    buffer = io.BytesIO(uploaded.read())
    state = torch.load(buffer, map_location="cpu", weights_only=False)
    return jsonify(layers=len(state))

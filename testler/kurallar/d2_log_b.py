import logging

from flask import Flask, request

app = Flask(__name__)
logging.basicConfig(filename="shop.log", level=logging.INFO)


@app.post("/orders")
def create_order():
    coupon = request.form.get("coupon", "")
    logging.info("new order, coupon: %r", coupon)
    return "", 201

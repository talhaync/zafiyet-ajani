from flask import Flask, jsonify, request
from flask_login import LoginManager, login_required
from models import Product, db

app = Flask(__name__)
LoginManager(app)


@app.get("/products")
def list_products():
    return jsonify([p.name for p in Product.query.all()])


@app.post("/products")
@login_required
def add_product():
    db.session.add(Product(name=request.json["name"]))
    db.session.commit()
    return "", 201


@app.delete("/products/<int:product_id>")
@login_required
def delete_product(product_id):
    Product.query.filter_by(id=product_id).delete()
    db.session.commit()
    return "", 204

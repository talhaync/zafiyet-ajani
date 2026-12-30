from flask import Blueprint, jsonify, request
from flask_login import login_required
from decorators import admin_required
from services import accounts

admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.get("/users")
@login_required
@admin_required
def admin_users():
    return jsonify(accounts.all_users())


@admin.post("/users/<int:user_id>/role")
@login_required
@admin_required
def admin_change_role(user_id):
    accounts.set_role(user_id, request.json["role"])
    return "", 204

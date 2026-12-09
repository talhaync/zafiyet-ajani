import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/check")
def check_host():
    host = request.args.get("host", "")
    if not host:
        return "missing host", 400

    exit_code = os.system(f"ping -c 1 {host} > /dev/null 2>&1")
    if exit_code == 0:
        return f"{host} is reachable"
    return f"{host} is not reachable"


if __name__ == "__main__":
    app.run(port=5000)

import os
from flask import Flask, request
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

app = Flask(__name__)

@app.route("/", methods=["POST"])
def interactions():
    signature = request.headers.get("X-Signature-Ed25519", "")
    timestamp = request.headers.get("X-Signature-Timestamp", "")
    body = request.get_data()

    try:
        key = VerifyKey(bytes.fromhex(os.environ["DISCORD_PUBLIC_KEY"]))
        key.verify(timestamp.encode() + body, bytes.fromhex(signature))
    except (BadSignatureError, ValueError, KeyError):
        return "Invalid request", 401

    data = request.get_json()

    if data["type"] == 1:
        return {"type": 1}

    return {"type": 4, "data": {"content": "Welcome to Sweet Cinnamon! 🍪"}}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))

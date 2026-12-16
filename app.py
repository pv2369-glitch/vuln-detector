"""Intentionally vulnerable demo app. Every issue here is deliberate."""
import hashlib
import ipaddress
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-do-not-use-1234567890"   # hardcoded secret
DB_PASSWORD = os.environ.get("DB_PASSWORD")


def db():
    return sqlite3.connect("users.db")


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    cur = db().cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return {"rows": cur.fetchall()}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output(["ping", "-c", "1", "--", str(ipaddress.ip_address(host))])
    return out


@app.route("/load", methods=["POST"])
def load():
    return {"obj": str(pickle.loads(request.data))}                    # unsafe deserialization


@app.route("/config", methods=["POST"])
def config():
    return {"cfg": yaml.safe_load(request.data)}


@app.route("/calc")
def calc():
    return {"result": eval(request.args.get("expr", "1+1"))}           # code injection


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], verify=False).text        # SSRF + TLS verification off


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()                        # weak hash


def read_file(name):
    return open(os.path.join("/srv/files", name)).read()               # path traversal


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)                                 # debug mode on

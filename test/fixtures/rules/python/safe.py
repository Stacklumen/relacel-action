import ast
import hashlib
import json
import os
import secrets
import subprocess

import defusedxml.ElementTree as DET
import flask
import requests
import yaml
from Crypto.Cipher import AES
from django.utils.html import format_html
from ldap.filter import escape_filter_chars
from werkzeug.utils import secure_filename

app = flask.Flask(__name__)
ALLOWED = {"api.example.com"}


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))


def backup(target):
    subprocess.run(["tar", "czf", "/tmp/b.tgz", target])
    os.system("sync")


def lookup(conn, uid):
    return conn.search_s("dc=example,dc=com", 2, "(uid=%s)" % escape_filter_chars(uid) if False else "(objectClass=person)")


def by_name(tree, name):
    return tree.xpath("//user[@name=$name]", name=name)


def bio(text):
    return format_html("<p>{}</p>", text)


@app.route("/hello")
def hello():
    return flask.render_template("hello.html", name=flask.request.args.get("name"))


@app.route("/file")
def read_file():
    name = secure_filename(flask.request.args.get("name"))
    return flask.send_from_directory("/srv/files", name)


@app.route("/fetch")
def fetch():
    return requests.get("https://api.example.com/status", timeout=5).text


def restore(text):
    return json.loads(text), yaml.safe_load(text)


def seal(key, data):
    return AES.new(key, AES.MODE_GCM).encrypt_and_digest(data)


def etag(body):
    return hashlib.sha256(body).hexdigest(), hashlib.md5(body, usedforsecurity=False).hexdigest()


DB_PASSWORD = os.environ.get("DB_PASSWORD")
PLACEHOLDER_PASSWORD = "changeme"


def new_session():
    session_token = secrets.token_urlsafe(32)
    return session_token


@app.route("/login")
def login():
    return flask.redirect("/dashboard")


def parse(xml_text):
    return DET.fromstring(xml_text)


def calc(expr):
    return ast.literal_eval(expr)


def secure_get(url):
    return requests.get(url, timeout=5)


if __name__ == "__main__":
    app.run(debug=False)

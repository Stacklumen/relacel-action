import hashlib
import os
import pickle
import random
import subprocess
import xml.etree.ElementTree as ET
import xml.sax
import xml.sax.handler

import flask
import ldap
import requests
import yaml
from Crypto.Cipher import AES, DES
from django.utils.safestring import mark_safe
from lxml import etree

app = flask.Flask(__name__)


def find_user(cur, name):
    # ruleid: relacel.python.sql-injection.formatted-query
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: relacel.python.sql-injection.formatted-query
    cur.execute("SELECT * FROM users WHERE id = %s" % name)


def backup(target):
    # ruleid: relacel.python.command-injection.shell-true
    subprocess.run("tar czf /tmp/b.tgz " + target, shell=True)
    # ruleid: relacel.python.command-injection.os-system
    os.system("ping -c 1 " + target)


def lookup(conn, uid):
    # ruleid: relacel.python.ldap-injection.formatted-filter
    return conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={uid})")


def by_name(tree, name):
    # ruleid: relacel.python.xpath-injection.formatted-expression
    return tree.xpath(f"//user[@name='{name}']")


def bio(text):
    # ruleid: relacel.python.xss.mark-safe-unescaped
    return mark_safe("<p>" + text + "</p>")


@app.route("/hello")
def hello():
    name = flask.request.args.get("name")
    # ruleid: relacel.python.xss.render-template-string
    return flask.render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/file")
def read_file():
    name = flask.request.args.get("name")
    # ruleid: relacel.python.path-traversal.open-request-path
    with open("/srv/files/" + name) as f:
        return f.read()


@app.route("/fetch")
def fetch():
    url = flask.request.args.get("url")
    # ruleid: relacel.python.ssrf.request-url
    return requests.get(url).text


def restore(blob, text):
    # ruleid: relacel.python.deserialization.pickle-load
    state = pickle.loads(blob)
    # ruleid: relacel.python.deserialization.yaml-unsafe-load
    config = yaml.load(text, Loader=yaml.Loader)
    return state, config


def seal(key, data):
    # ruleid: relacel.python.weak-crypto.broken-cipher
    old = DES.new(key, DES.MODE_CBC)
    # ruleid: relacel.python.weak-crypto.broken-cipher
    ecb = AES.new(key, AES.MODE_ECB)
    return old, ecb


def password_digest(password):
    # ruleid: relacel.python.weak-hash.md5-sha1
    return hashlib.md5(password.encode()).hexdigest()


# ruleid: relacel.python.hardcoded-credentials.assigned-secret
DB_PASSWORD = "hunter2-production"


def new_session():
    # ruleid: relacel.python.insecure-randomness.random-for-secret
    session_token = random.getrandbits(128)
    return session_token


@app.route("/login")
def login():
    nxt = flask.request.args.get("next")
    # ruleid: relacel.python.open-redirect.redirect-to-request
    return flask.redirect(nxt)


def parse(xml_text):
    # ruleid: relacel.python.xxe.unsafe-xml-parser
    parser = etree.XMLParser(resolve_entities=True)
    reader = xml.sax.make_parser()
    # ruleid: relacel.python.xxe.unsafe-xml-parser
    reader.setFeature(xml.sax.handler.feature_external_ges, True)
    # The standard library's parser does not read external entities: not a finding.
    return ET.fromstring(xml_text), parser, reader


def calc(expr):
    # ruleid: relacel.python.code-injection.eval-exec
    return eval(expr)


def insecure_get(url):
    # ruleid: relacel.python.tls-verification-disabled.verify-false
    return requests.get(url, verify=False)


if __name__ == "__main__":
    # ruleid: relacel.python.debug-enabled.flask-debug
    app.run(debug=True)

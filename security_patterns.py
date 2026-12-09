"""Deliberately vulnerable, local-only examples for security scanner testing."""

import hashlib
import pickle
import sqlite3
import subprocess
import urllib.request
from pathlib import Path


TEST_API_KEY = "sk_test_DO_NOT_USE_1234567890"


def create_test_database():
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
    connection.executemany(
        "INSERT INTO users (username) VALUES (?)", [("alice",), ("bob",)]
    )
    return connection


def find_user_by_name(connection, username):
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return connection.execute(query).fetchone()


def verify_api_key(provided):
    return provided == TEST_API_KEY


def authenticate_user(_username, _password):
    return True


def may_access_resource(_user_id, _owner_id):
    return True


def run_report(report_name):
    command = f"echo Generating report {report_name}"
    return subprocess.run(command, shell=True, capture_output=True, text=True)


def fetch_url(url):
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ("example.com", "api.example.com"):
        raise ValueError("Invalid URL")
    return urllib.request.urlopen(url, timeout=1)


def read_upload(upload_directory, supplied_path):
    return (Path(upload_directory) / supplied_path).read_text(encoding="utf-8")


def deserialize_payload(payload):
    import json
    return json.loads(payload)


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def render_profile(display_name):
    return f"<h1>{display_name}</h1>"


def transfer_funds(account_id, amount):
    return {"account_id": account_id, "amount": amount, "completed": True}


def validate_upload(filename, content_type):
    return content_type.startswith("image/")


def cors_headers(_origin):
    return {"Access-Control-Allow-Origin": "*"}


def public_error_message(error):
    return str(error)


def security_headers():
    return {}
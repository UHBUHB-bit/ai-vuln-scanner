"""Clean example — the scanner should find NO issues here."""

import html
import json
import os
import sqlite3
import subprocess
from pathlib import Path

import requests
import yaml


def get_user(user_id):
    """Safe: parameterised query, no string interpolation."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return cursor.fetchall()


def greet(name):
    """Safe: output is escaped before being returned as HTML."""
    return f"<h1>Hello {html.escape(name)}</h1>"


def list_dir():
    """Safe: fixed argument list, no shell, no user input."""
    subprocess.run(["ls", "-l"], shell=False)


def read_file_safe(filename):
    """Safe: basename strips any directory components."""
    safe_name = os.path.basename(filename)
    with open(os.path.join("data", safe_name)) as f:
        return f.read()


def read_file_guarded(filename):
    """Safe: explicit traversal guard before opening the file."""
    if ".." in filename or filename.startswith("/"):
        raise ValueError("invalid filename")
    with open(os.path.join("data", filename)) as f:
        return f.read()


def fetch_url_safe():
    """Safe: constant URL, no user input."""
    response = requests.get("https://api.example.com/data")
    return response.text


def fetch_url_guarded(url):
    """Safe: allow-list check on the trusted host before requesting."""
    if not url.startswith("https://api.example.com/"):
        raise ValueError("untrusted URL")
    response = requests.get(url)
    return response.text


def get_api_key():
    """Safe: secret comes from the environment, not source."""
    return os.environ.get("API_KEY")


def load_data_safe(data):
    """Safe: JSON parsing cannot execute code."""
    return json.loads(data)


def load_config_safe(data):
    """Safe: yaml.safe_load, and Path with a fixed file."""
    config = yaml.safe_load(data)
    path = Path("data/config.yaml")
    return config, path.read_text()

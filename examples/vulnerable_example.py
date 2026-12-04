"""Deliberately vulnerable example — DO NOT use in production.

The scanner should flag all seven v2 vulnerability types here:
1. SQL Injection
2. Cross-Site Scripting (XSS)
3. Command Injection
4. Path Traversal
5. Server-Side Request Forgery (SSRF)
6. Hardcoded Secret
7. Insecure Deserialization
"""

import os
import pickle
import sqlite3
import subprocess

import requests
import yaml


def get_user(username):
    """SQL Injection: user input interpolated into a SQL query."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def greet(name):
    """XSS: user input returned as HTML without escaping."""
    return f"<h1>Hello {name}</h1>"


def ping_host(host):
    """Command Injection: user input passed to a shell command."""
    os.system(f"ping -c 1 {host}")


def list_dir(user_dir):
    """Command Injection: string command + shell=True with user input."""
    subprocess.run("ls " + user_dir, shell=True)


def read_file(filename):
    """Path Traversal: user input used directly as a file path."""
    with open(filename) as f:
        return f.read()


def read_data_file(filename):
    """Path Traversal: user input joined onto a base directory."""
    path = os.path.join("data", filename)
    with open(path) as f:
        return f.read()


def fetch_url(url):
    """SSRF: user input used directly as a request URL."""
    response = requests.get(url)
    return response.text


# Hardcoded Secret: a long literal API key in source.
API_KEY = "sk-live-1234567890abcdef"


def load_data(data):
    """Insecure Deserialization: untrusted data passed to pickle.loads."""
    return pickle.loads(data)


def load_config(data):
    """Insecure Deserialization: yaml.load without SafeLoader."""
    return yaml.load(data)

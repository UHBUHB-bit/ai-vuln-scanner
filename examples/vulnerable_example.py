"""Deliberately vulnerable example — DO NOT use in production.

The scanner should flag all three v1 vulnerability types here:
1. SQL Injection
2. Cross-Site Scripting (XSS)
3. Command Injection
"""

import os
import sqlite3
import subprocess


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

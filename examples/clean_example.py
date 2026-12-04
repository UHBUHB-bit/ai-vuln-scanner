"""Clean example — the scanner should find NO issues here."""

import html
import sqlite3
import subprocess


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

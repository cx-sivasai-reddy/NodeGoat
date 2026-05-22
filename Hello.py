# vulnerable_web.py
import sqlite3
import subprocess
import os
from flask import Flask, request, render_template_string

app = Flask(__name__)

# CWE-89: SQL Injection
@app.route('/user')
def get_user():
    username = request.args.get('username')
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Direct string interpolation — injectable
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return str(cursor.fetchall())

# CWE-78: OS Command Injection
@app.route('/ping')
def ping():
    host = request.args.get('host')
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return result

# CWE-79: Reflected XSS
@app.route('/greet')
def greet():
    name = request.args.get('name', '')
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)   # Unsanitized input in template

# CWE-22: Path Traversal
@app.route('/file')
def read_file():
    filename = request.args.get('filename')
    with open(f"/var/data/{filename}", 'r') as f:  # No path sanitization
        return f.read()

# CWE-918: SSRF
import urllib.request
@app.route('/fetch')
def fetch_url():
    url = request.args.get('url')
    return urllib.request.urlopen(url).read()  # User-controlled URL

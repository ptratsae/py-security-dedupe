import os
import sqlite3
from flask import Flask, request
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec
from cryptography.hazmat import backends
from Crypto.PublicKey import RSA as pycrypto_rsa
from Crypto.PublicKey import DSA as pycrypto_dsa

app = Flask(__name__)

# --- TEST CASE 1: Hardcoded Secrets (Far Apart) ---
# Deduplication Expectation: These are far apart. 
# Depending on your logic, they might be 2 separate issues or 1 global "Hardcoded Secret" issue.

# 1. Hardcoded secret at module level
API_KEY = "12345-SUPER-SECRET-KEY-DO-NOT-SHARE" 

def get_db_connection():
    # 2. Hardcoded secret inside function
    db_password = "password123" 
    conn = sqlite3.connect('database.db')
    return conn

# --- TEST CASE 2: SQL Injection (Duplicates) ---
# Deduplication Expectation: Same CWE, different lines.
# Since they are in different functions (routes), a strict line-tolerance deduper 
# should keep them as TWO separate issues.

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Vulnerability: SQL Injection via f-string
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    
    return "Logged in"

@app.route('/search', methods=['GET'])
def search():
    query_param = request.args.get('q')
    conn = get_db_connection()
    cursor = conn.cursor()

    # Vulnerability: SQL Injection via concatenation (Same CWE as above)
    sql = "SELECT * FROM products WHERE name = '" + query_param + "'"
    cursor.execute(sql)
    
    return "Search results"

# --- TEST CASE 3: Command Injection & Broad Exception (Mixed) ---
# Deduplication Expectation: These are different CWEs interleaved.
# The `exec` calls should group if tolerance is high, or separate if low.
# The `except Exception: pass` is a distinct CWE (Broad Exception).

@app.route('/admin_console', methods=['POST'])
def admin():
    code = request.form.get('code')

    # Vulnerability: Exec used
    exec("print('logging execution')") 

    try:
        # Vulnerability: Exec with user input
        exec(code)
    except Exception:
        # Vulnerability: Silent error handling (Broad Exception)
        pass 

    return "Executed"

# --- TEST CASE 4: Weak Cryptography (Cluster) ---
# Deduplication Expectation: This is the ultimate stress test.
# These are 5-6 findings of the SAME CWE (Weak Crypto) right next to each other.
# A good "±N lines" deduper should collapse ALL of these into ONE "Weak Key Generation" issue.

def generate_legacy_keys():
    print("Generating keys...")

    # incorrect: weak RSA key size
    rsa.generate_private_key(
        public_exponent=65537,
        key_size=1024,
        backend=backends.default_backend()
    )

    # incorrect: weak DSA key size
    dsa.generate_private_key(
        key_size=1024,
        backend=backends.default_backend()
    )

    # incorrect: weak Elliptic Curve
    ec.generate_private_key(
        curve=ec.SECT163R2,
        backend=backends.default_backend()
    )

    # incorrect: pycrypto variants
    pycrypto_rsa.generate(bits=1024)
    pycrypto_dsa.generate(bits=1024)

    return "Keys generated"

if __name__ == '__main__':
    # --- TEST CASE 5: Debug Mode Enabled ---
    # Vulnerability: Debug mode is active in production
    app.run(debug=True)
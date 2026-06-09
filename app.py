from flask import Flask, render_template, request
import os
import hashlib
import sqlite3
from datetime import datetime

# Crypto imports
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

app = Flask(__name__)

UPLOAD_FOLDER = 'uploads'
DB_PATH = 'database/certificates.db'

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


# -------------------- HASH FUNCTION --------------------
def generate_hash(file_path):
    sha256 = hashlib.sha256()
    
    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)
    
    return sha256.hexdigest()


# -------------------- KEY GENERATION --------------------
def generate_keys():
    if not os.path.exists("keys/private_key.pem"):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        public_key = private_key.public_key()

        with open("keys/private_key.pem", "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        with open("keys/public_key.pem", "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))


# -------------------- SIGN FUNCTION --------------------
def sign_hash(file_hash):
    with open("keys/private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    signature = private_key.sign(
        file_hash.encode(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signature


# -------------------- VERIFY FUNCTION --------------------
def verify_signature(file_hash, signature):
    with open("keys/public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    try:
        public_key.verify(
            signature,
            file_hash.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False


# -------------------- DATABASE INIT --------------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS certificates (
            file_hash TEXT PRIMARY KEY,
            signature BLOB,
            timestamp TEXT
        )
    ''')

    conn.commit()
    conn.close()


# -------------------- ROUTES --------------------

@app.route('/')
def home():
    return render_template('upload.html')


@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    
    if file:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(filepath)

        file_hash = generate_hash(filepath)
        signature = sign_hash(file_hash)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT OR REPLACE INTO certificates (file_hash, signature, timestamp)
            VALUES (?, ?, ?)
        ''', (file_hash, signature, timestamp))

        conn.commit()
        conn.close()

        return render_template("result.html",
                               status="success",
                               message="Certificate Uploaded Successfully",
                               timestamp=timestamp)

    return "❌ Upload Failed"


@app.route('/verify', methods=['GET', 'POST'])
def verify():
    if request.method == 'GET':
        return render_template('verify.html')

    file = request.files['file']

    if file:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(filepath)

        new_hash = generate_hash(filepath)

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute('SELECT signature, timestamp FROM certificates WHERE file_hash=?', (new_hash,))
        result = cursor.fetchone()

        conn.close()

        if result:
            signature, timestamp = result

            is_valid = verify_signature(new_hash, signature)

            if is_valid:
                return render_template("result.html",
                                       status="success",
                                       message="Certificate is VALID (Not Tampered)",
                                       timestamp=timestamp)
            else:
                return render_template("result.html",
                                       status="error",
                                       message="Certificate is TAMPERED",
                                       timestamp=None)

        return render_template("result.html",
                               status="error",
                               message="Certificate NOT FOUND (Fake or Modified)",
                               timestamp=None)

    return "❌ Verification Failed"


# -------------------- MAIN --------------------
if __name__ == '__main__':
    os.makedirs("uploads", exist_ok=True)
    os.makedirs("keys", exist_ok=True)
    os.makedirs("database", exist_ok=True)

    generate_keys()
    init_db()

    app.run(debug=True)
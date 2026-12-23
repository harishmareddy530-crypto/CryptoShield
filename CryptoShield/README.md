# CryptoShield — Secure Messaging & Encryption Platform

A Streamlit demonstration app for a cryptography hackathon.

## Features
- AES-256-GCM encryption, decryption and authentication
- RSA-3072 encryption/decryption using OAEP with SHA-256
- Security lab: modified ciphertext, wrong AES key and wrong RSA private key
- Hybrid encryption: AES encrypts the message; RSA wraps the AES key
- Final evaluation report download

## Requirements
- Python 3.10 or newer
- Install dependencies: `pip install -r requirements.txt`

## Run
From the CryptoShield folder:

```bash
streamlit run app.py
```

The app opens in your browser, usually at `http://localhost:8501`.

## Suggested demonstration order
1. Overview
2. AES-256-GCM
3. RSA-3072 (generate a key pair)
4. Security Lab
5. Hybrid Messaging
6. Final Evaluation

## Important security notes
- This is an educational hackathon prototype, not a production messaging product.
- RSA private keys downloaded by this demo are unencrypted PEM files. Protect them.
- The app keeps generated key material in Streamlit session state during the session.
- Do not enter real confidential or personal information.
- In a production design, use authenticated key exchange, robust identity verification, protected key storage, secure transport, access control, logging controls and key rotation.

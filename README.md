# CryptoShield

CryptoShield is a Python-based secure messaging and encryption demonstration platform that integrates symmetric, asymmetric, and hybrid cryptographic techniques through an interactive Streamlit interface.

## Key Features

- AES-256-GCM encryption and decryption.
- RSA-3072 encryption using OAEP with SHA-256.
- Hybrid AES and RSA encryption.
- RSA public and private key generation.
- Ciphertext tampering detection.
- Incorrect key validation.
- Interactive security evaluation.
- Downloadable evaluation reports.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Interactive user interface |
| Cryptography | Cryptographic operations |
| AES-256-GCM | Authenticated symmetric encryption |
| RSA-3072 | Asymmetric encryption |
| SHA-256 | OAEP hashing |

## Project Structure

```text
CryptoShield/
├── app.py
├── modules/
│   ├── __init__.py
│   └── crypto_core.py
├── diagrams/
├── keys/
├── results/
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

Requires Python 3.10 or later.

```bash
pip install -r requirements.txt
```

## Run the Application

```bash
streamlit run app.py
```

Open the application at:

http://localhost:8501

## Application Modules

1. Overview
2. AES-256-GCM Encryption
3. RSA-3072 Encryption
4. Security Lab
5. Hybrid Messaging
6. Final Evaluation

## Hybrid Encryption Workflow

1. Generate an RSA public and private key pair.
2. Generate a random AES-256 session key.
3. Encrypt the message using AES-GCM.
4. Encrypt the AES session key using the RSA public key.
5. Decrypt the session key using the RSA private key.
6. Recover and authenticate the original message.

## Security Evaluation

The framework demonstrates:

- Modified ciphertext detection.
- Incorrect AES key rejection.
- Incorrect RSA private key rejection.
- Authenticated message recovery.

## Application Diagrams

![Diagram 1](diagrams/1.png)

![Diagram 2](diagrams/2.png)

![Diagram 3](diagrams/3.png)

![Diagram 4](diagrams/4.png)

![Diagram 5](diagrams/5.png)

## Scope and Limitations

CryptoShield is intended for educational demonstrations, academic research, and cryptographic experimentation. It is not a production-ready secure messaging system.

Generated RSA private keys are stored in unencrypted PEM format when downloaded and must be protected.

## Conclusion

CryptoShield demonstrates the integration of symmetric and asymmetric cryptographic techniques for authenticated encryption, secure message recovery, and security evaluation.

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

OAEP = lambda: padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_key, private_pem, public_pem

def load_private_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)

def load_public_key(pem: bytes):
    return serialization.load_pem_public_key(pem)

def aes_encrypt(message: bytes, key: bytes | None = None, aad: bytes | None = None):
    key = key or AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, message, aad)
    return key, nonce, ciphertext

def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None):
    return AESGCM(key).decrypt(nonce, ciphertext, aad)

def rsa_encrypt(public_key, data: bytes):
    return public_key.encrypt(data, OAEP())

def rsa_decrypt(private_key, ciphertext: bytes):
    return private_key.decrypt(ciphertext, OAEP())

def hybrid_encrypt(public_key, message: bytes, aad: bytes = b"CryptoShield-v1"):
    aes_key, nonce, ciphertext = aes_encrypt(message, aad=aad)
    wrapped_key = rsa_encrypt(public_key, aes_key)
    return {
        "wrapped_key": wrapped_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "aad": aad,
    }

def hybrid_decrypt(private_key, package: dict):
    aes_key = rsa_decrypt(private_key, package["wrapped_key"])
    return aes_decrypt(aes_key, package["nonce"], package["ciphertext"], package["aad"])

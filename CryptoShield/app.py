import streamlit as st
import os, json, base64, secrets
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from modules.crypto_core import (
    generate_rsa_keypair, load_private_key, load_public_key,
    aes_encrypt, aes_decrypt, rsa_encrypt, rsa_decrypt,
    hybrid_encrypt, hybrid_decrypt
)

st.set_page_config(page_title="CryptoShield | Secure Messaging", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.stApp {background: #0b1020; color: #e8eefc;}
[data-testid="stSidebar"] {background: #111a30;}
.block-container {padding-top: 1.8rem; max-width: 1450px;}
.hero {padding: 1.4rem 1.6rem; border: 1px solid #27385d; border-radius: 18px;
background: linear-gradient(120deg,#142747,#20204a); margin-bottom: 1rem;}
.hero h1 {margin:0; color:#f4f7ff; font-size:2.15rem;}
.hero p {color:#b8c7e8; margin:.35rem 0 0 0;}
.metric {background:#121d34; border:1px solid #26395d; border-radius:14px; padding:1rem;}
.small-muted {color:#9fb0d0; font-size:.88rem;}
.stButton>button {border-radius:10px; border:1px solid #3a5d91; font-weight:600;}
div[data-testid="stTabs"] button {font-weight:600;}
</style>
<div class="hero">
<h1>🛡️ CryptoShield</h1>
<p>Secure messaging • AES-256-GCM • RSA-3072 OAEP/SHA-256 • Hybrid encryption</p>
</div>
""", unsafe_allow_html=True)

if "rsa_private_pem" not in st.session_state:
    st.session_state.rsa_private_pem = None
if "rsa_public_pem" not in st.session_state:
    st.session_state.rsa_public_pem = None
if "test_results" not in st.session_state:
    st.session_state.test_results = []

with st.sidebar:
    st.title("Navigation")
    page = st.radio("Choose a workspace", [
        "Overview", "AES-256-GCM", "RSA-3072", "Security Lab",
        "Hybrid Messaging", "Final Evaluation"
    ])
    st.divider()
    st.caption("Cryptography demonstration")
    st.caption("Keys are held in this app session unless downloaded.")
    st.warning("Demo note: do not use this prototype to protect real confidential data.")

def show_status(label, ok, detail=""):
    if ok:
        st.success(f"PASS — {label}")
    else:
        st.error(f"FAIL — {label}")
    if detail:
        st.caption(detail)

def get_keys():
    if not st.session_state.rsa_private_pem or not st.session_state.rsa_public_pem:
        return None, None
    return (load_private_key(st.session_state.rsa_private_pem),
            load_public_key(st.session_state.rsa_public_pem))

def b64(x):
    return base64.b64encode(x).decode("ascii")

def unb64(x):
    return base64.b64decode(x, validate=True)

if page == "Overview":
    st.subheader("Security operations dashboard")
    c1,c2,c3,c4 = st.columns(4)
    for col, value, label in [
        (c1,"AES-256","Authenticated encryption"),
        (c2,"RSA-3072","Public-key cryptography"),
        (c3,"OAEP / SHA-256","RSA encryption padding"),
        (c4,"Hybrid","AES message + RSA key")
    ]:
        with col:
            st.markdown(f'<div class="metric"><h3>{value}</h3><div class="small-muted">{label}</div></div>', unsafe_allow_html=True)
    st.write("")
    st.markdown("### Project workflow")
    st.write("1. Encrypt messages with AES-256-GCM.")
    st.write("2. Generate RSA-3072 public/private keys and encrypt with OAEP/SHA-256.")
    st.write("3. Run tampering and wrong-key rejection tests.")
    st.write("4. Use RSA to protect a fresh AES key, while AES encrypts the message.")
    st.write("5. Run the final evaluation and export a report.")
    st.info("Start in RSA-3072 if you want to use Hybrid Messaging. You can also explore AES independently.")
    st.markdown("### Current session")
    st.write("RSA key pair:", "Available" if st.session_state.rsa_private_pem else "Not generated yet")
    st.write("Security tests recorded:", len(st.session_state.test_results))

elif page == "AES-256-GCM":
    st.subheader("Task 1 · Symmetric encryption")
    st.write("AES-GCM encrypts and authenticates the message. Keep the key and nonce available for decryption.")
    message = st.text_area("Plaintext message", "Hello Bob, this is my confidential message.", height=110, key="aes_message")
    aad_text = st.text_input("Additional authenticated data (optional)", "CryptoShield-AES-v1")
    if st.button("Generate key & encrypt with AES-256-GCM", type="primary"):
        key, nonce, ct = aes_encrypt(message.encode(), aad=aad_text.encode() if aad_text else None)
        st.session_state.aes_demo = {"key":key,"nonce":nonce,"ciphertext":ct,"aad":aad_text.encode() if aad_text else None,"plain":message.encode()}
    if "aes_demo" in st.session_state:
        d = st.session_state.aes_demo
        st.success("Encryption completed.")
        st.code("AES-256 key (hex)\n"+d["key"].hex())
        st.code("Nonce (hex)\n"+d["nonce"].hex())
        st.code("Ciphertext + GCM tag (hex)\n"+d["ciphertext"].hex())
        if st.button("Decrypt and verify AES message"):
            try:
                recovered = aes_decrypt(d["key"],d["nonce"],d["ciphertext"],d["aad"])
                show_status("AES-GCM decryption and exact message match", recovered == d["plain"])
                st.code(recovered.decode("utf-8"))
            except Exception as e:
                st.error(f"Decryption failed: {type(e).__name__}")

elif page == "RSA-3072":
    st.subheader("Task 2 · Asymmetric encryption")
    st.write("Generate an RSA-3072 key pair. The public key encrypts; the matching private key decrypts.")
    if st.button("Generate RSA-3072 key pair", type="primary"):
        priv,pub,priv_pem,pub_pem = generate_rsa_keypair()
        st.session_state.rsa_private_pem = priv_pem
        st.session_state.rsa_public_pem = pub_pem
        st.success("RSA-3072 key pair generated for this session.")
    if st.session_state.rsa_public_pem:
        a,b = st.columns(2)
        with a:
            st.download_button("Download public key", st.session_state.rsa_public_pem, "rsa_public.pem", "application/x-pem-file")
        with b:
            st.download_button("Download private key", st.session_state.rsa_private_pem, "rsa_private.pem", "application/x-pem-file")
        st.warning("The downloaded private key is unencrypted. Store it securely and never share it.")
        msg = st.text_area("Message to encrypt", "Hello Bob, this is my confidential message.", key="rsa_msg")
        if st.button("Encrypt with public key"):
            _,pub = get_keys()
            ct = rsa_encrypt(pub,msg.encode())
            st.session_state.rsa_demo = {"ct":ct,"plain":msg.encode()}
        if "rsa_demo" in st.session_state:
            st.code(st.session_state.rsa_demo["ct"].hex())
            if st.button("Decrypt with private key"):
                priv,_ = get_keys()
                try:
                    recovered = rsa_decrypt(priv,st.session_state.rsa_demo["ct"])
                    show_status("RSA decryption and exact message match", recovered == st.session_state.rsa_demo["plain"])
                    st.code(recovered.decode())
                except Exception as e:
                    st.error(f"RSA decryption failed: {type(e).__name__}")
    else:
        st.info("Generate a key pair to enable RSA encryption and hybrid messaging.")

elif page == "Security Lab":
    st.subheader("Task 3 · Security testing lab")
    st.write("Each test deliberately attempts an invalid operation. A rejection is the expected secure result.")
    if st.button("Run all three practical security tests", type="primary"):
        rows=[]
        # AES tampering
        key=AESGCM.generate_key(bit_length=256); nonce=os.urandom(12); plain=b"CryptoShield security test"
        ct=AESGCM(key).encrypt(nonce,plain,None)
        altered=bytearray(ct); altered[0]^=1
        try:
            AESGCM(key).decrypt(nonce,bytes(altered),None); tamper=False
        except Exception: tamper=True
        rows.append(("Modified AES ciphertext rejected",tamper))
        # wrong AES key
        try:
            AESGCM(AESGCM.generate_key(bit_length=256)).decrypt(nonce,ct,None); wrong_aes=False
        except Exception: wrong_aes=True
        rows.append(("Wrong AES key rejected",wrong_aes))
        # wrong RSA private key
        priv,pub,_,_=generate_rsa_keypair()
        wrong_priv,_,_,_=generate_rsa_keypair()
        rsa_ct=rsa_encrypt(pub,plain)
        try:
            rsa_decrypt(wrong_priv,rsa_ct); wrong_rsa=False
        except Exception: wrong_rsa=True
        rows.append(("Wrong RSA private key rejected",wrong_rsa))
        st.session_state.test_results=rows
    for label,ok in st.session_state.test_results:
        show_status(label,ok)
    st.markdown("### Test 4 · Why can't the public key decrypt?")
    st.write("RSA-OAEP encryption uses the recipient's public key. Decryption requires the corresponding private-key operation; the public key does not contain the private components needed to recover the plaintext.")
    st.caption("The public-key explanation is a cryptographic property, not a separate runtime decryption test.")

elif page == "Hybrid Messaging":
    st.subheader("Task 4 · Hybrid secure messaging")
    st.write("AES-256-GCM encrypts the message. RSA-3072 OAEP/SHA-256 encrypts the fresh AES key.")
    priv,pub = get_keys()
    if not pub:
        st.warning("Generate an RSA key pair in the RSA-3072 section first.")
    else:
        msg=st.text_area("Message from Alice to Bob","Hello Bob, this is my confidential message.",height=100,key="hybrid_msg")
        aad=st.text_input("Authenticated context (AAD)","CryptoShield-Hybrid-v1")
        if st.button("Encrypt & create transferable package",type="primary"):
            pkg=hybrid_encrypt(pub,msg.encode(),aad.encode())
            serial={k:b64(v) for k,v in pkg.items()}
            st.session_state.hybrid_package=serial
            st.session_state.hybrid_plain=msg.encode()
            st.success("Hybrid package created.")
        if "hybrid_package" in st.session_state:
            st.markdown("#### Encrypted package")
            st.json(st.session_state.hybrid_package)
            package_json=json.dumps(st.session_state.hybrid_package,indent=2)
            st.download_button("Download encrypted package",package_json,"encrypted_package.json","application/json")
            if st.button("Bob: unwrap key, decrypt & verify"):
                try:
                    pkg={k:unb64(v) for k,v in st.session_state.hybrid_package.items()}
                    recovered=hybrid_decrypt(priv,pkg)
                    show_status("Hybrid message recovered exactly",recovered==st.session_state.hybrid_plain)
                    st.code(recovered.decode("utf-8"))
                except Exception as e:
                    st.error(f"Hybrid decryption/authentication failed: {type(e).__name__}")

elif page == "Final Evaluation":
    st.subheader("Task 5 · Final evaluation")
    st.write("Run a compact end-to-end check of AES, RSA and the hybrid workflow.")
    if st.button("Run final evaluation",type="primary"):
        checks=[]
        msg=b"CryptoShield final evaluation"
        # AES
        k,n,c=aes_encrypt(msg)
        checks.append(("AES-256-GCM encrypt/decrypt",aes_decrypt(k,n,c)==msg))
        # RSA using current session key pair, or temporary one
        if st.session_state.rsa_private_pem:
            priv,pub=get_keys()
        else:
            priv,pub,_,_=generate_rsa_keypair()
        rc=rsa_encrypt(pub,msg)
        checks.append(("RSA-3072 OAEP encrypt/decrypt",rsa_decrypt(priv,rc)==msg))
        # Hybrid
        hp=hybrid_encrypt(pub,msg)
        checks.append(("Hybrid encryption/decryption",hybrid_decrypt(priv,hp)==msg))
        # tamper
        altered=bytearray(c); altered[0]^=1
        try:
            aes_decrypt(k,n,bytes(altered)); tamper=False
        except Exception: tamper=True
        checks.append(("AES-GCM tampering rejection",tamper))
        st.session_state.final_checks=checks
        report=["CryptoShield Final Evaluation",datetime.now(timezone.utc).isoformat(),""]+[f"{'PASS' if ok else 'FAIL'} - {name}" for name,ok in checks]
        report.append("")
        report.append("Overall: "+("PASS" if all(ok for _,ok in checks) else "FAIL"))
        st.session_state.final_report="\n".join(report)
    if "final_checks" in st.session_state:
        for label,ok in st.session_state.final_checks:
            show_status(label,ok)
        st.download_button("Download final results report",st.session_state.final_report,"final_results.txt","text/plain")
        if all(ok for _,ok in st.session_state.final_checks):
            st.success("ALL FINAL EVALUATION TESTS PASSED.")

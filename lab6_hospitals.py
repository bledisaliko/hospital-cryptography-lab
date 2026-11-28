"""Run: python -m pip install cryptography, then python lab6_hospitals.py."""

import hashlib
import hmac
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
PSS = padding.PSS(padding.MGF1(hashes.SHA256()), salt_length=32)
PATIENT = b"Patient ID 98321 requires immediate cardiac intervention."
RESULT = b"Glucose level: 6.5 mmol/L"


def identity(folder):
    folder.mkdir(mode=0o700)
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    password = os.urandom(32)
    encrypted = private.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password)
    )
    (folder / "private.pem").write_bytes(encrypted)
    public = private.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo
    )
    (folder / "public.pem").write_bytes(public)
    print(f"{folder.name}: generated RSA-{private.key_size}; saved encrypted private.pem")
    # The trusted digest represents a fingerprint confirmed outside the network.
    return ser.load_pem_private_key((folder / "private.pem").read_bytes(), password), hashlib.sha256(public).digest()


def receive_public(sender, recipient, trusted_digest):
    received = (sender / "public.pem").read_bytes()
    if not hmac.compare_digest(hashlib.sha256(received).digest(), trusted_digest):
        raise ValueError("Peer fingerprint mismatch")
    (recipient / "peer-public.pem").write_bytes(received)
    print(f"{recipient.name} imported {sender.name}'s public key; fingerprint matched")
    return ser.load_pem_public_key(received)


def sign(key, message):
    return key.sign(message, PSS, hashes.SHA256())


def verify(key, signature, message):
    key.verify(signature, message, PSS, hashes.SHA256())


def derive(private, peer_public, transcript):
    secret = private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))
    return HKDF(hashes.SHA256(), 32, salt=None, info=transcript).derive(secret)


def run(root):
    print("2 | Hospital identities")
    a, b = root / "Hospital-A", root / "Hospital-B"
    a_private, a_pin = identity(a)
    b_private, b_pin = identity(b)
    b_public = receive_public(b, a, b_pin)
    a_public = receive_public(a, b, a_pin)

    print("\n3 | Confidential patient update")
    ciphertext = b_public.encrypt(PATIENT, OAEP)
    verify(a_public, sign(a_private, ciphertext), ciphertext)
    print(f"A encrypted with B's public key: {len(ciphertext)} bytes")
    print("Ciphertext prefix (hex):", ciphertext[:16].hex())
    try:
        a_private.decrypt(ciphertext, OAEP)
    except ValueError:
        print("A's private key: decryption failed")
    else:
        raise AssertionError("Unexpected decryption with the wrong key")
    print("B decrypted:", b_private.decrypt(ciphertext, OAEP).decode())

    print("\n4a | Signed instruction")
    signature = sign(a_private, RESULT)
    print(f"A signed with RSA-PSS/SHA-256: {len(signature)}-byte signature")
    verify(a_public, signature, RESULT)
    print("B verified with A's public key:", RESULT.decode())

    print("\n4b | Changed lab result")
    changed = b"Glucose level: 16.5 mmol/L"
    for message in (RESULT, changed):
        print(message.decode(), "| SHA-256 prefix:", hashlib.sha256(message).hexdigest()[:16])
    try:
        verify(a_public, signature, changed)
    except InvalidSignature:
        print("Original signature on changed result: REJECTED")
    else:
        raise AssertionError("Unexpected acceptance of modified result")

    print("\n5 | RSA key transport and bulk encryption")
    session_key = AESGCM.generate_key(bit_length=256)
    wrapped = b_public.encrypt(session_key, OAEP)
    nonce = os.urandom(12)
    dataset = (RESULT + b"\n") * 200
    payload = AESGCM(session_key).encrypt(nonce, dataset, wrapped)
    packet = wrapped + nonce + payload
    verify(a_public, sign(a_private, packet), packet)
    recovered = b_private.decrypt(wrapped, OAEP)
    plaintext = AESGCM(recovered).decrypt(nonce, payload, wrapped)
    print(f"A wrapped a {len(session_key)}-byte AES key in {len(wrapped)} RSA bytes")
    print("B unwrapped the same key:", hmac.compare_digest(recovered, session_key))
    print(f"AES-GCM recovered all {len(dataset)} dataset bytes:", plaintext == dataset)

    print("\n6 | Authenticated Diffie-Hellman (X25519)")
    a_local = x25519.X25519PrivateKey.generate()
    b_local = x25519.X25519PrivateKey.generate()
    a_share = a_local.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    b_share = b_local.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    transcript = b"lab6/X25519/A-to-B/" + a_share + b_share
    verify(a_public, sign(a_private, transcript), transcript)
    verify(b_public, sign(b_private, transcript), transcript)
    print("A and B each generated a fresh local private value")
    print("A sent public value (prefix):", a_share[:12].hex())
    print("B sent public value (prefix):", b_share[:12].hex())
    print("Both signatures on the public exchange verified")
    a_session = derive(a_local, b_share, transcript)
    b_session = derive(b_local, a_share, transcript)
    print("Independently derived session keys match:", hmac.compare_digest(a_session, b_session))


if __name__ == "__main__":
    with TemporaryDirectory(prefix="hospital-lab-") as directory:
        run(Path(directory))

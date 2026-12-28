import io, os, random, hashlib, hmac
import streamlit as st
from PIL import Image
from Crypto.Cipher import AES

MAX_MSG = 1024
BLOB = 16 + 16 + (2 + MAX_MSG) + 32   # salt, nonce, ciphertext, HMAC
NEEDED = BLOB * 8 * 2

def keys(password, salt):
    k = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=64)
    return k[:32], k[32:]             # AES key, HMAC key

def seal(message, password):
    data = message.encode()
    if len(data) > MAX_MSG:
        raise ValueError("Message is too long.")
    plain = len(data).to_bytes(2, "big") + data.ljust(MAX_MSG, b"\0")
    salt, nonce = os.urandom(16), os.urandom(16)
    ek, mk = keys(password, salt)
    cipher = AES.new(ek, AES.MODE_CTR, nonce=b"", initial_value=nonce)
    body = salt + nonce + cipher.encrypt(plain)
    return body + hmac.new(mk, body, hashlib.sha256).digest()

def unseal(blob, password):
    body, tag = blob[:-32], blob[-32:]
    ek, mk = keys(password, body[:16])
    if not hmac.compare_digest(tag, hmac.new(mk, body, hashlib.sha256).digest()):
        raise ValueError("bad")
    cipher = AES.new(ek, AES.MODE_CTR, nonce=b"", initial_value=body[16:32])
    plain = cipher.decrypt(body[32:])
    return plain[2:2 + int.from_bytes(plain[:2], "big")].decode()

def hide(image, secret, pw1, decoy, pw2):
    if pw1 == pw2:
        raise ValueError("Use two different passwords.")
    px = bytearray(image.convert("RGB").tobytes())
    if len(px) < NEEDED:
        raise ValueError("Image is too small (min 100 x 100).")
    blobs = [seal(secret, pw1), seal(decoy, pw2)]
    random.SystemRandom().shuffle(blobs)
    for slot, blob in enumerate(blobs):
        for i in range(BLOB * 8):
            bit = (blob[i // 8] >> (7 - i % 8)) & 1
            p = 2 * i + slot
            px[p] = (px[p] & 0xFE) | bit
    return Image.frombytes("RGB", image.size, bytes(px))

def reveal(image, password):
    px = image.convert("RGB").tobytes()
    if len(px) >= NEEDED:
        for slot in (0, 1):
            bits = px[slot:NEEDED:2]
            blob = bytes(int("".join(str(b & 1) for b in bits[i:i + 8]), 2)
                         for i in range(0, BLOB * 8, 8))
            try:
                return unseal(blob, password)
            except ValueError:
                pass
    return None

st.title("Invisible Ink")
t1, t2, t3 = st.tabs(["Hide", "Reveal", "X-ray"])
with t1:
    f = st.file_uploader("Cover image", type=["png", "jpg", "jpeg"], key="h")
    secret = st.text_area("Real secret")
    pw1 = st.text_input("Real password", type="password")
    decoy = st.text_area("Decoy message")
    pw2 = st.text_input("Decoy password", type="password")
    if st.button("Hide messages"):
        if not (f and secret and pw1 and decoy and pw2):
            st.warning("Fill in every field.")
        else:
            try:
                out = hide(Image.open(f), secret, pw1, decoy, pw2)
                buf = io.BytesIO()
                out.save(buf, "PNG")
                st.image(out)
                st.download_button("Download PNG", buf.getvalue(), "secret.png", "image/png")
            except ValueError as e:
                st.error(str(e))
with t2:
    f = st.file_uploader("Secret image", type=["png"], key="r")
    pw = st.text_input("Password", type="password", key="rp")
    if st.button("Reveal") and f and pw:
        msg = reveal(Image.open(f), pw)
        if msg is None:
            st.error("Wrong password, or hidden data was altered.")
        else:
            st.code(msg, language=None)
with t3:
    f = st.file_uploader("Any image", type=["png", "jpg", "jpeg"], key="x")
    if f:
        st.image(Image.open(f).convert("RGB").point(lambda v: (v & 1) * 255))

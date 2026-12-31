"""Reversible flag puzzles for fictional, offline training documents."""
import base64
import bz2
import codecs
import gzip
import hashlib
from urllib.parse import quote_from_bytes

ENCODINGS = ("None", "Base64", "Base64 URL-safe", "Base32", "Hex", "Percent encoding",
             "ROT13", "Reverse text", "Gzip + Base64", "Bzip2 + Base64")
CIPHERS = ("None", "AES-256-GCM", "ChaCha20-Poly1305")
CLUES = ("In capture", "Organizer handout")

def encode_flag(flag, seed, options):
    if options is None:
        return flag, None
    cipher, stages, clue_mode = options
    if cipher not in CIPHERS or clue_mode not in CLUES or len(stages) != 3 or any(s not in ENCODINGS for s in stages):
        raise ValueError("Invalid puzzle settings")
    layers = [s for s in stages if s != "None"]
    if cipher == "None" and not layers:
        return flag, None
    data = flag.encode("utf-8")
    clue = {"record": "fictional flag puzzle", "cipher": cipher, "encoding_layers": layers,
            "order": "Reverse encoding layers, then decode Base64 and decrypt." if cipher != "None" else "Reverse encoding layers to recover the flag."}
    if cipher != "None":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        context = seed.to_bytes(8, "big") + hashlib.sha256(data).digest()
        key = hashlib.sha256(b"WSI exercise key " + context).digest()
        nonce = hashlib.sha256(b"WSI exercise nonce " + context).digest()[:12]
        algorithm = AESGCM(key) if cipher == "AES-256-GCM" else ChaCha20Poly1305(key)
        data = base64.b64encode(algorithm.encrypt(nonce, data, None))
        clue.update(key_hex=key.hex(), nonce_hex=nonce.hex(), authentication_tag="Last 16 bytes of decoded ciphertext", associated_data="None")
    for stage in layers:
        if stage == "Base64": data = base64.b64encode(data)
        elif stage == "Base64 URL-safe": data = base64.urlsafe_b64encode(data)
        elif stage == "Base32": data = base64.b32encode(data)
        elif stage == "Hex": data = data.hex().encode("ascii")
        elif stage == "Percent encoding": data = quote_from_bytes(data, safe="").encode("ascii")
        elif stage == "ROT13": data = codecs.encode(data.decode("utf-8"), "rot_13").encode("utf-8")
        elif stage == "Reverse text": data = data.decode("utf-8")[::-1].encode("utf-8")
        elif stage == "Gzip + Base64": data = base64.b64encode(gzip.compress(data, mtime=0))
        elif stage == "Bzip2 + Base64": data = base64.b64encode(bz2.compress(data))
        if len(data) > 2048:
            raise ValueError("Puzzle value exceeds 2,048 bytes; use fewer layers")
    value = data.decode("utf-8")
    if value == flag:
        raise ValueError("Puzzle layers leave the flag unchanged; select another layer")
    return value, {"clue_mode": clue_mode, "clue": clue, "encoded_value": value}

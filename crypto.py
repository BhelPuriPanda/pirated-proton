import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

CLIENT_TO_SERVER = 0
SERVER_TO_CLIENT = 1

def load_key(path="key.hex"):
    return bytes.fromhex(open(path).read().strip())

def make_nonce(direction, counter):
    return struct.pack("!IQ", direction, counter)   # 4 + 8 = 12 bytes

def seal(key, direction, counter, header, plaintext):
    nonce = make_nonce(direction, counter)
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, header)

def unseal(key, direction, counter, header, ciphertext):
    nonce = make_nonce(direction, counter)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise ValueError("authentication failed")
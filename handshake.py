import socket
import hmac, hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from protocol import VERSION, TYPE_DATA, TYPE_HELLO, TYPE_REPLY, HEADER, pack, unpack
 
def new_keypair():
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pub                      # pub is 32 bytes, safe to send

def derive_key(my_priv, peer_pub_bytes, psk, client_pub, server_pub):
    shared = my_priv.exchange(X25519PublicKey.from_public_bytes(peer_pub_bytes))                         # my_priv.exchange(...) needs a public KEY object, not bytes
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=psk,
        info=b"toyvpn v1" + client_pub + server_pub,
    ).derive(shared)

def tag(psk, data):
    return hmac.new(psk, data, hashlib.sha256).digest()[:16]

def check_tag(psk, data, received):
    return hmac.compare_digest(tag(psk, data), received)

def client_handshake(sock, peer, psk, tries=5):
    priv, pub = new_keypair()                      # one keypair for all retries
    header = HEADER.pack(VERSION, TYPE_HELLO, 0)
    hello = header + pub + tag(psk, header + pub)

    sock.settimeout(1.0)

    for attempt in range(tries):
        sock.sendto(hello, peer)
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            print("no reply, retrying")
            continue
        if addr != peer:
            continue
        try:
            msg_type, _, body = unpack(data)
        except ValueError:
            continue
        if msg_type != TYPE_REPLY or len(body) != 48:
            continue
        server_pub, rtag = body[:32], body[32:]
        if not check_tag(psk, data[:HEADER.size+32], rtag):         # what exactly was tagged?
            continue
        sock.settimeout(None)
        return derive_key(priv, server_pub, psk, pub, server_pub)
    raise SystemExit("handshake failed")

def handle_hello(data, psk):
    #Return (reply, session_key, client_pub), or raise ValueError.
    msg_type, _, body = unpack(data)

    if msg_type != TYPE_HELLO or len(body) != 48:
        raise ValueError("not a valid hello")

    client_pub, htag = body[:32], body[32:]

    if not check_tag(psk, data[:HEADER.size + 32], htag):
        raise ValueError("bad hello tag")

    priv, pub = new_keypair()
    header = HEADER.pack(VERSION, TYPE_REPLY, 0)
    reply = header + pub + tag(psk, header + pub)

    key = derive_key(priv, client_pub, psk, client_pub, pub)        # derive_key(my_priv, peer_pub, psk, client_pub, server_pub)
    return reply, key, client_pub
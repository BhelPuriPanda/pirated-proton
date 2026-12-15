import socket, struct, time, os
import hmac, hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from protocol import VERSION, TYPE_DATA, TYPE_HELLO, TYPE_REPLY, HEADER, pack, unpack
 
MAX_SKEW_MS = 30_000
TS = struct.Struct("!Q")                 # 8-byte big-endian integer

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
    hello = build_hello(pub, psk)
    if os.environ.get("DUMP_HELLO"): open("hello.bin", "wb").write(hello)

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
    return None

def build_hello(pub, psk, now_ms=None):
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    header = HEADER.pack(VERSION, TYPE_HELLO, 0)
    ts = TS.pack(now_ms)
    return header + pub + ts + tag(psk, header + pub + ts)

def handle_hello(data, psk, last_ts=-1, now_ms=None):
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    msg_type, _, body = unpack(data)
    if msg_type != TYPE_HELLO or len(body) != 56:     # 32 + 8 + 16
        raise ValueError("not a valid hello")
    client_pub, ts_bytes, htag = body[:32], body[32:40], body[40:]
    if not check_tag(psk, data[:HEADER.size + 40], htag):
        raise ValueError("bad hello tag")
    ts = TS.unpack(ts_bytes)[0]
    if abs(now_ms - ts) > MAX_SKEW_MS:
        raise ValueError("stale hello")
    if ts <= last_ts:
        raise ValueError("replayed hello")

    priv, pub = new_keypair()
    header = HEADER.pack(VERSION, TYPE_REPLY, 0)
    reply = header + pub + tag(psk, header + pub)

    key = derive_key(priv, client_pub, psk, client_pub, pub)        # derive_key(my_priv, peer_pub, psk, client_pub, server_pub)
    
    return reply, key, client_pub, ts                    # note: now returns the timestamp too


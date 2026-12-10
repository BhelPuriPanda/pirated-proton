import struct

VERSION = 1
TYPE_DATA = 1
TYPE_HELLO = 2
TYPE_REPLY = 3
TYPE_KEEPALIVE = 4
HEADER = struct.Struct("!BBQ")  # 1 + 1 + 8 bytes, network byte order

def pack(msg_type, counter, payload):
    return HEADER.pack(VERSION, msg_type, counter) + payload

def unpack(datagram):
    if len(datagram) < HEADER.size:
        raise ValueError("packet too short")
    version, msg_type, counter = HEADER.unpack(datagram[:HEADER.size])
    if version != VERSION:
        raise ValueError("wrong version")
    return msg_type, counter, datagram[HEADER.size:]
import fcntl, os, struct
import socket

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
TUNSETIFF = 0x400454CA   # ioctl request: "set interface"
IFF_TUN   = 0x0001       # layer 3: we get IP packets, not Ethernet frames
IFF_NO_PI = 0x1000       # no extra 4-byte header before each packet

def describe(packet):
    if packet[0] >> 4 != 4:
        return None
    version = packet[0] >> 4          # high 4 bits of byte 0
    proto = packet[9]
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])                        # same idea, bytes 16 to 2
    name = PROTOCOLS.get(proto, str(proto))
    return f"IPv{version} {name} {src} -> {dst} ({len(packet)} bytes)"

def open_tun(name="tun0"):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd

def make_reply(packet):
    reply = bytearray(packet)
    reply[12:16],reply[16:20] = packet[16:20], packet[12:16]
    reply[20] = 0

    def checksum(data):
        if len(data) % 2:
            data += b"\x00"
        total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return ~total & 0xFFFF

    reply[10:12] = b"\x00\x00"
    reply[10:12] = struct.pack("!H", checksum(bytes(reply[:20])))
    reply[22:24] = b"\x00\x00"
    reply[22:24] = struct.pack("!H", checksum(bytes(reply[20:])))

    return bytes(reply)

def main():
    fd = open_tun()
    print("tun0 created, waiting for packets")
    while True:
        packet = os.read(fd, 2048)
        # TODO: parse the IPv4 header and print it
        desc = describe(packet)
        if desc:
            print(desc)

        reply = make_reply(packet)
        if reply is not None:
            os.write(fd,reply)

if __name__ == "__main__":
    main()
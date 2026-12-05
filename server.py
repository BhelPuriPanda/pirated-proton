import socket
from protocol import unpack

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 443))
    print("listening on udp/443")
    while True:
        data, addr = sock.recvfrom(65535)
        try:
            msg_type, counter, payload = unpack(data)
        except ValueError as e:
            print(f"dropped packet from {addr}: {e}")
            continue
        print(f"{addr} counter={counter} bytes={len(payload)}")
        sock.sendto(data, addr)

if __name__ == "__main__":
    main()
import socket, sys, time
from protocol import pack, unpack, TYPE_DATA

def main(host, port=443):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    for counter in range(10):
        message = f"hello {counter}".encode()
        start = time.monotonic()
        sock.sendto(pack(TYPE_DATA, counter, message), (host, port))
        try:
            data, _ = sock.recvfrom(65535)
            _, reply_counter, payload = unpack(data)
        except socket.timeout:
            print(f"{counter}: lost")
            continue
        except ValueError as e:
            print(f"{counter}: bad reply ({e})")
            continue
        if reply_counter == counter and payload == message:
            rtt = (time.monotonic() - start) * 1000
            print(f"{counter}: reply in {rtt:.2f} ms")
        else:
            print(f"{counter}: mismatched reply")
        time.sleep(1)

if __name__ == "__main__":
    main(sys.argv[1])
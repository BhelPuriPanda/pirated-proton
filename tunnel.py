import os, select, socket, sys, time
from protocol import pack, unpack, TYPE_DATA, HEADER, VERSION, TYPE_HELLO, TYPE_KEEPALIVE
from tun import open_tun
from crypto import seal, unseal, load_key, CLIENT_TO_SERVER, SERVER_TO_CLIENT
from handshake import client_handshake, handle_hello
from replay import ReplayWindow

KEEPALIVE_INTERVAL = 10      # demo values; use 10 and 30 for real use
SESSION_TIMEOUT = 30         # keep this well above 2 x the interval

def run(mode, tun_ip, remote=None, port=443):    
    #key = load_key()   .... old

    psk = load_key()          # key.hex, now the pre-shared key
    window = None
    key = None                # the session key; None until a handshake completes
    last_sent = last_recv = time.monotonic()
    last_hello = last_reply = None
    last_ts = -1

    send_dir = CLIENT_TO_SERVER if mode == "client" else SERVER_TO_CLIENT
    recv_dir = SERVER_TO_CLIENT if mode == "client" else CLIENT_TO_SERVER

    fd = open_tun("tun0")
    os.system(f"ip addr add {tun_ip}/24 dev tun0")
    os.system("ip link set dev tun0 mtu 1400 up")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if mode == "server":
        sock.bind(("0.0.0.0", port))
        peer = None                     # learned from the first packet
    else:
        peer = (remote, port)           # we know where the server is

    if mode == "client":
        key = client_handshake(sock, peer, psk)
        if key is None:
            sys.exit("handshake failed")
        window = ReplayWindow()
        print("handshake done")

    print(f"{mode} up, tun0 = {tun_ip}")
    counter = 0

    while True:
        readable, _, _ = select.select([fd, sock], [], [], 1.0)
        now = time.monotonic()

        if key is not None and peer is not None and now - last_sent >= KEEPALIVE_INTERVAL:
            header = HEADER.pack(VERSION, TYPE_KEEPALIVE, counter)
            sock.sendto(header + seal(key, send_dir, counter, header, b""), peer)
            counter += 1
            last_sent = now

        if key is not None and now - last_recv >= SESSION_TIMEOUT:
            if mode == "client":
                new_key = client_handshake(sock, peer, psk)  # re-handshake
                if new_key is not None:
                    window = ReplayWindow()                       # new ReplayWindow
                    counter = 0                                   # reset counter
                    key = new_key
                    print("re-handshake successful")
                else:
                    print("re-handshake failed")
                last_sent = last_recv = now                   # reset both timers
            else:
                print("session expired")
                key = None
                last_hello = last_reply = None      # see bug 1 below

        if fd in readable:              # kernel -> us -> network
            packet = os.read(fd, 2048)
            if packet[0] >> 4 != 4 or peer is None or key is None:
                continue                # skip IPv6 noise, or no peer yet
            
            header = HEADER.pack(VERSION, TYPE_DATA, counter)
            datagram = header + seal(key, send_dir, counter, header, packet)
            
            sock.sendto(datagram, peer)
            if os.environ.get("DUP"):
                sock.sendto(datagram, peer)
            #sock.sendto(pack(TYPE_DATA, counter, packet), peer)
            
            last_sent = now
            counter += 1
            print(f"tun -> udp  {len(packet)} bytes")

        if sock in readable:
            data, addr = sock.recvfrom(65535)
            try:
                msg_type, counter_in, _ = unpack(data)
            except ValueError as e:
                print(f"dropped: {e}")
                continue

            if msg_type == TYPE_HELLO and mode == "server":
                if data == last_hello:                      # client retransmitted
                    sock.sendto(last_reply, addr)
                    continue
                try:
                    reply, new_key, _, ts = handle_hello(data, psk, last_ts)
                    last_ts = ts
                except ValueError as e:
                    print(f"dropped: {e}")
                    continue
                sock.sendto(reply, addr)
                key, peer, counter = new_key, addr, 0
                last_sent = last_recv = time.monotonic()
                window = ReplayWindow()
                last_hello, last_reply = data, reply
                print("new session")

            elif msg_type in (TYPE_DATA, TYPE_KEEPALIVE) and key is not None:
                if not window.check(counter_in):
                    print("dropped: replay")
                    continue
                header = data[:HEADER.size]
                try:
                    payload = unseal(key, recv_dir, counter_in, header, data[HEADER.size:])
                except ValueError as e:
                    print(f"dropped: {e}")
                    continue
                window.update(counter_in)

                last_recv = now

                if msg_type == TYPE_DATA:
                    os.write(fd, payload)
                    print(f"udp -> tun  {len(payload)} bytes")

            else:
                print("dropped: unexpected message")

if __name__ == "__main__":
    mode, tun_ip = sys.argv[1], sys.argv[2]
    remote = sys.argv[3] if mode == "client" else None
    run(mode, tun_ip, remote)
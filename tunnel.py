import os, select, socket, sys
from protocol import pack, unpack, TYPE_DATA, HEADER, VERSION
from tun import open_tun
from crypto import seal, unseal, load_key, CLIENT_TO_SERVER, SERVER_TO_CLIENT

def run(mode, tun_ip, remote=None, port=443):    
    key = load_key()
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

    print(f"{mode} up, tun0 = {tun_ip}")
    counter = 0

    while True:
        readable, _, _ = select.select([fd, sock], [], [])

        if fd in readable:              # kernel -> us -> network
            packet = os.read(fd, 2048)
            if packet[0] >> 4 != 4 or peer is None:
                continue                # skip IPv6 noise, or no peer yet
            
            header = HEADER.pack(VERSION, TYPE_DATA, counter)
            datagram = header + seal(key, send_dir, counter, header, packet)
            
            sock.sendto(datagram, peer)
            #sock.sendto(pack(TYPE_DATA, counter, packet), peer)
            counter += 1
            print(f"tun -> udp  {len(packet)} bytes")

        if sock in readable:            # network -> us -> kernel
            data, addr = sock.recvfrom(65535)
            try:
                _, counter_in, _ = unpack(data)        # checks length and version, gives the counter
                header = data[:HEADER.size]                   # the header bytes, HEADER.size long
                payload = unseal(key, recv_dir, counter_in, header, data[HEADER.size:])
            except ValueError as e:
                print(f"dropped: {e}")
                continue
            if mode == "server":
                peer = addr
            os.write(fd, payload)
            print(f"udp -> tun  {len(payload)} bytes")

if __name__ == "__main__":
    mode, tun_ip = sys.argv[1], sys.argv[2]
    remote = sys.argv[3] if mode == "client" else None
    run(mode, tun_ip, remote)
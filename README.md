# PIRATED PROTON: a VPN written from scratch in Python

A small VPN tunnel I built to understand how VPNs work. It reads raw IP packets from a virtual network interface, encrypts them, and sends them over UDP to a server, which decrypts them and hands them to the Linux kernel. Written in Python, tested between WSL2 on my laptop and an Ubuntu VM on Azure.

> **This is a learning project, not production security software.** It has not been audited, it uses a shared pre-shared key instead of per-peer identities, and it supports one client. Use WireGuard for anything real.

## What it does

- Tunnels IPv4 traffic through a TUN interface (layer 3)
- Authenticated encryption of every packet with ChaCha20-Poly1305
- Per-session keys from an X25519 handshake (forward secrecy)
- Handshake authenticated with a pre-shared key, resistant to replay and reflection
- Sliding-window replay protection for data packets
- Keepalives and automatic recovery when the peer restarts or the path dies

## How it works

### Data path

```mermaid
flowchart LR
    A[Application] --> B[tun0 kernel interface]
    B --> C[tunnel.py reads the IP packet]
    C --> D[seal with ChaCha20-Poly1305]
    D --> E[UDP socket]
    E -. internet .-> F[UDP socket on the server]
    F --> G[replay check, then unseal]
    G --> H[write packet to tun0]
    H --> I[kernel delivers the packet]
```

The server's kernel answers pings sent to its tunnel address itself, and the reply travels the same way back.

### Handshake

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: HELLO (client public key, timestamp, tag)
    Note over S: verify tag, check freshness, derive session key
    S->>C: REPLY (server public key, tag bound to this HELLO)
    Note over C: verify tag, derive the same session key
    C->>S: DATA and KEEPALIVE (sealed)
    S->>C: DATA and KEEPALIVE (sealed)
```

Both sides generate a fresh X25519 key pair for every session. The shared secret goes through HKDF-SHA256, with the pre-shared key as salt and both public keys in the context string, to produce the 32-byte session key. The ephemeral private keys are discarded after the key is derived, so recorded sessions can't be decrypted later even if the pre-shared key leaks.

## Wire format

Every message starts with a 10-byte header in network byte order: 1 byte version, 1 byte type, 8 byte counter.

| Type | Value | Contents | UDP payload |
|---|---|---|---|
| HELLO | 2 | header, client public key (32), timestamp in ms (8), tag (16) | 66 bytes |
| REPLY | 3 | header, server public key (32), tag (16) | 58 bytes |
| DATA | 1 | header, sealed IP packet | packet + 26 bytes |
| KEEPALIVE | 4 | header, sealed empty payload | 26 bytes |

- **Handshake tags** are the first 16 bytes of HMAC-SHA256 keyed with the pre-shared key. The HELLO tag covers the header, public key and timestamp. The REPLY tag covers the header, the server's public key and the client's public key, so a REPLY only verifies for the HELLO it answers.
- **Data nonce** is 12 bytes: a 4-byte direction (0 client to server, 1 server to client) and the 8-byte counter. The direction prevents both sides from reusing a nonce under the same key.
- **The header is authenticated** by passing it as associated data, so it stays readable but cannot be changed without detection.
- **Overhead per packet** is 26 bytes (header and tag), plus 28 bytes of IP and UDP. The tunnel MTU is set to 1400 to leave room.

## Replay protection

HELLO messages carry a timestamp inside the tag. The server accepts one only if the tag verifies, the timestamp is within 30 seconds of its own clock, and it is newer than the last accepted HELLO. A recorded HELLO therefore stops working quickly and can't knock a live client off the server.

Data packets use a 64-entry sliding window over the packet counters (`replay.py`). The order matters: check the window, authenticate the packet, and only then record the counter. Recording before authentication would let forged packets with a huge counter push the window forward.

## Keepalives and recovery

Each side sends an authenticated, empty keepalive if it has sent nothing for 10 seconds. If nothing authentic has been received for 30 seconds, the session is considered dead:

- the client runs the handshake again with a fresh key and a fresh replay window
- the server forgets the session and waits for a new HELLO

Restarting the server while a client is running makes the tunnel recover by itself.

## Files

| File | Purpose |
|---|---|
| `protocol.py` | header format and message types |
| `crypto.py` | `seal` and `unseal` with ChaCha20-Poly1305 and the nonce layout |
| `handshake.py` | X25519 key exchange, HKDF, tags, `build_hello`, `handle_hello`, `client_handshake` |
| `replay.py` | sliding replay window |
| `tun.py` | creates the TUN device |
| `tunnel.py` | the client and server main loop |
| `server.py`, `client.py` | the first UDP echo prototype |
| `test_crypto.py`, `test_handshake.py`, `test_replay.py` | unit tests |

## Running it

Requirements: Linux (or WSL2) with `/dev/net/tun`, Python 3, and the `cryptography` package (`sudo apt install python3-cryptography`, since the tunnel runs under `sudo`).

```bash
# 1. make a pre-shared key and copy the same file to both machines
python3 -c "import os; print(os.urandom(32).hex())" > key.hex

# 2. server (UDP port 443 must be reachable; stop anything else using it)
sudo python3 tunnel.py server 10.9.0.1

# 3. client
sudo python3 tunnel.py client 10.9.0.2 <SERVER_IP>

# 4. try it
ping 10.9.0.1
```

`key.hex` is a secret and is listed in `.gitignore`. Never commit it.

## Tests

```bash
python3 test_crypto.py
python3 test_handshake.py
python3 test_replay.py
```

They cover the encrypt and decrypt round trip, tamper detection (ciphertext, header, wrong direction), key agreement on both sides, wrong pre-shared key, tag checks, stale and replayed HELLOs, rejection of a REPLY used as a HELLO, and the replay window edges including a huge counter jump.

## Demos

**Encrypted on the wire.** With `tcpdump -i any -A -n 'udp port 5000 or udp port 443'` on the server, a message sent with `echo "HELLO this is a secret message" | nc -u -w1 10.9.0.1 5000` is readable on `tun0` and unreadable on `eth0`, where only the 10-byte header is visible. Each data packet is 26 bytes longer than the plain packet.

**Data replay.** The client has a test hook, `DUP=1`, that sends every packet twice. Without the replay window, `ping` shows `(DUP!)` replies. With it, the server prints `dropped: replay` for each duplicate and the duplicates never reach the kernel.

**HELLO replay.** A second hook, `DUMP_HELLO=1`, saves the client's HELLO to a file. Sending that file to the server after the session has been replaced gives `dropped: replayed hello`, and after more than 30 seconds `dropped: stale hello`. The running tunnel is unaffected. These hooks exist only for the demos and must never be set in normal use.

## Benchmark

Ubuntu VM on Azure (Standard B2ats v2, Central India), client in WSL2 on a laptop. Ping is 100 packets. Throughput is iperf3 over TCP.

| | Ping avg | Ping min | Ping max | Jitter | Loss | Upload | Download |
|---|---|---|---|---|---|---|---|
| Direct (no VPN) | 41.9 ms | 38.0 ms | 57.2 ms | 2.7 ms | 0% | see note | 74.0 Mbit/s |
| toyvpn | 80.8 ms | 39.4 ms | 213.2 ms | 32.7 ms | 0% | 22.9 Mbit/s | 28.0 Mbit/s |

**Reading the numbers honestly:**

- The fastest round trip through the tunnel is only about 1.4 ms slower than the direct path, so the per-packet work (TUN read, encrypt, send, decrypt, TUN write) is cheap when the loop is idle.
- Average latency and jitter are worse. The server is a burstable VM size and the program is a single-threaded Python loop that must wake up for every packet, so CPU scheduling is the likely cause. I did not measure which factor dominates.
- Download through the tunnel reached roughly 38% of the direct download.
- *Note on the direct upload figure:* the direct baseline was measured at a different time from the tunnel runs and gave 8.9 Mbit/s, which is lower than the tunnel's own upload. A tunnel cannot be faster than the path it runs over, so that baseline upload is not a reliable ceiling (the network was probably different between runs). I did not repeat it, so I don't claim an upload overhead.
- I did not benchmark WireGuard. A kernel implementation would be expected to be much faster, because it avoids copying every packet into user space and back.

## Threat model

**What it protects against**
- A passive observer on the local network or anywhere on the path: payloads are encrypted, so they see only encrypted UDP, packet sizes, timing, and the packet counter.
- Modification of packets: any change to the payload or header fails authentication, and the packet is dropped before it reaches the kernel.
- Replay of recorded data packets (sliding window) and of recorded HELLO messages (timestamp).
- Reflection of a HELLO as a REPLY (the message type is inside the tag).
- Compromise of the pre-shared key after the fact: sessions are protected by forward secrecy.
- A stale or spare REPLY being accepted for a new session (the REPLY tag is bound to the client's public key).

**What it does not protect against**
- Anyone holding `key.hex`: they can impersonate either side. There are no per-peer identities.
- Traffic analysis: sizes, timing, and the number of packets are visible. Keepalive timing is visible too.
- Clock manipulation: HELLO freshness depends on the two machines agreeing within 30 seconds.
- Denial of service: an attacker who can drop or flood UDP packets can disrupt the tunnel.
- Bugs. It is unaudited code written by a student, with a single implementation and no formal review.
- Anonymity. The server operator still sees the traffic leaving the server, and sites see the server's address.

## Limits

- One client per server, by design.
- IPv4 only; IPv6 packets are ignored.
- No rekeying during a long session. The counter is 64 bits, so it won't run out, but the session key is only replaced when the session times out.
- The client blocks for up to five seconds while it re-handshakes, so traffic in that window is lost.
- Python, single thread, one system call per packet.

## What I learned

- A TUN device is just a file descriptor that hands you raw IP packets, and that read and write loop is the core of every VPN.
- Authenticated encryption needs a nonce that is never reused under one key. Counters that restart at zero in both directions would have broken it, which is why the nonce includes a direction and why every session gets a fresh key.
- Tests that never call a function can't catch bugs in it. Swapped key arguments in the handshake, and a tag that did not cover the message type, were both found by writing round-trip tests and by reading packet captures.
- Authentication order matters: anything that changes state (the replay window, the peer address, the timeout timer) must only be updated after a packet has authenticated.
- A packet capture of a failed handshake showed a real bug: a spare REPLY was left in the socket buffer and accepted by the next handshake. Looking at bytes on the wire beats guessing.

## Ideas for later

- Rewrite the hot path in Go or Rust, and batch packets to cut system calls
- Per-peer long-term key pairs, as WireGuard does, instead of a shared key
- Multiple clients with a session table
- Periodic rekeying
- A server-issued challenge instead of timestamps, so clocks no longer need to agree

import unittest
import os
from handshake import *

class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.psk = b"test pre-shared key"

    def make_keypairs(self):
        client_priv, client_pub = new_keypair()
        server_priv, server_pub = new_keypair()
        return client_priv, client_pub, server_priv, server_pub

    def test_client_and_server_derive_the_same_key(self):
        client_priv, client_pub, server_priv, server_pub = self.make_keypairs()

        client_key = derive_key(
            client_priv, server_pub, self.psk, client_pub, server_pub
        )
        server_key = derive_key(
            server_priv, client_pub, self.psk, client_pub, server_pub
        )

        self.assertEqual(len(client_key), 32)
        self.assertEqual(client_key, server_key)

    def test_different_psk_derives_a_different_key(self):
        client_priv, client_pub, server_priv, server_pub = self.make_keypairs()

        client_key = derive_key(
            client_priv, server_pub, self.psk, client_pub, server_pub
        )
        server_key = derive_key(
            server_priv, client_pub, b"wrong pre-shared key", client_pub, server_pub
        )

        self.assertNotEqual(client_key, server_key)

    def test_tampered_peer_public_key_changes_key_or_is_rejected(self):
        client_priv, client_pub, _, server_pub = self.make_keypairs()
        expected_key = derive_key(
            client_priv, server_pub, self.psk, client_pub, server_pub
        )
        tampered_server_pub = bytearray(server_pub)
        tampered_server_pub[0] ^= 1
        tampered_server_pub = bytes(tampered_server_pub)

        try:
            tampered_key = derive_key(
                client_priv,
                tampered_server_pub,
                self.psk,
                client_pub,
                tampered_server_pub,
            )
        except ValueError:
            return

        self.assertNotEqual(expected_key, tampered_key)

    def test_new_keypairs_have_distinct_public_keys(self):
        _, first_public_key = new_keypair()
        _, second_public_key = new_keypair()

        self.assertNotEqual(first_public_key, second_public_key)

    def test_check_tag_accepts_valid_tag_and_rejects_changes(self):
        data = b"handshake transcript"
        received_tag = tag(self.psk, data)

        self.assertTrue(check_tag(self.psk, data, received_tag))
        self.assertFalse(check_tag(self.psk, data + b"!", received_tag))
        self.assertFalse(check_tag(b"wrong pre-shared key", data, received_tag))

    def test_handle_hello_roundtrip(self):
        psk = os.urandom(32)
        priv, pub = new_keypair()                          # the client's keypair
        ts = 1_700_000_000_000
        hello = build_hello(pub, psk, now_ms=ts)

        reply, server_key, client_pub, received_ts = handle_hello(
            hello, psk, now_ms=ts
        )
        self.assertEqual(client_pub, pub)
        self.assertEqual(received_ts, ts)

        server_pub = reply[HEADER.size:HEADER.size + 32]
        self.assertTrue(
            check_tag(psk, reply[:HEADER.size + 32], reply[HEADER.size + 32:])
        )

        client_key = derive_key(priv, server_pub, psk, pub, server_pub)
        self.assertEqual(client_key, server_key)

    def test_handle_hello_rejects_stale_timestamp(self):
        _, pub = new_keypair()
        ts = 1_700_000_000_000
        hello = build_hello(pub, self.psk, now_ms=ts)

        with self.assertRaises(ValueError):
            handle_hello(hello, self.psk, now_ms=ts + 31_000)

    def test_handle_hello_rejects_future_timestamp(self):
        _, pub = new_keypair()
        ts = 1_700_000_000_000
        hello = build_hello(pub, self.psk, now_ms=ts)

        with self.assertRaises(ValueError):
            handle_hello(hello, self.psk, now_ms=ts - 31_000)

    def test_handle_hello_rejects_replayed_timestamp(self):
        _, pub = new_keypair()
        ts = 1_700_000_000_000
        hello = build_hello(pub, self.psk, now_ms=ts)

        with self.assertRaises(ValueError):
            handle_hello(hello, self.psk, last_ts=ts, now_ms=ts)

        _, _, _, received_ts = handle_hello(
            hello, self.psk, last_ts=ts - 1, now_ms=ts
        )
        self.assertEqual(received_ts, ts)

    def test_handle_hello_rejects_tampered_hello(self):
        psk = os.urandom(32)
        _, pub = new_keypair()
        ts = 1_700_000_000_000
        hello = bytearray(build_hello(pub, psk, now_ms=ts))
        hello[HEADER.size] ^= 1                    # flip one bit in the public key
        with self.assertRaises(ValueError):
            handle_hello(bytes(hello), psk, now_ms=ts)

    def test_handle_hello_rejects_tampered_timestamp(self):
        _, pub = new_keypair()
        ts = 1_700_000_000_000
        hello = bytearray(build_hello(pub, self.psk, now_ms=ts))
        hello[HEADER.size + 32] ^= 1

        with self.assertRaises(ValueError):
            handle_hello(bytes(hello), self.psk, now_ms=ts)

    def test_handle_hello_rejects_a_reply_as_hello(self):
        psk = os.urandom(32)
        _, pub = new_keypair()
        header = HEADER.pack(VERSION, TYPE_REPLY, 0)     # a REPLY, not a HELLO
        fake = header + pub + tag(psk, header + pub)
        with self.assertRaises(ValueError):
            handle_hello(fake, psk)

if __name__ == "__main__":
    unittest.main()

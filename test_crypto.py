import unittest

from crypto import (
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT,
    make_nonce,
    seal,
    unseal,
)


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.header = b"test header"
        self.plaintext = b"hello, encrypted world"

    def test_make_nonce_encodes_direction_and_counter(self):
        nonce = make_nonce(CLIENT_TO_SERVER, 42)

        self.assertEqual(len(nonce), 12)
        self.assertEqual(nonce, b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00*")
        self.assertNotEqual(nonce, make_nonce(SERVER_TO_CLIENT, 42))
        self.assertNotEqual(nonce, make_nonce(CLIENT_TO_SERVER, 43))

    def test_seal_and_unseal_round_trip_with_supplied_key(self):
        ciphertext = seal(
            self.key, CLIENT_TO_SERVER, 7, self.header, self.plaintext
        )

        self.assertNotEqual(ciphertext, self.plaintext)
        self.assertEqual(
            unseal(self.key, CLIENT_TO_SERVER, 7, self.header, ciphertext),
            self.plaintext,
        )

    def test_unseal_rejects_modified_ciphertext(self):
        ciphertext = seal(
            self.key, CLIENT_TO_SERVER, 7, self.header, self.plaintext
        )
        tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])

        with self.assertRaisesRegex(ValueError, "authentication failed"):
            unseal(self.key, CLIENT_TO_SERVER, 7, self.header, tampered)

    def test_unseal_rejects_different_header_direction_or_key(self):
        ciphertext = seal(
            self.key, CLIENT_TO_SERVER, 7, self.header, self.plaintext
        )

        for key, direction, header in (
            (self.key, CLIENT_TO_SERVER, b"other header"),
            (self.key, SERVER_TO_CLIENT, self.header),
            (bytes(reversed(range(32))), CLIENT_TO_SERVER, self.header),
        ):
            with self.subTest(direction=direction, header=header):
                with self.assertRaisesRegex(ValueError, "authentication failed"):
                    unseal(key, direction, 7, header, ciphertext)


if __name__ == "__main__":
    unittest.main()

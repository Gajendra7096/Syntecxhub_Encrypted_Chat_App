import unittest

from Crypto.Random import get_random_bytes

from crypto_utils import decrypt_message, encrypt_message


class CryptoTests(unittest.TestCase):
    def test_encrypt_decrypt_round_trip(self) -> None:
        key = get_random_bytes(32)
        packet = encrypt_message(key, "hello from Syntecxhub")
        self.assertEqual(decrypt_message(key, packet), "hello from Syntecxhub")

    def test_fresh_nonce_for_each_message(self) -> None:
        key = get_random_bytes(32)
        first = encrypt_message(key, "same text")
        second = encrypt_message(key, "same text")
        self.assertNotEqual(first["nonce"], second["nonce"])

    def test_wrong_key_fails_authentication(self) -> None:
        key = get_random_bytes(32)
        wrong_key = get_random_bytes(32)
        packet = encrypt_message(key, "secret")
        with self.assertRaises(ValueError):
            decrypt_message(wrong_key, packet)


if __name__ == "__main__":
    unittest.main()

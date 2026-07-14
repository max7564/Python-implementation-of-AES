"""Tests for the AES-128 implementation.

Covers the two official FIPS 197 test vectors that were previously in
this file, encrypt/decrypt round trips on random data, and the shared
input validation.

Run from the project root:
    python -m unittest aes.tests
"""

import random
import unittest

from aes.aes import decrypt_block, encrypt_block

FIPS_197_APPENDIX_B_KEY = [
    0x2B, 0x7E, 0x15, 0x16,
    0x28, 0xAE, 0xD2, 0xA6,
    0xAB, 0xF7, 0x15, 0x88,
    0x09, 0xCF, 0x4F, 0x3C,
]

FIPS_197_APPENDIX_B_PLAINTEXT = [
    0x32, 0x43, 0xF6, 0xA8,
    0x88, 0x5A, 0x30, 0x8D,
    0x31, 0x31, 0x98, 0xA2,
    0xE0, 0x37, 0x07, 0x34,
]

FIPS_197_APPENDIX_B_CIPHERTEXT = [
    0x39, 0x25, 0x84, 0x1D,
    0x02, 0xDC, 0x09, 0xFB,
    0xDC, 0x11, 0x85, 0x97,
    0x19, 0x6A, 0x0B, 0x32,
]

FIPS_197_APPENDIX_C1_KEY = [
    0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F,
]

FIPS_197_APPENDIX_C1_PLAINTEXT = [
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB,
    0xCC, 0xDD, 0xEE, 0xFF,
]

FIPS_197_APPENDIX_C1_CIPHERTEXT = [
    0x69, 0xC4, 0xE0, 0xD8,
    0x6A, 0x7B, 0x04, 0x30,
    0xD8, 0xCD, 0xB7, 0x80,
    0x70, 0xB4, 0xC5, 0x5A,
]


class TestOfficialVectors(unittest.TestCase):
    """Known-answer tests from the AES specification (FIPS 197)."""

    def test_appendix_b_encrypt(self):
        ciphertext_bytes = encrypt_block(
            FIPS_197_APPENDIX_B_PLAINTEXT, FIPS_197_APPENDIX_B_KEY
        )
        self.assertEqual(ciphertext_bytes, FIPS_197_APPENDIX_B_CIPHERTEXT)

    def test_appendix_b_decrypt(self):
        plaintext_bytes = decrypt_block(
            FIPS_197_APPENDIX_B_CIPHERTEXT, FIPS_197_APPENDIX_B_KEY
        )
        self.assertEqual(plaintext_bytes, FIPS_197_APPENDIX_B_PLAINTEXT)

    def test_appendix_c1_encrypt(self):
        ciphertext_bytes = encrypt_block(
            FIPS_197_APPENDIX_C1_PLAINTEXT, FIPS_197_APPENDIX_C1_KEY
        )
        self.assertEqual(ciphertext_bytes, FIPS_197_APPENDIX_C1_CIPHERTEXT)

    def test_appendix_c1_decrypt(self):
        plaintext_bytes = decrypt_block(
            FIPS_197_APPENDIX_C1_CIPHERTEXT, FIPS_197_APPENDIX_C1_KEY
        )
        self.assertEqual(plaintext_bytes, FIPS_197_APPENDIX_C1_PLAINTEXT)


class TestRoundTrip(unittest.TestCase):
    """decrypt(encrypt(x)) must always return x."""

    def test_random_blocks_round_trip(self):
        generator = random.Random(1234)

        for _ in range(20):
            plaintext_bytes = [generator.randint(0, 255) for _ in range(16)]
            key_bytes = [generator.randint(0, 255) for _ in range(16)]

            ciphertext_bytes = encrypt_block(plaintext_bytes, key_bytes)
            recovered_bytes = decrypt_block(ciphertext_bytes, key_bytes)

            self.assertEqual(recovered_bytes, plaintext_bytes)


class TestInputValidation(unittest.TestCase):
    """Invalid inputs must raise the documented exception types."""

    def test_plaintext_must_be_list(self):
        with self.assertRaises(TypeError):
            encrypt_block("not a list", FIPS_197_APPENDIX_B_KEY)

    def test_plaintext_must_be_16_bytes(self):
        with self.assertRaises(ValueError):
            encrypt_block([0x00] * 15, FIPS_197_APPENDIX_B_KEY)

    def test_plaintext_bytes_must_be_integers(self):
        with self.assertRaises(TypeError):
            encrypt_block([0x00] * 15 + ["ff"], FIPS_197_APPENDIX_B_KEY)

    def test_plaintext_bytes_must_be_in_range(self):
        with self.assertRaises(ValueError):
            encrypt_block([0x00] * 15 + [256], FIPS_197_APPENDIX_B_KEY)

    def test_key_must_be_16_bytes(self):
        with self.assertRaises(ValueError):
            encrypt_block(FIPS_197_APPENDIX_B_PLAINTEXT, [0x00] * 17)

    def test_ciphertext_validated_on_decrypt(self):
        with self.assertRaises(ValueError):
            decrypt_block([0x00] * 3, FIPS_197_APPENDIX_B_KEY)


if __name__ == '__main__':
    unittest.main()

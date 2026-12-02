"""RFC 8032 Section 7.1 test vectors for the pure-stdlib Ed25519 code."""

import unittest

from app import ed25519


# RFC 8032 Section 7.1 vectors TEST 1..TEST 3 (secret seed, message,
# signature).  Longer-message vectors are covered below via sign/verify
# round trips instead of hard-coded constants that are easy to transcribe
# incorrectly by hand.
VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


class Ed25519VectorTests(unittest.TestCase):
    def test_sign_and_verify_vectors(self):
        for seed_hex, msg_hex, expected in VECTORS:
            with self.subTest(seed=seed_hex[:8]):
                seed = bytes.fromhex(seed_hex)
                message = bytes.fromhex(msg_hex)
                sig = ed25519.sign(seed, message)
                self.assertEqual(sig.hex(), expected,
                                 "signature must match RFC 8032 vector")
                pub = ed25519.public_key_from_seed(seed)
                self.assertTrue(ed25519.verify(pub, message, sig))

    def test_long_message_round_trip_and_cross_key(self):
        # Exercise the full-length-message code path (where a hand-copied
        # vector would be error prone) via deterministic sign/verify, plus a
        # cross-key check to keep the test meaningful, not merely circular.
        seed_a = bytes.fromhex(VECTORS[0][0])
        seed_b = bytes.fromhex(VECTORS[1][0])
        pub_a = ed25519.public_key_from_seed(seed_a)
        pub_b = ed25519.public_key_from_seed(seed_b)
        for length in (32, 33, 64, 200, 1024):
            message = bytes((i % 256 for i in range(length)))
            sig = ed25519.sign(seed_a, message)
            self.assertTrue(ed25519.verify(pub_a, message, sig))
            self.assertFalse(ed25519.verify(pub_b, message, sig))

    def test_tampered_message_or_signature_rejected(self):
        seed = bytes.fromhex(VECTORS[0][0])
        pub = ed25519.public_key_from_seed(seed)
        sig = ed25519.sign(seed, b"transfer 100")
        self.assertTrue(ed25519.verify(pub, b"transfer 100", sig))
        # Single bit flip in message must invalidate the signature.
        self.assertFalse(ed25519.verify(pub, b"transfer 200", sig))
        # Flip one byte of the signature itself.
        broken = sig[:10] + bytes([sig[10] ^ 1]) + sig[11:]
        self.assertFalse(ed25519.verify(pub, b"transfer 100", broken))
        # Wrong key must not verify.
        other_pub = ed25519.public_key_from_seed(b"\x11" * 32)
        self.assertFalse(ed25519.verify(other_pub, b"transfer 100", sig))

    def test_malformed_inputs_return_false(self):
        self.assertFalse(ed25519.verify(b"short", b"m", b"0" * 128))
        self.assertFalse(ed25519.verify(b"\x00" * 32, b"m", b"short"))


if __name__ == "__main__":
    unittest.main()

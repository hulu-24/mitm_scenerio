import json
import unittest

from attacker import intercept_and_modify
from crypto_utils import build_secure_packet, generate_aes_key, generate_rsa_key_pair


class AttackerTests(unittest.TestCase):
    def test_active_attacker_modifies_plaintext_message(self):
        packet = json.dumps({
            "mode": "insecure",
            "message": "Yarın toplantı saat 10'da",
        })

        modified = json.loads(intercept_and_modify(
            packet,
            attack_mode="active",
            replacement_msg="Yarın toplantı iptal edildi",
        ))

        self.assertEqual(modified["message"], "Yarın toplantı iptal edildi")

    def test_active_attacker_tampers_ciphertext_without_plaintext(self):
        private_key, _ = generate_rsa_key_pair()
        aes_key = generate_aes_key()
        packet = build_secure_packet(
            message="Yarın toplantı saat 10'da",
            private_key=private_key,
            aes_key=aes_key,
            mode="full",
        )

        original = json.loads(packet)
        modified = json.loads(intercept_and_modify(
            packet,
            attack_mode="active",
            replacement_msg="Yarın toplantı iptal edildi",
        ))

        self.assertNotIn("message", modified)
        self.assertNotEqual(modified["ciphertext_b64"], original["ciphertext_b64"])


if __name__ == "__main__":
    unittest.main()

import base64
import json
import unittest

from crypto_utils import (
    build_secure_packet,
    generate_aes_key,
    generate_rsa_key_pair,
    serialize_public_key,
)
from receiver import process_packet


class ReceiverPacketTests(unittest.TestCase):
    def test_insecure_modified_message_is_accepted(self):
        packet = json.dumps({
            "mode": "insecure",
            "message": "Yarın toplantı iptal edildi",
        })

        result = process_packet(packet)

        self.assertTrue(result["integrity_ok"])
        self.assertEqual(result["message"], "Yarın toplantı iptal edildi")

    def test_hash_mode_rejects_modified_message(self):
        private_key, public_key = generate_rsa_key_pair()
        packet = json.loads(build_secure_packet(
            message="Yarın toplantı saat 10'da",
            private_key=private_key,
            mode="hash",
        ))
        packet["sender_public_key"] = serialize_public_key(public_key)
        packet["message"] = "Yarın toplantı iptal edildi"

        result = process_packet(json.dumps(packet))

        self.assertFalse(result["integrity_ok"])
        self.assertFalse(result["hash_ok"])

    def test_signature_mode_rejects_modified_message(self):
        private_key, public_key = generate_rsa_key_pair()
        packet = json.loads(build_secure_packet(
            message="Yarın toplantı saat 10'da",
            private_key=private_key,
            mode="signature",
        ))
        packet["sender_public_key"] = serialize_public_key(public_key)
        packet["message"] = "Yarın toplantı iptal edildi"

        result = process_packet(json.dumps(packet))

        self.assertFalse(result["integrity_ok"])
        self.assertFalse(result["signature_ok"])

    def test_full_mode_rejects_tampered_ciphertext(self):
        private_key, public_key = generate_rsa_key_pair()
        aes_key = generate_aes_key()
        packet = json.loads(build_secure_packet(
            message="Yarın toplantı saat 10'da",
            private_key=private_key,
            aes_key=aes_key,
            mode="full",
        ))
        packet["sender_public_key"] = serialize_public_key(public_key)
        packet["aes_key_b64"] = base64.b64encode(aes_key).decode("utf-8")

        ciphertext = bytearray(base64.b64decode(packet["ciphertext_b64"]))
        ciphertext[0] ^= 0x01
        packet["ciphertext_b64"] = base64.b64encode(bytes(ciphertext)).decode("utf-8")

        result = process_packet(json.dumps(packet))

        self.assertFalse(result["integrity_ok"])
        self.assertFalse(result["decryption_ok"])


if __name__ == "__main__":
    unittest.main()

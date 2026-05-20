import unittest

from crypto_utils import (
    aes_decrypt,
    aes_encrypt,
    compute_sha256,
    generate_aes_key,
    generate_rsa_key_pair,
    sign_message,
    verify_integrity,
    verify_signature,
)


class CryptoUtilsTests(unittest.TestCase):
    def test_sha256_integrity_detects_message_change(self):
        original = "Yarın toplantı saat 10'da"
        modified = "Yarın toplantı iptal edildi"

        digest = compute_sha256(original)

        self.assertTrue(verify_integrity(digest, original))
        self.assertFalse(verify_integrity(digest, modified))

    def test_rsa_signature_detects_message_change(self):
        private_key, public_key = generate_rsa_key_pair()
        original = "Yarın toplantı saat 10'da"
        modified = "Yarın toplantı iptal edildi"

        signature = sign_message(private_key, original)

        self.assertTrue(verify_signature(public_key, original, signature))
        self.assertFalse(verify_signature(public_key, modified, signature))

    def test_aes_gcm_decrypts_original_plaintext(self):
        key = generate_aes_key()
        message = "Gizli toplantı bilgisi"

        encrypted = aes_encrypt(key, message)
        decrypted = aes_decrypt(key, encrypted["ciphertext_b64"], encrypted["nonce_b64"])

        self.assertEqual(decrypted, message)


if __name__ == "__main__":
    unittest.main()

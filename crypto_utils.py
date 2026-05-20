"""
crypto_utils.py
================
Kriptografik yardımcı fonksiyonlar modülü.
SHA-256, RSA (anahtar üretimi + imzalama + doğrulama) ve AES işlemlerini içerir.

Kullanılan kütüphaneler:
  - hashlib      : SHA-256 hash
  - cryptography : RSA anahtar üretimi, imzalama, AES-GCM şifreleme
"""

import hashlib
import os
import json
import base64

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ─────────────────────────────────────────────
# 1. SHA-256 HASH
# ─────────────────────────────────────────────

def compute_sha256(message: str) -> str:
    """
    Verilen mesajın SHA-256 hash değerini hesaplar.

    Parametreler:
        message (str): Hash'i alınacak mesaj.

    Dönüş:
        str: 64 karakter hexadecimal hash değeri.

    """
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def verify_integrity(original_hash: str, received_message: str) -> bool:
    """
    Alınan mesajın hash'ini, orijinal hash ile karşılaştırarak
    mesajın bütünlüğünü doğrular.

    Parametreler:
        original_hash (str)    : Gönderilen mesajın SHA-256 hash değeri.
        received_message (str) : Alınan mesaj metni.

    Dönüş:
        bool: Mesaj değiştirilmemişse True, bozulmuşsa False.
    """
    recalculated = compute_sha256(received_message)
    return recalculated == original_hash


# ─────────────────────────────────────────────
# 2. RSA ANAHTAR ÜRETİMİ
# ─────────────────────────────────────────────

def generate_rsa_key_pair():
    """
    2048-bit RSA anahtar çifti üretir.

    Dönüş:
        tuple: (private_key, public_key) nesneleri (cryptography kütüphanesi nesneleri).

    RSA Mantığı:
        - Özel anahtar (private key): Sadece sahibinde bulunur, imzalamak için kullanılır.
        - Açık anahtar  (public key) : Herkese dağıtılır, imzayı doğrulamak için kullanılır.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,  # Standart RSA açık üs değeri
        key_size=2048           # Güvenlik seviyesi: 2048-bit
    )
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key(public_key) -> str:
    """
    RSA açık anahtarını PEM formatında string'e dönüştürür.
    Ağ üzerinden göndermek veya GUI'de göstermek için kullanılır.
    """
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem_bytes.decode("utf-8")


def deserialize_public_key(pem_str: str):
    """
    PEM formatındaki string'i RSA açık anahtar nesnesine dönüştürür.
    """
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


# ─────────────────────────────────────────────
# 3. DİJİTAL İMZA (RSA-PSS + SHA-256)
# ─────────────────────────────────────────────

def sign_message(private_key, message: str) -> bytes:
    """
    Mesajı gönderenin özel anahtarıyla RSA-PSS algoritması ile imzalar.

    Parametreler:
        private_key : RSA özel anahtar nesnesi.
        message (str): İmzalanacak mesaj metni.

    Dönüş:
        bytes: İmza verisi (binary).

    Nasıl Çalışır:
        1. Mesajın SHA-256 hash'i alınır.
        2. Hash, özel anahtar ile şifrelenir (imzalanır).
        3. Oluşan imza, mesajla birlikte gönderilir.
    """
    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature


def verify_signature(public_key, message: str, signature: bytes) -> bool:
    """
    Alınan mesajın imzasını, gönderenin açık anahtarıyla doğrular.

    Parametreler:
        public_key  : Gönderenin RSA açık anahtarı.
        message (str): Alınan mesaj metni.
        signature (bytes): İmza verisi.

    Dönüş:
        bool: İmza geçerliyse True, geçersizse False.

    Nasıl Çalışır:
        1. Alınan mesajın SHA-256 hash'i alınır.
        2. İmza, açık anahtar ile çözülür.
        3. Çözülen hash ile hesaplanan hash karşılaştırılır.
        - Saldırgan mesajı değiştirirse hash uyuşmaz → False döner.
    """
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def signature_to_b64(signature: bytes) -> str:
    """İmzayı Base64 string'e çevirir (görüntüleme / ağ transferi için)."""
    return base64.b64encode(signature).decode("utf-8")


def b64_to_signature(b64_str: str) -> bytes:
    """Base64 string'i imza byte dizisine çevirir."""
    return base64.b64decode(b64_str.encode("utf-8"))


# ─────────────────────────────────────────────
# 4. AES-GCM ŞİFRELEME
# ─────────────────────────────────────────────

def generate_aes_key() -> bytes:
    """
    Rastgele 256-bit (32 byte) AES anahtarı üretir.
    Bu anahtar simetrik şifreleme için kullanılır.
    """
    return os.urandom(32)   # 256-bit AES anahtarı


def aes_encrypt(key: bytes, plaintext: str) -> dict:
    """
    Mesajı AES-GCM modunda şifreler.

    Parametreler:
        key (bytes)       : 256-bit AES anahtarı.
        plaintext (str)   : Şifrelenecek mesaj.

    Dönüş:
        dict: {
            'ciphertext_b64': str,  # Şifreli veri (Base64)
            'nonce_b64': str        # Tek kullanımlık rastgele değer (Base64)
        }

    GCM Modu Avantajları:
        - Şifreleme + bütünlük doğrulaması aynı anda yapılır.
        - Nonce her şifrelemede farklı olmalıdır.
    """
    nonce = os.urandom(12)           # 96-bit nonce (GCM standardı)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return {
        "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8"),
        "nonce_b64": base64.b64encode(nonce).decode("utf-8")
    }


def aes_decrypt(key: bytes, ciphertext_b64: str, nonce_b64: str) -> str:
    """
    AES-GCM ile şifrelenmiş mesajı çözer.

    Parametreler:
        key (bytes)           : 256-bit AES anahtarı.
        ciphertext_b64 (str)  : Şifreli veri (Base64).
        nonce_b64 (str)       : Nonce değeri (Base64).

    Dönüş:
        str: Çözülmüş mesaj metni.

    Hata:
        Exception: Veri bozulduysa veya anahtar yanlışsa hata fırlatır.
    """
    ciphertext = base64.b64decode(ciphertext_b64.encode("utf-8"))
    nonce = base64.b64decode(nonce_b64.encode("utf-8"))
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext_bytes.decode("utf-8")


def aes_key_to_b64(key: bytes) -> str:
    """AES anahtarını Base64 string'e çevirir (güvenli saklama/transfer için)."""
    return base64.b64encode(key).decode("utf-8")


def b64_to_aes_key(b64_str: str) -> bytes:
    """Base64 string'i AES anahtar byte dizisine çevirir."""
    return base64.b64decode(b64_str.encode("utf-8"))


# ─────────────────────────────────────────────
# 5. PAKET SERİLEŞTİRME YARDIMCILARI
# ─────────────────────────────────────────────

def build_secure_packet(
    message: str,
    private_key,
    aes_key: bytes = None,
    mode: str = "hash"
) -> str:
    """
    Güvenlik moduna göre mesaj paketi oluşturur.

    Modlar:
        'hash'      → Mesaj + SHA-256 hash
        'signature' → Mesaj + SHA-256 hash + RSA imzası
        'full'      → AES şifreli mesaj + SHA-256 hash + RSA imzası

    Dönüş:
        str: JSON formatında paket.
    """
    packet = {"mode": mode}

    if mode == "full" and aes_key:
        # AES ile şifrele
        enc = aes_encrypt(aes_key, message)
        packet["ciphertext_b64"] = enc["ciphertext_b64"]
        packet["nonce_b64"] = enc["nonce_b64"]
        # Hash ve imzayı plaintext üzerinden hesapla
        packet["hash"] = compute_sha256(message)
        sig = sign_message(private_key, message)
        packet["signature_b64"] = signature_to_b64(sig)
    elif mode == "signature":
        packet["message"] = message
        packet["hash"] = compute_sha256(message)
        sig = sign_message(private_key, message)
        packet["signature_b64"] = signature_to_b64(sig)
    else:  # hash modu
        packet["message"] = message
        packet["hash"] = compute_sha256(message)

    return json.dumps(packet)


def parse_secure_packet(packet_json: str) -> dict:
    """JSON paketi sözlüğe çevirir."""
    return json.loads(packet_json)

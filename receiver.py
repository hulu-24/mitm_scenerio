"""
receiver.py
===========
Receiver tarafını simüle eden modül.

Yapılan İşlemler:
  1. Attacker proxy'sinden gelen paketi alır.
  2. Güvenlik moduna göre doğrulama yapar:
     - Hash modu       → SHA-256 hash kontrolü
     - İmza modu       → RSA imzası doğrulaması
     - Tam güvenlik    → AES şifre çözme + hash + imza
  3. Sonucu terminal'e ve log dosyasına yazar.

Kullanım:
  python receiver.py
"""

import socket
import json
import argparse
from pathlib import Path
from datetime import datetime

from crypto_utils import (
    verify_integrity,
    verify_signature,
    aes_decrypt,
    deserialize_public_key,
    b64_to_signature,
    b64_to_aes_key,
)

# ─── Ağ sabitleri ───────────────────────────
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 9002
BUFFER_SIZE = 65536
LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "receiver.log"


def log(msg: str, status: str = "INFO"):
    """Renkli terminal çıktısı üretir ve aynı satırı logs/receiver.log dosyasına yazar."""
    colors = {
        "INFO"   : "\033[94m",
        "OK"     : "\033[92m",
        "FAIL"   : "\033[91m",
        "WARN"   : "\033[93m",
        "RESET"  : "\033[0m"
    }
    c = colors.get(status, colors["INFO"])
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{c}[{ts}][{status}] {msg}{colors['RESET']}")
    try:
        LOG_DIR.mkdir(exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"[{ts}][{status}] {msg}\n")
    except OSError:
        pass


def process_packet(packet_json: str) -> dict:
    """
    Gelen paketi işler ve doğrulama sonuçlarını döndürür.

    Parametreler:
        packet_json (str): JSON formatındaki mesaj paketi.

    Dönüş:
        dict: {
            'message'        : str,   # Alınan mesaj
            'mode'           : str,   # Güvenlik modu
            'hash_ok'        : bool,  # Hash doğrulama sonucu
            'signature_ok'   : bool,  # İmza doğrulama sonucu
            'decryption_ok'  : bool,  # AES şifre çözme sonucu
            'integrity_ok'   : bool,  # Genel bütünlük durumu
            'details'        : list   # Adım adım sonuçlar
        }
    """
    result = {
        "message"       : "",
        "mode"          : "unknown",
        "hash_ok"       : None,
        "signature_ok"  : None,
        "decryption_ok" : None,
        "integrity_ok"  : False,
        "details"       : []
    }

    try:
        packet = json.loads(packet_json)
    except json.JSONDecodeError as e:
        result["details"].append(f"[HATA] JSON ayrıştırma hatası: {e}")
        return result

    mode = packet.get("mode", "insecure")
    result["mode"] = mode
    pub_key_pem = packet.get("sender_public_key")

    # ────────────────────────────────────────
    # MOD 1: Güvensiz İletişim
    # ────────────────────────────────────────
    if mode == "insecure":
        message = packet.get("message", "")
        result["message"] = message
        result["integrity_ok"] = True   # Doğrulama yapılmıyor!
        result["details"].append("[UYARI] Güvensiz mod — hiçbir doğrulama yapılmıyor")
        log(f"Mesaj alındı (güvensiz): \"{message}\"", "WARN")

    # ────────────────────────────────────────
    # MOD 2: Hash Koruması
    # ────────────────────────────────────────
    elif mode == "hash":
        message       = packet.get("message", "")
        original_hash = packet.get("hash", "")
        result["message"] = message

        hash_ok = verify_integrity(original_hash, message)
        result["hash_ok"] = hash_ok

        if hash_ok:
            result["integrity_ok"] = True
            result["details"].append("[OK] SHA-256 Hash doğrulama BAŞARILI")
            log(f"Hash doğrulama BAŞARILI — Mesaj: \"{message}\"", "OK")
        else:
            result["integrity_ok"] = False
            result["details"].append("[FAIL] SHA-256 Hash doğrulama BAŞARISIZ — Mesaj değiştirildi!")
            log("Hash doğrulama BAŞARISIZ — Mesaj bütünlüğü bozuldu!", "FAIL")

    # ────────────────────────────────────────
    # MOD 3: Dijital İmza Koruması
    # ────────────────────────────────────────
    elif mode == "signature":
        message       = packet.get("message", "")
        original_hash = packet.get("hash", "")
        sig_b64       = packet.get("signature_b64", "")
        result["message"] = message

        # 2a. Hash kontrolü
        hash_ok = verify_integrity(original_hash, message)
        result["hash_ok"] = hash_ok

        if hash_ok:
            result["details"].append("[OK] SHA-256 Hash doğrulama BAŞARILI")
        else:
            result["details"].append("[FAIL] SHA-256 Hash uyuşmuyor — mesaj değiştirildi!")
            log("Hash BAŞARISIZ", "FAIL")

        # 2b. RSA İmza doğrulaması
        if pub_key_pem and sig_b64:
            try:
                public_key = deserialize_public_key(pub_key_pem)
                signature  = b64_to_signature(sig_b64)
                sig_ok     = verify_signature(public_key, message, signature)
                result["signature_ok"] = sig_ok

                if sig_ok:
                    result["details"].append("[OK] RSA Dijital İmza doğrulama BAŞARILI")
                    log("İmza doğrulama BAŞARILI", "OK")
                else:
                    result["details"].append("[FAIL] RSA İmza doğrulama BAŞARISIZ — imza geçersiz!")
                    log("İmza doğrulama BAŞARISIZ!", "FAIL")
            except Exception as e:
                result["details"].append(f"[HATA] İmza doğrulama hatası: {e}")
                result["signature_ok"] = False
        else:
            result["details"].append("[UYARI] Public key veya imza eksik")
            result["signature_ok"] = False

        result["integrity_ok"] = hash_ok and bool(result["signature_ok"])

        if result["integrity_ok"]:
            log(f"Mesaj doğrulandı: \"{message}\"", "OK")
        else:
            log("Mesaj bütünlüğü veya kimliği doğrulanamadı — REDDEDİLDİ", "FAIL")

    # ────────────────────────────────────────
    # MOD 4: Tam Güvenlik (AES + RSA + Hash)
    # ────────────────────────────────────────
    elif mode == "full":
        ciphertext_b64 = packet.get("ciphertext_b64", "")
        nonce_b64      = packet.get("nonce_b64", "")
        original_hash  = packet.get("hash", "")
        sig_b64        = packet.get("signature_b64", "")
        aes_key_b64    = packet.get("aes_key_b64", "")

        # 3a. AES şifresini çöz
        decrypted_message = None
        try:
            aes_key = b64_to_aes_key(aes_key_b64)
            decrypted_message = aes_decrypt(aes_key, ciphertext_b64, nonce_b64)
            result["decryption_ok"] = True
            result["message"] = decrypted_message
            result["details"].append("[OK] AES-256-GCM şifre çözme BAŞARILI")
            log(f"AES şifre çözme BAŞARILI: \"{decrypted_message}\"", "OK")
        except Exception as e:
            result["decryption_ok"] = False
            result["details"].append(f"[FAIL] AES şifre çözme BAŞARISIZ: {e}")
            log(f"AES şifre çözme BAŞARISIZ: {e}", "FAIL")
            result["integrity_ok"] = False
            return result

        # 3b. Hash kontrolü
        hash_ok = verify_integrity(original_hash, decrypted_message)
        result["hash_ok"] = hash_ok
        if hash_ok:
            result["details"].append("[OK] SHA-256 Hash doğrulama BAŞARILI")
        else:
            result["details"].append("[FAIL] SHA-256 Hash BAŞARISIZ")
            log("Hash BAŞARISIZ", "FAIL")

        # 3c. RSA İmza doğrulaması
        sig_ok = False
        if pub_key_pem and sig_b64:
            try:
                public_key = deserialize_public_key(pub_key_pem)
                signature  = b64_to_signature(sig_b64)
                sig_ok     = verify_signature(public_key, decrypted_message, signature)
                result["signature_ok"] = sig_ok
                if sig_ok:
                    result["details"].append("[OK] RSA İmza doğrulama BAŞARILI")
                    log("İmza doğrulama BAŞARILI", "OK")
                else:
                    result["details"].append("[FAIL] RSA İmza BAŞARISIZ")
                    log("İmza BAŞARISIZ", "FAIL")
            except Exception as e:
                result["details"].append(f"[HATA] İmza hatası: {e}")
                result["signature_ok"] = False

        result["integrity_ok"] = hash_ok and sig_ok and bool(result.get("decryption_ok"))

        if result["integrity_ok"]:
            log(f"Tam doğrulama BAŞARILI — Mesaj: \"{decrypted_message}\"", "OK")
        else:
            log("Güvenlik doğrulaması BAŞARISIZ — Mesaj REDDEDİLDİ", "FAIL")

    return result


def start_receiver():
    """
    Receiver socket sunucusunu başlatır.
    Gelen her bağlantı için paketi işler ve sonucu döndürür.
    """
    print(f"\n{'='*55}")
    print(f"  RECEIVER (Bob)")
    print(f"  Dinleme: {LISTEN_HOST}:{LISTEN_PORT}")
    print(f"{'='*55}\n")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTEN_HOST, LISTEN_PORT))
    server.listen(5)
    log(f"Receiver aktif — paket bekleniyor...", "OK")

    try:
        while True:
            conn, addr = server.accept()
            log(f"Bağlantı: {addr}", "INFO")

            try:
                raw = b""
                while True:
                    chunk = conn.recv(BUFFER_SIZE)
                    if not chunk:
                        break
                    raw += chunk
                    try:
                        json.loads(raw.decode("utf-8"))
                        break
                    except json.JSONDecodeError:
                        continue

                if raw:
                    result = process_packet(raw.decode("utf-8"))
                    print_result(result)

                    # Sender'a onay gönder
                    ack = json.dumps({
                        "status"       : "ok" if result["integrity_ok"] else "rejected",
                        "mode"         : result["mode"],
                        "integrity_ok" : result["integrity_ok"],
                        "message"      : result["message"][:50] if result["message"] else ""
                    })
                    conn.sendall(ack.encode("utf-8"))

            except Exception as e:
                log(f"İşleme hatası: {e}", "FAIL")
            finally:
                conn.close()

    except KeyboardInterrupt:
        log("Receiver kapatılıyor...", "INFO")
    finally:
        server.close()


def print_result(result: dict):
    """Doğrulama sonuçlarını düzenli biçimde yazdırır."""
    print(f"\n  ┌─── DOĞRULAMA SONUÇLARI ───────────────")
    print(f"  │  Mod          : {result['mode'].upper()}")
    print(f"  │  Mesaj        : {result['message'][:60]}")
    if result["hash_ok"] is not None:
        status = "✓ BAŞARILI" if result["hash_ok"] else "✗ BAŞARISIZ"
        print(f"  │  Hash         : {status}")
    if result["signature_ok"] is not None:
        status = "✓ BAŞARILI" if result["signature_ok"] else "✗ BAŞARISIZ"
        print(f"  │  İmza         : {status}")
    if result["decryption_ok"] is not None:
        status = "✓ BAŞARILI" if result["decryption_ok"] else "✗ BAŞARISIZ"
        print(f"  │  AES Şifre    : {status}")
    status = "✓ GÜVENLİ" if result["integrity_ok"] else "✗ REDDEDİLDİ"
    print(f"  │  Genel Durum  : {status}")
    for d in result["details"]:
        print(f"  │  {d}")
    print(f"  └────────────────────────────────────────\n")


if __name__ == "__main__":
    start_receiver()

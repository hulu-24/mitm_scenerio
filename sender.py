"""
sender.py
=========
Sender tarafını simüle eden modül.

Yapılan İşlemler:
  1. RSA anahtar çifti üretir.
  2. AES anahtarı üretir (tam güvenlik modunda).
  3. Seçilen güvenlik moduna göre mesajı paketler.
  4. Paketi bir socket üzerinden Attacker'a (proxy rolünde) gönderir.

Socket Yapısı:
  Sender → [Attacker'ın socket'i (proxy)] → Receiver

Kullanım:
  python sender.py --mode full --message "Toplantı saat 10'da"
"""

import socket
import json
import sys
import argparse
import time

from crypto_utils import (
    generate_rsa_key_pair,
    generate_aes_key,
    build_secure_packet,
    serialize_public_key,
    aes_key_to_b64,
)

# ─── Ağ sabitleri ───────────────────────────
ATTACKER_HOST = "127.0.0.1"
ATTACKER_PORT = 9001          # Sender → Attacker bağlantısı
BUFFER_SIZE   = 65536         # Maksimum paket boyutu (64 KB)


def create_sender(mode: str = "insecure", message: str = "Merhaba!"):
    """
    Sender tarafını başlatır ve mesajı gönderir.

    Parametreler:
        mode    (str): 'insecure' | 'hash' | 'signature' | 'full'
        message (str): Gönderilecek mesaj metni.
    """
    print(f"\n{'='*55}")
    print(f"  SENDER (Alice) — Mod: {mode.upper()}")
    print(f"{'='*55}")
    print(f"  Mesaj    : {message}")

    # ── 1. Anahtar üretimi ──────────────────
    private_key, public_key = generate_rsa_key_pair()
    pub_key_pem = serialize_public_key(public_key)
    print("  RSA anahtar çifti oluşturuldu (2048-bit)")

    aes_key = None
    if mode == "full":
        aes_key = generate_aes_key()
        print(f"  AES-256 anahtarı oluşturuldu: {aes_key_to_b64(aes_key)[:20]}...")

    # ── 2. Güvenli paket oluştur ────────────
    if mode == "insecure":
        # Düz metin, hiçbir koruma yok
        packet = json.dumps({
            "mode": "insecure",
            "message": message
        })
    else:
        packet = build_secure_packet(
            message=message,
            private_key=private_key,
            aes_key=aes_key,
            mode=("full" if mode == "full" else
                  "signature" if mode == "signature" else "hash")
        )

    packet_data = json.loads(packet)

    # Açık anahtarı ve AES anahtarını (varsa) pakete ekle
    packet_data["sender_public_key"] = pub_key_pem
    if aes_key:
        # NOT: Gerçek sistemde AES anahtarı RSA ile şifrelenerek gönderilir!
        # Burada simülasyon amaçlı düz gönderilmektedir.
        packet_data["aes_key_b64"] = aes_key_to_b64(aes_key)

    final_packet = json.dumps(packet_data)

    print(f"\n  Paket boyutu: {len(final_packet)} byte")
    if "hash" in packet_data:
        print(f"  SHA-256 Hash : {packet_data['hash'][:24]}...")
    if "signature_b64" in packet_data:
        print(f"  RSA İmzası   : {packet_data['signature_b64'][:24]}...")
    if "ciphertext_b64" in packet_data:
        print(f"  AES Ciphertext: {packet_data['ciphertext_b64'][:24]}...")

    # ── 3. Socket bağlantısı kur ve gönder ─
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((ATTACKER_HOST, ATTACKER_PORT))
            s.sendall(final_packet.encode("utf-8"))
            print(f"\n  ✓ Paket Attacker proxy'sine gönderildi ({ATTACKER_HOST}:{ATTACKER_PORT})")

            # Yanıtı bekle (Receiver'dan iletilen onay)
            response = s.recv(BUFFER_SIZE)
            if response:
                print(f"  ← Alınan onay: {response.decode('utf-8')[:80]}")

    except ConnectionRefusedError:
        print(f"  ✗ Bağlantı reddedildi — Attacker proxy çalışıyor mu?")
        print(f"    Önce: python attacker.py  komutunu çalıştırın.")

    print(f"\n{'='*55}\n")


# ─── Komut satırı arayüzü ────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MITM Simulator — Sender (Alice)")
    parser.add_argument(
        "--mode",
        choices=["insecure", "hash", "signature", "full"],
        default="insecure",
        help="Güvenlik modu: insecure | hash | signature | full"
    )
    parser.add_argument(
        "--message",
        default="Yarın toplantı saat 10'da",
        help="Gönderilecek mesaj"
    )
    args = parser.parse_args()

    create_sender(mode=args.mode, message=args.message)

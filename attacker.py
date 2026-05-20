"""
attacker.py
===========
Attacker — Man-in-the-Middle proxy modülü.

Bu modül iki socket sunucusu çalıştırır:
  1. Sender'dan gelen bağlantıları dinler (PORT 9001)
  2. Receiver'a iletim yapar    (PORT 9002)

MITM Mantığı:
  Sender  ──►  [Attacker Proxy]  ──►  Receiver
               ↕
          Mesajı yakalar,
          değiştirebilir,
          iletir.

Saldırı türleri:
  - Pasif Dinleme : Mesajı okur, değiştirmez.
  - Aktif Müdahale: Mesajı değiştirerek iletir.

Savunma senaryolarında:
  - Hash koruması    → Değişiklik tespit edilir.
  - İmza koruması   → Kimlik doğrulama başarısız.
  - AES şifreleme   → Attacker mesajı okuyamaz.
"""

import socket
import json
import threading
import argparse
import base64
from datetime import datetime

# ─── Ağ sabitleri ───────────────────────────
LISTEN_HOST    = "0.0.0.0"
SENDER_PORT    = 9001     # Sender'dan gelen bağlantı
RECEIVER_HOST  = "127.0.0.1"
RECEIVER_PORT  = 9002     # Receiver'a iletim
BUFFER_SIZE    = 65536


def log(msg: str, tag: str = "INFO"):
    """Renkli terminal çıktısı."""
    colors = {
        "INFO"  : "\033[94m",   # Mavi
        "ATTACK": "\033[91m",   # Kırmızı
        "BLOCK" : "\033[93m",   # Sarı
        "OK"    : "\033[92m",   # Yeşil
        "RESET" : "\033[0m"
    }
    c = colors.get(tag, colors["INFO"])
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{c}[{ts}][{tag}] {msg}{colors['RESET']}")


def intercept_and_modify(packet_json: str, attack_mode: str, replacement_msg: str) -> str:
    """
    Paket üzerinde MITM saldırısı uygular.

    Parametreler:
        packet_json     (str): Orijinal JSON paketi.
        attack_mode     (str): 'passive' | 'active'
        replacement_msg (str): Aktif saldırıda kullanılacak yeni mesaj.

    Dönüş:
        str: (Belki) değiştirilmiş JSON paketi.
    """
    try:
        packet = json.loads(packet_json)
        mode = packet.get("mode", "insecure")

        # ── AES şifreli paket ──────────────────
        if "ciphertext_b64" in packet:
            log("Paket AES ile şifreli — içerik okunamıyor!", "BLOCK")
            log(f"Ciphertext (ilk 32): {packet['ciphertext_b64'][:32]}...", "BLOCK")
            if attack_mode == "active":
                log("Aktif saldırı — ciphertext üzerinde oynama deneniyor!", "ATTACK")
                try:
                    ciphertext = bytearray(base64.b64decode(packet["ciphertext_b64"]))
                    if ciphertext:
                        ciphertext[0] ^= 0x01
                    packet["ciphertext_b64"] = base64.b64encode(bytes(ciphertext)).decode("utf-8")
                    log("Ciphertext değiştirildi; AES-GCM doğrulaması bunu reddetmeli.", "BLOCK")
                    return json.dumps(packet)
                except Exception as e:
                    log(f"Ciphertext değiştirilemedi: {e}", "INFO")
                    return packet_json

            # Pasif saldırıda saldırgan sadece şifreli veriyi görür ve iletir.
            return packet_json

        # ── Güvensiz veya hash/imza korumalı paket ──
        original_msg = packet.get("message", "")
        log(f"Mesaj YAKALANDI: \"{original_msg}\"", "ATTACK")

        if mode != "insecure":
            log(f"Mod: {mode} — Hash/İmza koruması var, değiştirme tespit edilecek!", "BLOCK")

        if attack_mode == "active":
            log(f"Aktif saldırı — mesaj değiştiriliyor!", "ATTACK")
            log(f"  Orijinal : \"{original_msg}\"", "ATTACK")
            log(f"  Yeni     : \"{replacement_msg}\"", "ATTACK")
            packet["message"] = replacement_msg
            # Hash ve imzayı güncelleyemez çünkü özel anahtara sahip değil!
            # Bu yüzden eski hash/imza kalır → Receiver tarafında tespit edilir.
            return json.dumps(packet)

        else:  # passive
            log("Pasif dinleme — mesaj iletiliyor.", "INFO")
            return packet_json

    except json.JSONDecodeError as e:
        log(f"Paket ayrıştırma hatası: {e}", "INFO")
        return packet_json


def handle_connection(conn: socket.socket, addr, attack_mode: str, replacement_msg: str):
    """
    Sender'dan gelen tek bir bağlantıyı işler.
    Paketi yakalar, saldırıyı uygular, Receiver'a iletir.
    """
    log(f"Yeni bağlantı: {addr}", "INFO")

    try:
        # ── Sender'dan veri al ─────────────────
        raw = b""
        while True:
            chunk = conn.recv(BUFFER_SIZE)
            if not chunk:
                break
            raw += chunk
            # JSON tamamlandıysa dur
            try:
                json.loads(raw.decode("utf-8"))
                break
            except json.JSONDecodeError:
                continue

        if not raw:
            return

        packet_json = raw.decode("utf-8")
        log(f"Veri alındı ({len(raw)} byte)", "INFO")

        # ── MITM saldırısını uygula ────────────
        modified_packet = intercept_and_modify(packet_json, attack_mode, replacement_msg)

        # ── Receiver'a ilet ────────────────────
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as recv_sock:
                recv_sock.connect((RECEIVER_HOST, RECEIVER_PORT))
                recv_sock.sendall(modified_packet.encode("utf-8"))
                log(f"Paket Receiver'a iletildi ({RECEIVER_HOST}:{RECEIVER_PORT})", "OK")

                # Receiver'dan yanıt al ve Sender'a ilet
                ack = recv_sock.recv(BUFFER_SIZE)
                if ack:
                    conn.sendall(ack)

        except ConnectionRefusedError:
            log("Receiver bağlantısı reddedildi — receiver.py çalışıyor mu?", "INFO")
            conn.sendall(b'{"status": "error", "message": "Receiver offline"}')

    except Exception as e:
        log(f"Hata: {e}", "INFO")
    finally:
        conn.close()


def start_attacker(attack_mode: str = "passive", replacement_msg: str = ""):
    """
    Attacker proxy sunucusunu başlatır.

    Parametreler:
        attack_mode     (str): 'passive' (sadece dinle) | 'active' (mesajı değiştir)
        replacement_msg (str): Aktif saldırıda kullanılacak yeni mesaj.
    """
    print(f"\n{'='*55}")
    print(f"  ATTACKER (Eve) — MITM Proxy")
    print(f"  Dinleme : {LISTEN_HOST}:{SENDER_PORT}")
    print(f"  İletim  : {RECEIVER_HOST}:{RECEIVER_PORT}")
    print(f"  Mod     : {attack_mode.upper()}")
    if attack_mode == "active":
        print(f"  Yeni msg: {replacement_msg}")
    print(f"{'='*55}\n")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTEN_HOST, SENDER_PORT))
    server.listen(5)
    log(f"Proxy aktif — bağlantı bekleniyor...", "OK")

    try:
        while True:
            conn, addr = server.accept()
            # Her bağlantı için ayrı thread
            t = threading.Thread(
                target=handle_connection,
                args=(conn, addr, attack_mode, replacement_msg),
                daemon=True
            )
            t.start()
    except KeyboardInterrupt:
        log("Proxy kapatılıyor...", "INFO")
    finally:
        server.close()


# ─── Komut satırı arayüzü ────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MITM Simulator — Attacker (Eve)")
    parser.add_argument(
        "--mode",
        choices=["passive", "active"],
        default="passive",
        help="Saldırı modu: passive (dinle) | active (mesajı değiştir)"
    )
    parser.add_argument(
        "--replace",
        default="",
        help="Aktif saldırıda yerine koyulacak mesaj"
    )
    args = parser.parse_args()

    if args.mode == "active" and not args.replace:
        args.replace = input("Aktif saldırıda iletilecek yeni mesaj: ")

    start_attacker(attack_mode=args.mode, replacement_msg=args.replace)

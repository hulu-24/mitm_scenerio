"""
demo_scenarios.py
=================
MITM Simulator — Otomatik Demo Senaryoları

Bu script GUI veya socket olmadan doğrudan kriptografik işlemleri
çalıştırarak tüm 4 senaryoyu terminal'de gösterir.

Sunum sırasında veya test amaçlı kullanılabilir.

Çalıştırma:
    python demo_scenarios.py
"""

import time
from crypto_utils import (
    compute_sha256,
    verify_integrity,
    generate_rsa_key_pair,
    sign_message,
    verify_signature,
    generate_aes_key,
    aes_encrypt,
    aes_decrypt,
    serialize_public_key,
    signature_to_b64,
    aes_key_to_b64,
)

# ─── Terminal renkleri ───────────────────────
R = "\033[91m"   # Kırmızı
G = "\033[92m"   # Yeşil
Y = "\033[93m"   # Sarı
B = "\033[94m"   # Mavi
M = "\033[95m"   # Mor
C = "\033[96m"   # Cyan
W = "\033[97m"   # Beyaz
DIM = "\033[2m"  # Soluk
RESET = "\033[0m"
BOLD = "\033[1m"


def header(title: str, color: str = B):
    print(f"\n{color}{BOLD}{'═'*60}")
    print(f"  {title}")
    print(f"{'═'*60}{RESET}\n")


def step(num: int, text: str, color: str = W):
    print(f"  {DIM}[{num}]{RESET} {color}{text}{RESET}")


def result_ok(text: str):
    print(f"      {G}✓ {text}{RESET}")


def result_fail(text: str):
    print(f"      {R}✗ {text}{RESET}")


def result_warn(text: str):
    print(f"      {Y}⚠ {text}{RESET}")


def pause(seconds: float = 0.8):
    time.sleep(seconds)


# ═══════════════════════════════════════════════
# SENARYO 1: GÜVENSİZ İLETİŞİM
# ═══════════════════════════════════════════════

def scenario_1_insecure():
    header("SENARYO 1: GÜVENSİZ İLETİŞİM (No Security)", R)

    original = "Yarın toplantı saat 10'da"
    modified = "Yarın toplantı iptal edildi"

    step(1, f"Alice mesaj yazıyor: \"{original}\"", C)
    pause()

    step(2, "Mesaj ağ üzerinden gönderiliyor...", DIM)
    pause()

    step(3, f"Eve (MITM) mesajı YAKALIYOR: \"{original}\"", R)
    pause(0.5)

    step(4, f"Eve mesajı DEĞİŞTİRİYOR: \"{modified}\"", R)
    pause()

    step(5, f"Bob DEĞİŞTİRİLMİŞ mesajı alıyor: \"{modified}\"", Y)
    pause()

    print()
    result_fail("Mesaj manipüle edildi!")
    result_fail("Bob orijinal mesajın ne olduğunu bilmiyor.")
    result_warn("Güvensiz iletişimde bütünlük doğrulaması YOK.")

    print(f"\n  {DIM}Orijinal : {original}")
    print(f"  Alınan   : {modified}{RESET}")


# ═══════════════════════════════════════════════
# SENARYO 2: HASH KORUMASI
# ═══════════════════════════════════════════════

def scenario_2_hash():
    header("SENARYO 2: SHA-256 HASH KORUMASI", B)

    original = "Yarın toplantı saat 10'da"
    modified = "Yarın toplantı iptal edildi"

    step(1, f"Alice mesaj yazıyor: \"{original}\"", C)
    pause()

    # SHA-256 hesapla
    orig_hash = compute_sha256(original)
    step(2, f"SHA-256 hash hesaplanıyor...", B)
    print(f"      {DIM}Hash: {orig_hash[:32]}...{RESET}")
    pause()

    step(3, "Mesaj + Hash paketi gönderiliyor.", B)
    pause()

    step(4, f"Eve mesajı değiştiriyor: \"{modified}\"", R)
    pause()

    # Hash doğrulama
    is_valid = verify_integrity(orig_hash, modified)
    mod_hash = compute_sha256(modified)

    step(5, "Bob hash doğrulaması yapıyor...", B)
    print(f"      {DIM}Beklenen Hash  : {orig_hash[:32]}...")
    print(f"      Hesaplanan Hash: {mod_hash[:32]}...{RESET}")
    pause()

    if not is_valid:
        result_fail("HASH UYUŞMADI — Mesaj bütünlüğü bozuldu!")
        result_ok("Bob saldırıyı TESPİT ETTİ — mesajı reddetti.")
    else:
        result_ok("Hash eşleşti (test: değişiklik yoktu)")


# ═══════════════════════════════════════════════
# SENARYO 3: DİJİTAL İMZA KORUMASI
# ═══════════════════════════════════════════════

def scenario_3_signature():
    header("SENARYO 3: RSA DİJİTAL İMZA KORUMASI", M)

    original = "Yarın toplantı saat 10'da"
    modified = "Yarın toplantı iptal edildi"

    step(1, "RSA-2048 anahtar çifti üretiliyor...", M)
    private_key, public_key = generate_rsa_key_pair()
    pub_pem = serialize_public_key(public_key)
    print(f"      {DIM}Public key PEM (ilk satır): {pub_pem.splitlines()[1][:40]}...{RESET}")
    pause(1.0)

    step(2, f"Alice mesajı imzalıyor: \"{original}\"", C)
    signature = sign_message(private_key, original)
    sig_b64   = signature_to_b64(signature)
    print(f"      {DIM}RSA İmzası: {sig_b64[:40]}...{RESET}")
    pause()

    step(3, "Mesaj + İmza + Hash paketi gönderiliyor.", M)
    pause()

    step(4, f"Eve mesajı değiştiriyor: \"{modified}\"", R)
    pause()

    step(5, "Bob RSA imzasını doğruluyor...", M)
    is_valid = verify_signature(public_key, modified, signature)
    pause()

    if not is_valid:
        result_fail("RSA İMZA DOĞRULAMASI BAŞARISIZ!")
        result_ok("Bob saldırıyı TESPİT ETTİ — imza tutarsızlığı.")
        print(f"\n  {DIM}Saldırgan özel anahtara sahip olmadığı için")
        print(f"  geçerli bir imza üretemez.{RESET}")
    else:
        result_ok("İmza geçerli (test: değişiklik yoktu)")

    # Değiştirilmemiş mesajı test et
    step(6, "Orijinal mesajın imzasını test et (değiştirilmemiş):", G)
    is_orig_valid = verify_signature(public_key, original, signature)
    if is_orig_valid:
        result_ok("Orijinal mesajın imzası geçerli — Alice'in mesajı bu!")
    pause()


# ═══════════════════════════════════════════════
# SENARYO 4: TAM GÜVENLİK (AES + RSA + HASH)
# ═══════════════════════════════════════════════

def scenario_4_full():
    header("SENARYO 4: TAM GÜVENLİK — AES-256 + RSA + SHA-256", G)

    original = "Yarın toplantı saat 10'da"

    step(1, "RSA-2048 ve AES-256 anahtarları üretiliyor...", G)
    private_key, public_key = generate_rsa_key_pair()
    aes_key = generate_aes_key()
    print(f"      {DIM}AES Key (Base64): {aes_key_to_b64(aes_key)[:32]}...{RESET}")
    pause(1.0)

    step(2, f"Alice mesajı AES-256-GCM ile şifreliyor: \"{original}\"", G)
    encrypted = aes_encrypt(aes_key, original)
    print(f"      {DIM}Ciphertext: {encrypted['ciphertext_b64'][:40]}...")
    print(f"      Nonce     : {encrypted['nonce_b64']}{RESET}")
    pause()

    step(3, "Mesajı SHA-256 ile hash'liyor...", G)
    orig_hash = compute_sha256(original)
    print(f"      {DIM}Hash: {orig_hash[:32]}...{RESET}")
    pause()

    step(4, "Mesajı RSA özel anahtarla imzalıyor...", G)
    signature = sign_message(private_key, original)
    sig_b64   = signature_to_b64(signature)
    print(f"      {DIM}İmza: {sig_b64[:40]}...{RESET}")
    pause()

    step(5, "Şifreli paket ağ üzerinden gönderiliyor.", G)
    pause()

    step(6, f"Eve paketi yakalıyor — içerik:", R)
    print(f"      {DIM}Ciphertext: {encrypted['ciphertext_b64'][:40]}...")
    print(f"      (Mesajı okuyamıyor — AES ile şifreli!){RESET}")
    result_warn("Eve mesajı OKUYAMIYOR ve değiştiremiyor.")
    pause()

    step(7, "Bob AES anahtarıyla mesajı çözüyor...", G)
    decrypted = aes_decrypt(aes_key, encrypted["ciphertext_b64"], encrypted["nonce_b64"])
    result_ok(f"Çözülen mesaj: \"{decrypted}\"")
    pause()

    step(8, "Bob SHA-256 hash doğrulaması yapıyor...", G)
    hash_ok = verify_integrity(orig_hash, decrypted)
    if hash_ok:
        result_ok("Hash doğrulama BAŞARILI")
    else:
        result_fail("Hash doğrulama BAŞARISIZ")
    pause()

    step(9, "Bob RSA imzasını doğruluyor...", G)
    sig_ok = verify_signature(public_key, decrypted, signature)
    if sig_ok:
        result_ok("RSA İmza doğrulama BAŞARILI")
    else:
        result_fail("RSA İmza doğrulama BAŞARISIZ")
    pause()

    print()
    if hash_ok and sig_ok:
        print(f"  {G}{BOLD}✓ TAM GÜVENLİK SAĞLANDI{RESET}")
        print(f"  {G}  Gizlilik (AES) + Bütünlük (Hash) + Kimlik Doğrulama (RSA){RESET}")
    else:
        print(f"  {R}{BOLD}✗ Güvenlik ihlali tespit edildi{RESET}")


# ═══════════════════════════════════════════════
# ANA MENÜ
# ═══════════════════════════════════════════════

def main():
    print(f"\n{BOLD}{C}{'█'*60}")
    print(f"  MITM Attack & Secure Communication Simulator")
    print(f"  Bilgi Güvenliği Dersi Projesi — Demo Senaryoları")
    print(f"{'█'*60}{RESET}")

    scenarios = {
        "1": ("Güvensiz İletişim",         scenario_1_insecure),
        "2": ("SHA-256 Hash Koruması",     scenario_2_hash),
        "3": ("RSA Dijital İmza",          scenario_3_signature),
        "4": ("Tam Güvenlik (AES+RSA)",    scenario_4_full),
        "0": ("Tüm Senaryoları Çalıştır",  None),
    }

    print(f"\n{W}  Senaryo Seçin:{RESET}")
    for k, (name, _) in scenarios.items():
        print(f"    {Y}[{k}]{RESET} {name}")

    choice = input(f"\n  {B}Seçiminiz (0-4): {RESET}").strip()

    if choice == "0":
        for k in ["1", "2", "3", "4"]:
            scenarios[k][1]()
            print()
            time.sleep(0.5)
    elif choice in scenarios and scenarios[choice][1]:
        scenarios[choice][1]()
    else:
        print(f"\n{R}Geçersiz seçim.{RESET}")

    print(f"\n{DIM}{'─'*60}{RESET}\n")


if __name__ == "__main__":
    main()

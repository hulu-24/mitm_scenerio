"""
gui.py
======
MITM Attack & Secure Communication Simulator — Tkinter GUI

Arayüz Bölümleri:
  ┌─────────────────────────────────────────────────────┐
  │  [Sender Panel]  [Attacker Panel]  [Receiver Panel] │
  ├─────────────────────────────────────────────────────┤
  │  [Hash Result]  [Signature Result]  [AES Result]    │
  ├─────────────────────────────────────────────────────┤
  │  [İletişim Günlüğü / Log]                          │
  └─────────────────────────────────────────────────────┘

Renkler:
  Güvensiz / Başarısız → Kırmızı (#e74c3c)
  Güvenli  / Başarılı  → Yeşil   (#27ae60)
  Uyarı                → Turuncu (#f39c12)
  Bilgi                → Mavi    (#2980b9)
"""

import tkinter as tk
from tkinter import ttk, scrolledtext
import threading
import hashlib
import json
import base64
import os
from datetime import datetime

# Kriptografi modüllerini içe aktar
from crypto_utils import (
    generate_rsa_key_pair,
    generate_aes_key,
    compute_sha256,
    verify_integrity,
    sign_message,
    verify_signature,
    aes_encrypt,
    aes_decrypt,
    serialize_public_key,
    signature_to_b64,
    b64_to_signature,
    aes_key_to_b64,
    b64_to_aes_key,
)

# ─── Renk paleti ────────────────────────────
COLORS = {
    "bg"       : "#1a1a2e",    # Ana arka plan
    "panel_bg" : "#16213e",    # Panel arka planı
    "card_bg"  : "#0f3460",    # Kart arka planı
    "sender"   : "#2980b9",    # Gönderen rengi
    "receiver" : "#27ae60",    # Alıcı rengi
    "attacker" : "#c0392b",    # Saldırgan rengi
    "success"  : "#2ecc71",    # Başarı yeşili
    "danger"   : "#e74c3c",    # Hata kırmızısı
    "warning"  : "#f39c12",    # Uyarı turuncusu
    "info"     : "#3498db",    # Bilgi mavisi
    "text"     : "#ecf0f1",    # Ana metin
    "text_dim" : "#95a5a6",    # Soluk metin
    "border"   : "#2c3e50",    # Kenarlık
}


class MITMSimulatorGUI:
    """Ana GUI sınıfı."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("MITM Attack & Secure Communication Simulator")
        self.root.geometry("1400x860")
        self.root.configure(bg=COLORS["bg"])
        self.root.resizable(True, True)

        # Durum değişkenleri
        self.mode_var       = tk.StringVar(value="insecure")
        self.attack_var     = tk.BooleanVar(value=True)
        self.private_key    = None
        self.public_key     = None
        self.aes_key        = None
        self.current_scenario = tk.StringVar(value="1. Güvenliksiz İletişim")

        self._generate_keys()
        self._build_ui()

    # ─────────────────────────────────────────
    # ANAHTAR ÜRETİMİ
    # ─────────────────────────────────────────

    def _generate_keys(self):
        """RSA ve AES anahtarlarını arka planda üretir."""
        def task():
            self.private_key, self.public_key = generate_rsa_key_pair()
            self.aes_key = generate_aes_key()
        threading.Thread(target=task, daemon=True).start()

    # ─────────────────────────────────────────
    # UI OLUŞTURMA
    # ─────────────────────────────────────────

    def _build_ui(self):
        """Tüm UI bileşenlerini oluşturur."""

        shell = tk.Frame(self.root, bg=COLORS["bg"])
        shell.pack(fill=tk.BOTH, expand=True)

        self._build_sidebar(shell)

        content = tk.Frame(shell, bg=COLORS["bg"])
        content.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # ── Başlık ──────────────────────────
        title_frame = tk.Frame(content, bg=COLORS["bg"], pady=10)
        title_frame.pack(fill=tk.X, padx=20)

        tk.Label(
            title_frame,
            text="MITM Attack & Secure Communication Simulator",
            font=("Helvetica", 16, "bold"),
            bg=COLORS["bg"],
            fg=COLORS["text"]
        ).pack(side=tk.LEFT)

        tk.Label(
            title_frame,
            textvariable=self.current_scenario,
            font=("Helvetica", 10),
            bg=COLORS["bg"],
            fg=COLORS["text_dim"]
        ).pack(side=tk.RIGHT)

        # ── Mod seçimi ──────────────────────
        self._build_mode_bar(content)

        # ── Ana panel (3 sütun) ─────────────
        main_frame = tk.Frame(content, bg=COLORS["bg"])
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 10))
        main_frame.columnconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.columnconfigure(2, weight=1)
        main_frame.rowconfigure(0, weight=1)

        self._build_sender_panel(main_frame)
        self._build_attacker_panel(main_frame)
        self._build_receiver_panel(main_frame)

        # ── Güvenlik durum çubuğu ───────────
        self._build_security_bar(content)

        # ── Log paneli ──────────────────────
        self._build_log_panel(content)

    def _build_sidebar(self, parent):
        """Web uygulaması hissi veren senaryo menüsü."""
        sidebar = tk.Frame(parent, bg="#111827", width=260)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="Demo Senaryoları",
            font=("Helvetica", 14, "bold"),
            bg="#111827",
            fg=COLORS["text"],
            anchor=tk.W
        ).pack(fill=tk.X, padx=18, pady=(22, 4))

        tk.Label(
            sidebar,
            text="Sunum sırasında terminal açmadan tüm akışı buradan seçebilirsiniz.",
            font=("Helvetica", 9),
            bg="#111827",
            fg=COLORS["text_dim"],
            justify=tk.LEFT,
            wraplength=220,
            anchor=tk.W
        ).pack(fill=tk.X, padx=18, pady=(0, 14))

        scenarios = [
            ("1", "Güvenliksiz İletişim", "MITM mesajı değiştirir, Bob fark etmez.", "insecure"),
            ("2", "Hash Koruması", "Mesaj değişirse SHA-256 uyuşmaz.", "hash"),
            ("3", "Dijital İmza", "RSA imza değişikliği yakalar.", "signature"),
            ("4", "AES Şifreleme", "Eve mesajı okuyamaz; ciphertext bozulursa reddedilir.", "full"),
        ]

        self.scenario_buttons = {}
        for number, title, desc, mode in scenarios:
            btn = tk.Button(
                sidebar,
                text=f"{number}. {title}\n{desc}",
                font=("Helvetica", 9),
                justify=tk.LEFT,
                anchor=tk.W,
                bg=COLORS["panel_bg"],
                fg=COLORS["text"],
                activebackground=COLORS["card_bg"],
                activeforeground=COLORS["text"],
                relief=tk.FLAT,
                padx=12,
                pady=10,
                wraplength=210,
                cursor="hand2",
                command=lambda n=number, t=title, m=mode: self._select_scenario(n, t, m)
            )
            btn.pack(fill=tk.X, padx=14, pady=5)
            self.scenario_buttons[number] = btn

        tk.Label(
            sidebar,
            text="Akış: Alice mesajı gönderir, Eve araya girer, Bob doğrulama sonucunu gösterir.",
            font=("Helvetica", 9),
            bg="#111827",
            fg=COLORS["text_dim"],
            justify=tk.LEFT,
            wraplength=220,
            anchor=tk.W
        ).pack(side=tk.BOTTOM, fill=tk.X, padx=18, pady=18)

        self._highlight_scenario("1")

    def _build_mode_bar(self, parent):
        """Güvenlik modu seçim çubuğu."""
        bar = tk.Frame(parent, bg=COLORS["panel_bg"], pady=8)
        bar.pack(fill=tk.X, padx=15, pady=(0, 10))

        tk.Label(
            bar, text="Güvenlik Modu:", font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(side=tk.LEFT, padx=(15, 10))

        modes = [
            ("Güvensiz",      "insecure"),
            ("Hash (SHA-256)", "hash"),
            ("Dijital İmza",   "signature"),
            ("AES + İmza",     "full"),
        ]
        for label, value in modes:
            rb = tk.Radiobutton(
                bar, text=label, variable=self.mode_var, value=value,
                command=self._on_mode_change,
                font=("Helvetica", 10),
                bg=COLORS["panel_bg"], fg=COLORS["text"],
                selectcolor=COLORS["card_bg"],
                activebackground=COLORS["panel_bg"],
                activeforeground=COLORS["text"]
            )
            rb.pack(side=tk.LEFT, padx=8)

    def _build_sender_panel(self, parent):
        """Sender (Alice) paneli."""
        frame = self._create_panel(parent, "Sender — Alice", COLORS["sender"])
        frame.grid(row=0, column=0, sticky="nsew", padx=5, pady=5)

        tk.Label(
            frame, text="Alice'in Yazdığı Mesaj:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(5, 2))

        self.sender_msg = tk.Text(
            frame, height=7, width=30,
            font=("Helvetica", 11),
            bg=COLORS["card_bg"], fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief=tk.FLAT, pady=8, padx=8,
            wrap=tk.WORD
        )
        self.sender_msg.pack(fill=tk.BOTH, expand=True, padx=10, pady=2)
        self.sender_msg.insert("1.0", "Yarın toplantı saat 10'da")

        # Hash görüntüsü
        tk.Label(
            frame, text="SHA-256 Hash:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(6, 2))

        self.sender_hash_label = tk.Label(
            frame, text="—", wraplength=280,
            font=("Courier", 8), bg=COLORS["card_bg"], fg=COLORS["text_dim"],
            anchor=tk.W, justify=tk.LEFT, padx=6, pady=4
        )
        self.sender_hash_label.pack(fill=tk.X, padx=10, pady=2)

        # Gönder butonu
        self.send_btn = tk.Button(
            frame, text="GÖNDER",
            font=("Helvetica", 10, "bold"),
            bg=COLORS["sender"], fg="white",
            relief=tk.FLAT, pady=6,
            cursor="hand2",
            command=self._on_send
        )
        self.send_btn.pack(fill=tk.X, padx=10, pady=8)

    def _build_attacker_panel(self, parent):
        """Attacker (Eve) paneli."""
        frame = self._create_panel(parent, "Attacker — Eve (MITM)", COLORS["attacker"])
        frame.grid(row=0, column=1, sticky="nsew", padx=5, pady=5)

        # Saldırı toggle
        atk_frame = tk.Frame(frame, bg=COLORS["panel_bg"])
        atk_frame.pack(fill=tk.X, padx=10, pady=(5, 2))

        self.atk_check = tk.Checkbutton(
            atk_frame, text="Saldırıyı Aktifleştir",
            variable=self.attack_var,
            font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["danger"],
            selectcolor=COLORS["card_bg"],
            activebackground=COLORS["panel_bg"],
            activeforeground=COLORS["danger"],
            command=self._on_attack_toggle
        )
        self.atk_check.pack(side=tk.LEFT)

        self.atk_status_label = tk.Label(
            atk_frame,
            text="● Aktif" if self.attack_var.get() else "● Pasif",
            font=("Helvetica", 9),
            bg=COLORS["panel_bg"],
            fg=COLORS["danger"] if self.attack_var.get() else COLORS["text_dim"]
        )
        self.atk_status_label.pack(side=tk.RIGHT)

        # Yakalanan mesaj
        tk.Label(
            frame, text="Eve'in Gördüğü Mesaj:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(6, 2))

        self.intercepted_text = tk.Text(
            frame, height=5, width=30,
            font=("Helvetica", 10),
            bg=COLORS["card_bg"], fg=COLORS["warning"],
            relief=tk.FLAT, pady=8, padx=8,
            wrap=tk.WORD
        )
        self.intercepted_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=2)
        self.intercepted_text.insert("1.0", "—")
        self.intercepted_text.config(state=tk.DISABLED)

        # Değiştirme alanı
        tk.Label(
            frame, text="Eve'in Alıcıya Göndereceği Mesaj:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(6, 2))

        self.atk_msg = tk.Text(
            frame, height=5, width=30,
            font=("Helvetica", 10),
            bg=COLORS["card_bg"], fg=COLORS["danger"],
            insertbackground=COLORS["text"],
            relief=tk.FLAT, pady=8, padx=8,
            wrap=tk.WORD
        )
        self.atk_msg.pack(fill=tk.BOTH, expand=True, padx=10, pady=2)
        self.atk_result_label = tk.Label(
            frame, text="",
            font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text"]
        )
        self.atk_result_label.pack(pady=6)

    def _build_receiver_panel(self, parent):
        """Receiver (Bob) paneli."""
        frame = self._create_panel(parent, "Receiver — Bob", COLORS["receiver"])
        frame.grid(row=0, column=2, sticky="nsew", padx=5, pady=5)

        tk.Label(
            frame, text="Bob'un Gördüğü Mesaj:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(5, 2))

        self.recv_msg_text = tk.Text(
            frame, height=8, width=30,
            font=("Helvetica", 11, "bold"),
            bg=COLORS["card_bg"], fg=COLORS["text"],
            relief=tk.FLAT, pady=8, padx=8,
            wrap=tk.WORD
        )
        self.recv_msg_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=2)
        self.recv_msg_text.insert("1.0", "—")
        self.recv_msg_text.config(state=tk.DISABLED)

        # Hash sonucu
        tk.Label(
            frame, text="Hash Doğrulama:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(6, 2))

        self.recv_hash_label = tk.Label(
            frame, text="—",
            font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        )
        self.recv_hash_label.pack(anchor=tk.W, padx=10)

        # İmza sonucu
        tk.Label(
            frame, text="İmza Doğrulama:",
            font=("Helvetica", 9), bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        ).pack(anchor=tk.W, padx=10, pady=(4, 2))

        self.recv_sig_label = tk.Label(
            frame, text="—",
            font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        )
        self.recv_sig_label.pack(anchor=tk.W, padx=10)

        # Genel durum
        self.recv_status_label = tk.Label(
            frame, text="Bekliyor...",
            font=("Helvetica", 12, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
        )
        self.recv_status_label.pack(pady=12)

    def _build_security_bar(self, parent):
        """Hash, İmza ve AES durum kartları."""
        bar = tk.Frame(parent, bg=COLORS["bg"])
        bar.pack(fill=tk.X, padx=15, pady=(0, 8))

        cards = [
            ("SHA-256 Hash", "hash_card"),
            ("RSA Dijital İmza", "sig_card"),
            ("AES-256 Şifreleme", "aes_card"),
        ]
        for title, attr in cards:
            card = tk.Frame(bar, bg=COLORS["panel_bg"], relief=tk.FLAT)
            card.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5, pady=4)

            tk.Label(
                card, text=title,
                font=("Helvetica", 9, "bold"),
                bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
            ).pack(pady=(6, 2))

            value_label = tk.Label(
                card, text="—",
                font=("Courier", 8), bg=COLORS["panel_bg"], fg=COLORS["text_dim"],
                wraplength=320, justify=tk.LEFT
            )
            value_label.pack(padx=8, pady=(0, 4))

            status_label = tk.Label(
                card, text="—",
                font=("Helvetica", 9, "bold"),
                bg=COLORS["panel_bg"], fg=COLORS["text_dim"]
            )
            status_label.pack(pady=(0, 6))

            setattr(self, f"{attr}_value", value_label)
            setattr(self, f"{attr}_status", status_label)

    def _build_log_panel(self, parent):
        """İletişim günlüğü."""
        frame = tk.Frame(parent, bg=COLORS["panel_bg"])
        frame.pack(fill=tk.X, padx=15, pady=(0, 12))

        header = tk.Frame(frame, bg=COLORS["panel_bg"])
        header.pack(fill=tk.X, padx=10, pady=(8, 4))

        tk.Label(
            header, text="İletişim Günlüğü",
            font=("Helvetica", 10, "bold"),
            bg=COLORS["panel_bg"], fg=COLORS["text"]
        ).pack(side=tk.LEFT)

        tk.Button(
            header, text="Temizle",
            font=("Helvetica", 8),
            bg=COLORS["border"], fg=COLORS["text_dim"],
            relief=tk.FLAT, padx=8,
            cursor="hand2",
            command=self._clear_log
        ).pack(side=tk.RIGHT)

        self.log_text = scrolledtext.ScrolledText(
            frame, height=7,
            font=("Courier", 9),
            bg=COLORS["card_bg"], fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief=tk.FLAT, padx=8, pady=6
        )
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        # Log renk etiketleri
        self.log_text.tag_configure("ok",   foreground=COLORS["success"])
        self.log_text.tag_configure("fail", foreground=COLORS["danger"])
        self.log_text.tag_configure("warn", foreground=COLORS["warning"])
        self.log_text.tag_configure("info", foreground=COLORS["info"])
        self.log_text.tag_configure("dim",  foreground=COLORS["text_dim"])

        self._log("Sistem hazır. Güvenlik modunu seçin ve mesaj gönderin.", "info")

    # ─────────────────────────────────────────
    # YARDIMCI METODLAR
    # ─────────────────────────────────────────

    def _create_panel(self, parent, title: str, color: str) -> tk.Frame:
        """Başlıklı panel çerçevesi oluşturur."""
        outer = tk.Frame(parent, bg=color, pady=1, padx=1)
        inner = tk.Frame(outer, bg=COLORS["panel_bg"])
        inner.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            inner, text=title,
            font=("Helvetica", 11, "bold"),
            bg=color, fg="white",
            pady=6
        ).pack(fill=tk.X)

        return inner

    def _log(self, message: str, level: str = "info"):
        """Log paneline satır ekler."""
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self._log, message, level)
            return
        ts = datetime.now().strftime("%H:%M:%S")
        prefix = {"ok": "[OK]  ", "fail": "[FAIL]", "warn": "[WARN]", "info": "[INFO]"}.get(level, "[    ]")
        line = f"{ts} {prefix}  {message}\n"
        self.log_text.insert(tk.END, line, level)
        self.log_text.see(tk.END)

    def _clear_log(self):
        self.log_text.delete("1.0", tk.END)

    def _set_text_box(self, widget: tk.Text, text: str, fg: str):
        """Okuma amaçlı metin kutularını günceller."""
        widget.config(state=tk.NORMAL, fg=fg)
        widget.delete("1.0", tk.END)
        widget.insert("1.0", text)
        widget.config(state=tk.DISABLED)

    def _reset_results(self):
        """Tüm sonuç alanlarını sıfırlar."""
        self._set_text_box(self.recv_msg_text, "—", COLORS["text_dim"])
        self._set_text_box(self.intercepted_text, "—", COLORS["text_dim"])

        for w in [self.recv_hash_label, self.recv_sig_label]:
            w.config(text="—", fg=COLORS["text_dim"])

        self.recv_status_label.config(text="İşleniyor...", fg=COLORS["info"])
        self.atk_result_label.config(text="")
        self.sender_hash_label.config(text="—")

        for attr in ["hash_card", "sig_card", "aes_card"]:
            getattr(self, f"{attr}_value").config(text="—", fg=COLORS["text_dim"])
            getattr(self, f"{attr}_status").config(text="—", fg=COLORS["text_dim"])

    # ─────────────────────────────────────────
    # OLAY İŞLEYİCİLER
    # ─────────────────────────────────────────

    def _on_mode_change(self):
        mode = self.mode_var.get()
        labels = {
            "insecure"  : "Güvensiz mod — MITM serbest",
            "hash"      : "Hash modu — SHA-256 bütünlük koruması",
            "signature" : "İmza modu — RSA dijital imza",
            "full"      : "Tam güvenlik — AES + RSA + Hash",
        }
        self._log(labels.get(mode, ""), "info")

    def _highlight_scenario(self, selected: str):
        for number, btn in self.scenario_buttons.items():
            if number == selected:
                btn.config(bg=COLORS["sender"], fg="white")
            else:
                btn.config(bg=COLORS["panel_bg"], fg=COLORS["text"])

    def _select_scenario(self, number: str, title: str, mode: str):
        """Sidebar senaryosunu aktif moda bağlar."""
        self.mode_var.set(mode)
        self.attack_var.set(True)
        self._on_attack_toggle()
        self._highlight_scenario(number)
        self.current_scenario.set(f"{number}. {title}")
        self._reset_results()

        examples = {
            "insecure": "MITM aktif: Bob değiştirilmiş mesajı kabul eder.",
            "hash": "MITM aktif: hash uyuşmaz ve Integrity Failed görülür.",
            "signature": "MITM aktif: RSA imza doğrulaması başarısız olur.",
            "full": "MITM aktif: Eve plaintext okuyamaz, ciphertext bozulursa AES-GCM reddeder.",
        }
        self._log(examples[mode], "info")

    def _on_attack_toggle(self):
        if self.attack_var.get():
            self.atk_status_label.config(text="● Aktif", fg=COLORS["danger"])
            self._log("Saldırgan aktif — araya girme başladı", "warn")
        else:
            self.atk_status_label.config(text="● Pasif", fg=COLORS["text_dim"])
            self._log("Saldırgan devre dışı", "ok")

    def _on_send(self):
        """Gönder butonuna basıldığında çalışır."""
        self._reset_results()
        message = self.sender_msg.get("1.0", tk.END).strip()
        if not message:
            self._log("Mesaj boş!", "warn")
            return

        mode = self.mode_var.get()
        is_attack = self.attack_var.get()
        atk_msg = self.atk_msg.get("1.0", tk.END).strip() or message

        self.send_btn.config(state=tk.DISABLED, text="Gönderiliyor...")
        threading.Thread(
            target=self._simulate,
            args=(message, mode, is_attack, atk_msg),
            daemon=True
        ).start()

    def _simulate(self, message: str, mode: str, is_attack: bool, atk_msg: str):
        """Simülasyonu ayrı thread'de çalıştırır (UI donmasın diye)."""
        import time
        time.sleep(0.3)  # Kısa gecikme (gerçekçilik için)

        modified = atk_msg if is_attack and mode != "full" else message
        full_ciphertext_tampered = is_attack and mode == "full"

        # ── SHA-256 hesapla ─────────────────
        original_hash = compute_sha256(message)
        self.root.after(0, self.sender_hash_label.config, {
            "text": original_hash[:40] + "..."
        })
        self.root.after(0, lambda: self.hash_card_value.config(text=original_hash[:48] + "..."))
        self._log(f"SHA-256: {original_hash[:24]}...", "dim")

        # ── Yakalama göster ─────────────────
        if is_attack:
            if mode == "full":
                self.root.after(0, lambda: self._set_text_box(
                    self.intercepted_text,
                    "[AES Şifreli — Okunamıyor]",
                    COLORS["text_dim"]
                ))
                self._log("Saldırgan şifreli veri yakaladı — içerik okunamıyor", "warn")
                self._log("Aktif saldırı: ciphertext üzerinde oynama denendi", "fail")
                self.root.after(0, lambda: self.atk_result_label.config(
                    text="✗ Ciphertext Bozuldu", fg=COLORS["danger"]
                ))
            else:
                self.root.after(0, lambda: self._set_text_box(
                    self.intercepted_text,
                    message,
                    COLORS["warning"]
                ))
                self._log(f"Saldırgan mesajı yakaladı: \"{message}\"", "fail")
                if message != modified:
                    self._log(f"Saldırgan mesajı değiştirdi → \"{modified}\"", "fail")
                    self.root.after(0, lambda: self.atk_result_label.config(
                        text="✗ Mesaj Değiştirildi!", fg=COLORS["danger"]
                    ))

        time.sleep(0.4)

        # ── Güvenlik kontrollerini yap ──────
        hash_ok = verify_integrity(original_hash, modified)
        sig_ok = None
        sig = None
        decryption_ok = None
        receiver_message = modified

        if mode in ("signature", "full"):
            if self.private_key is None:
                self._log("Anahtarlar oluşturuluyor...", "warn")
                time.sleep(1.5)

            if self.private_key:
                sig = sign_message(self.private_key, message)
                sig_b64 = signature_to_b64(sig)
                sig_ok = verify_signature(self.public_key, modified, sig)
                self.root.after(0, lambda: self.sig_card_value.config(
                    text=sig_b64[:48] + "..."
                ))

        if mode == "full" and self.aes_key:
            enc = aes_encrypt(self.aes_key, message)
            displayed_ciphertext = enc["ciphertext_b64"][:48] + "..."
            self.root.after(0, lambda: self.aes_card_value.config(
                text=displayed_ciphertext
            ))
            if full_ciphertext_tampered:
                decryption_ok = False
                hash_ok = False
                sig_ok = False
                receiver_message = "[AES-GCM doğrulaması başarısız — mesaj reddedildi]"
                self.root.after(0, lambda: self.aes_card_status.config(
                    text="✗ AES-GCM Etiketi Geçersiz", fg=COLORS["danger"]
                ))
                self._log("AES-GCM doğrulaması başarısız — şifreli veri bozulmuş", "fail")
            else:
                try:
                    receiver_message = aes_decrypt(
                        self.aes_key,
                        enc["ciphertext_b64"],
                        enc["nonce_b64"]
                    )
                    decryption_ok = True
                    hash_ok = verify_integrity(original_hash, receiver_message)
                    sig_ok = verify_signature(self.public_key, receiver_message, sig) if sig else False
                    self.root.after(0, lambda: self.aes_card_status.config(
                        text="✓ AES-256-GCM Şifre Çözüldü", fg=COLORS["success"]
                    ))
                    self._log("AES-256-GCM: gizlilik ve bütünlük kontrolü başarılı", "ok")
                except Exception:
                    decryption_ok = False
                    hash_ok = False
                    sig_ok = False
                    receiver_message = "[AES-GCM doğrulaması başarısız — mesaj reddedildi]"
                    self.root.after(0, lambda: self.aes_card_status.config(
                        text="✗ AES-GCM Etiketi Geçersiz", fg=COLORS["danger"]
                    ))

        # ── Hash sonucunu göster ────────────
        hash_status = "✓ Hash Eşleşti" if hash_ok else "✗ Hash Uyuşmadı"
        hash_color  = COLORS["success"] if hash_ok else COLORS["danger"]
        self.root.after(0, lambda: self.hash_card_status.config(
            text=hash_status, fg=hash_color
        ))

        if sig_ok is not None:
            status_text = "✓ İmza Geçerli" if sig_ok else "✗ İmza Geçersiz"
            status_color = COLORS["success"] if sig_ok else COLORS["danger"]
            self.root.after(0, lambda: self.sig_card_status.config(
                text=status_text, fg=status_color
            ))
            self._log(
                f"RSA İmza: {'BAŞARILI' if sig_ok else 'BAŞARISIZ'}",
                "ok" if sig_ok else "fail"
            )

        # ── Alınan mesajı göster ────────────
        delivered = modified if (is_attack and mode == "insecure") else receiver_message

        receiver_text = delivered if (mode == "insecure" or hash_ok) else "[Mesaj Reddedildi]"
        receiver_color = COLORS["danger"] if (is_attack and mode == "insecure" and message != modified) \
            else COLORS["success"] if hash_ok else COLORS["danger"]
        self.root.after(0, lambda: self._set_text_box(
            self.recv_msg_text,
            receiver_text,
            receiver_color
        ))

        # ── Hash ve imza etiketleri ─────────
        if mode != "insecure":
            self.root.after(0, lambda: self.recv_hash_label.config(
                text=hash_status,
                fg=hash_color
            ))
            self._log(f"Hash doğrulama: {'BAŞARILI' if hash_ok else 'BAŞARISIZ'}", "ok" if hash_ok else "fail")

        if sig_ok is not None:
            sig_text  = "✓ İmza Doğrulandı" if sig_ok else "✗ İmza Geçersiz"
            sig_color = COLORS["success"] if sig_ok else COLORS["danger"]
            self.root.after(0, lambda: self.recv_sig_label.config(
                text=sig_text, fg=sig_color
            ))

        # ── Genel durum ─────────────────────
        if mode == "insecure":
            if is_attack and message != modified:
                overall_text  = "⚠ SALDIRI BAŞARILI\nMesaj Manipüle Edildi!"
                overall_color = COLORS["danger"]
                self._log("SALDIRI BAŞARILI — Receiver manipüle edilmiş mesajı aldı!", "fail")
            else:
                overall_text  = "📩 Mesaj Alındı\n(Doğrulama Yok)"
                overall_color = COLORS["warning"]
                self._log(f"Mesaj alındı (güvensiz): \"{delivered}\"", "warn")
        else:
            all_ok = hash_ok and (sig_ok is None or sig_ok)
            if all_ok:
                overall_text  = "✓ GÜVENLİ\nMesaj Doğrulandı"
                overall_color = COLORS["success"]
                self._log("Güvenli iletişim tamamlandı — tüm doğrulamalar geçti", "ok")
            else:
                overall_text  = "✗ BÜTÜNLÜK KONTROLÜ BAŞARISIZ\nMesaj Reddedildi!"
                overall_color = COLORS["danger"]
                self._log("Bütünlük kontrolü başarısız — saldırı tespit edildi, mesaj reddedildi!", "fail")

        self.root.after(0, lambda: self.recv_status_label.config(
            text=overall_text, fg=overall_color
        ))

        # Butonu yeniden etkinleştir
        self.root.after(0, lambda: self.send_btn.config(
            state=tk.NORMAL, text="GÖNDER"
        ))


def main():
    root = tk.Tk()
    app = MITMSimulatorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()

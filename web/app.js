const scenarios = {
  insecure: {
    title: "1. Güvenliksiz İletişim",
    pill: "Korumasız",
    safe: false,
  },
  hash: {
    title: "2. Hash Koruması",
    pill: "SHA-256 Bütünlük",
    safe: true,
  },
  signature: {
    title: "3. Dijital İmza",
    pill: "RSA-PSS İmza",
    safe: true,
  },
  full: {
    title: "4. AES Şifreleme",
    pill: "AES-GCM Gizlilik",
    safe: true,
  },
};

const state = {
  mode: "insecure",
  rsaKeys: null,
  packet: null,
};

const els = {
  scenarioButtons: document.querySelectorAll(".scenario"),
  activeScenarioTitle: document.querySelector("#activeScenarioTitle"),
  securityPill: document.querySelector("#securityPill"),
  senderMessage: document.querySelector("#senderMessage"),
  attackerView: document.querySelector("#attackerView"),
  attackerMessage: document.querySelector("#attackerMessage"),
  receiverMessage: document.querySelector("#receiverMessage"),
  receiverState: document.querySelector("#receiverState"),
  hashStatus: document.querySelector("#hashStatus"),
  hashValue: document.querySelector("#hashValue"),
  signatureStatus: document.querySelector("#signatureStatus"),
  signatureValue: document.querySelector("#signatureValue"),
  aesStatus: document.querySelector("#aesStatus"),
  aesValue: document.querySelector("#aesValue"),
  sendToAttacker: document.querySelector("#sendToAttacker"),
  forwardToReceiver: document.querySelector("#forwardToReceiver"),
  clearLog: document.querySelector("#clearLog"),
  eventLog: document.querySelector("#eventLog"),
};

els.attackerMessage.value = "";

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes) {
  let binary = "";
  new Uint8Array(bytes).forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}

async function sha256(message) {
  const encoded = new TextEncoder().encode(message);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(digest);
}

async function ensureRsaKeys() {
  if (state.rsaKeys) {
    return state.rsaKeys;
  }

  state.rsaKeys = await crypto.subtle.generateKey(
    {
      name: "RSA-PSS",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  return state.rsaKeys;
}

async function signMessage(message) {
  const keys = await ensureRsaKeys();
  const encoded = new TextEncoder().encode(message);
  return crypto.subtle.sign(
    { name: "RSA-PSS", saltLength: 32 },
    keys.privateKey,
    encoded,
  );
}

async function verifySignature(message, signature) {
  const keys = await ensureRsaKeys();
  const encoded = new TextEncoder().encode(message);
  return crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 32 },
    keys.publicKey,
    signature,
    encoded,
  );
}

async function encryptMessage(message) {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(message);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  const ciphertextB64 = bytesToBase64(ciphertext);
  const ivB64 = bytesToBase64(iv);

  return {
    key,
    iv,
    ciphertext,
    packetText: JSON.stringify({
      algorithm: "AES-256-GCM",
      iv_b64: ivB64,
      ciphertext_b64: ciphertextB64,
    }, null, 2),
    ciphertextB64,
  };
}

async function decryptMessage(key, iv, ciphertext) {
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return new TextDecoder().decode(plaintext);
}

function setClassStatus(element, status) {
  element.classList.remove("ok", "fail", "warn");
  if (status) {
    element.classList.add(status);
  }
}

function setReceiver(text, statusText, statusClass) {
  els.receiverMessage.value = text;
  els.receiverMessage.classList.remove("accepted", "rejected");
  els.receiverState.classList.remove("safe", "danger");

  if (statusClass === "safe") {
    els.receiverMessage.classList.add("accepted");
    els.receiverState.classList.add("safe");
  }
  if (statusClass === "danger") {
    els.receiverMessage.classList.add("rejected");
    els.receiverState.classList.add("danger");
  }

  els.receiverState.textContent = statusText;
}

function log(message) {
  const time = new Date().toLocaleTimeString("tr-TR");
  els.eventLog.textContent += `[${time}] ${message}\n`;
  els.eventLog.scrollTop = els.eventLog.scrollHeight;
}

function clearVerification() {
  [
    els.hashStatus,
    els.signatureStatus,
    els.aesStatus,
  ].forEach((element) => {
    element.textContent = "-";
    setClassStatus(element, "");
  });

  els.hashValue.textContent = "-";
  els.signatureValue.textContent = "-";
  els.aesValue.textContent = "-";
}

function resetStage() {
  state.packet = null;
  els.attackerView.value = "";
  els.attackerMessage.value = "";
  els.receiverMessage.value = "";
  els.receiverMessage.classList.remove("accepted", "rejected");
  els.receiverState.textContent = "Bekliyor";
  els.receiverState.classList.remove("safe", "danger");
  els.forwardToReceiver.disabled = true;
  clearVerification();
}

function configureAttackerInput() {
  els.attackerMessage.readOnly = false;
  els.attackerMessage.classList.remove("locked");

  if (state.mode === "full") {
    els.attackerMessage.readOnly = true;
    els.attackerMessage.classList.add("locked");
    return;
  }
}

function applyScenario(mode) {
  state.mode = mode;
  const scenario = scenarios[mode];

  els.activeScenarioTitle.textContent = scenario.title;
  els.securityPill.textContent = scenario.pill;
  els.securityPill.classList.toggle("safe", scenario.safe);
  els.securityPill.classList.toggle("danger", !scenario.safe);

  els.scenarioButtons.forEach((button) => {
    button.classList.toggle("active", button.dataset.mode === mode);
  });

  resetStage();
  configureAttackerInput();
  log(`${scenario.title} seçildi. Önce Ali mesajı göndersin.`);
}

async function sendToAttacker() {
  const original = els.senderMessage.value.trim();
  if (!original) {
    setReceiver("[Gönderilecek mesaj boş]", "Mesaj bekleniyor", "danger");
    log("Ali mesaj alanı boş.");
    return;
  }

  resetStage();
  configureAttackerInput();
  els.attackerView.classList.remove("plain", "encrypted");

  const hash = await sha256(original);
  const packet = {
    mode: state.mode,
    original,
    hash,
    signature: null,
    encrypted: null,
  };

  els.hashValue.textContent = hash;
  els.hashStatus.textContent = state.mode === "insecure" ? "Gönderilmedi" : "Paket içinde";
  setClassStatus(els.hashStatus, state.mode === "insecure" ? "warn" : "ok");

  if (state.mode === "signature" || state.mode === "full") {
    packet.signature = await signMessage(original);
    els.signatureValue.textContent = bytesToBase64(packet.signature).slice(0, 90) + "...";
    els.signatureStatus.textContent = "Ali imzaladı";
    setClassStatus(els.signatureStatus, "ok");
  } else {
    els.signatureStatus.textContent = "Yok";
    setClassStatus(els.signatureStatus, "warn");
  }

  if (state.mode === "full") {
    packet.encrypted = await encryptMessage(original);
    els.attackerView.value = packet.encrypted.packetText;
    els.attackerView.classList.add("encrypted");
    els.aesValue.textContent = packet.encrypted.ciphertextB64.slice(0, 90) + "...";
    els.aesStatus.textContent = "Şifreli paket üretildi";
    setClassStatus(els.aesStatus, "ok");
    log("Ali mesajı AES-GCM ile şifreledi. Ayşe sadece ciphertext görüyor.");
  } else {
    els.attackerView.value = original;
    els.attackerView.classList.add("plain");
    els.aesStatus.textContent = "Yok";
    setClassStatus(els.aesStatus, "warn");
    log(`Ali mesajı gönderdi. Ayşe plaintext gördü: "${original}"`);
  }

  state.packet = packet;
  els.forwardToReceiver.disabled = false;
  setReceiver("", "Ayşe'nin iletmesi bekleniyor", "");
}

async function forwardInsecure(attackerText) {
  els.hashStatus.textContent = "Yok";
  els.signatureStatus.textContent = "Yok";
  els.aesStatus.textContent = "Yok";
  setClassStatus(els.hashStatus, "warn");
  setClassStatus(els.signatureStatus, "warn");
  setClassStatus(els.aesStatus, "warn");
  setReceiver(attackerText, "SALDIRI BAŞARILI - Fatma fark etmedi", "danger");
  log(`Ayşe Fatma'ya şu mesajı iletti: "${attackerText}"`);
}

async function forwardHash(attackerText) {
  const receivedHash = await sha256(attackerText);
  const hashOk = receivedHash === state.packet.hash;

  els.hashStatus.textContent = hashOk ? "Hash eşleşti" : "Hash uyuşmadı";
  setClassStatus(els.hashStatus, hashOk ? "ok" : "fail");
  els.signatureStatus.textContent = "Yok";
  els.aesStatus.textContent = "Yok";
  setClassStatus(els.signatureStatus, "warn");
  setClassStatus(els.aesStatus, "warn");

  if (hashOk) {
    setReceiver(attackerText, "Mesaj kabul edildi", "safe");
    log("Fatma hash değerini doğruladı.");
  } else {
    setReceiver("[Mesaj Reddedildi]", "BÜTÜNLÜK KONTROLÜ BAŞARISIZ", "danger");
    log("Fatma hash uyuşmazlığı gördü ve mesajı reddetti.");
  }
}

async function forwardSignature(attackerText) {
  const receivedHash = await sha256(attackerText);
  const hashOk = receivedHash === state.packet.hash;
  const signatureOk = await verifySignature(attackerText, state.packet.signature);

  els.hashStatus.textContent = hashOk ? "Hash eşleşti" : "Hash uyuşmadı";
  els.signatureStatus.textContent = signatureOk ? "İmza geçerli" : "İmza geçersiz";
  setClassStatus(els.hashStatus, hashOk ? "ok" : "fail");
  setClassStatus(els.signatureStatus, signatureOk ? "ok" : "fail");
  els.aesStatus.textContent = "Yok";
  setClassStatus(els.aesStatus, "warn");

  if (hashOk && signatureOk) {
    setReceiver(attackerText, "Mesaj ve imza kabul edildi", "safe");
    log("Fatma RSA imzayı doğruladı.");
  } else {
    setReceiver("[Mesaj Reddedildi]", "İMZA DOĞRULAMASI BAŞARISIZ", "danger");
    log("Fatma RSA imza doğrulamasını geçemedi ve mesajı reddetti.");
  }
}

async function forwardFull() {
  try {
    const decrypted = await decryptMessage(
      state.packet.encrypted.key,
      state.packet.encrypted.iv,
      state.packet.encrypted.ciphertext,
    );
    const hashOk = (await sha256(decrypted)) === state.packet.hash;
    const signatureOk = await verifySignature(decrypted, state.packet.signature);

    els.hashStatus.textContent = hashOk ? "Hash eşleşti" : "Hash uyuşmadı";
    els.signatureStatus.textContent = signatureOk ? "İmza geçerli" : "İmza geçersiz";
    els.aesStatus.textContent = "Şifre çözüldü";
    setClassStatus(els.hashStatus, hashOk ? "ok" : "fail");
    setClassStatus(els.signatureStatus, signatureOk ? "ok" : "fail");
    setClassStatus(els.aesStatus, "ok");

    if (hashOk && signatureOk) {
      setReceiver(decrypted, "GÜVENLİ - Mesaj doğrulandı", "safe");
      log("Fatma AES-GCM ile mesajı çözdü ve RSA imzayı doğruladı.");
    } else {
      setReceiver("[Mesaj Reddedildi]", "FULL SECURITY FAILED", "danger");
      log("Fatma güvenlik kontrollerinden birini başarısız buldu.");
    }
  } catch {
    els.hashStatus.textContent = "Doğrulanamadı";
    els.signatureStatus.textContent = "Doğrulanamadı";
    els.aesStatus.textContent = "AES-GCM etiketi geçersiz";
    setClassStatus(els.hashStatus, "fail");
    setClassStatus(els.signatureStatus, "fail");
    setClassStatus(els.aesStatus, "fail");
    setReceiver("[Mesaj Reddedildi]", "AES-GCM VERIFICATION FAILED", "danger");
    log("Şifreli paket bozulduğu için Fatma mesajı reddetti.");
  }
}

async function forwardToReceiver() {
  if (!state.packet) {
    log("Önce Ali mesajı göndermeli.");
    return;
  }

  const attackerText = els.attackerMessage.value.trim();
  if (state.mode !== "full" && !attackerText) {
    setReceiver("[İletilecek mesaj boş]", "Mesaj bekleniyor", "danger");
    log("Ayşe'nin ileteceği mesaj alanı boş.");
    return;
  }

  if (state.mode === "insecure") {
    await forwardInsecure(attackerText);
  } else if (state.mode === "hash") {
    await forwardHash(attackerText);
  } else if (state.mode === "signature") {
    await forwardSignature(attackerText);
  } else {
    await forwardFull();
  }
}

els.scenarioButtons.forEach((button) => {
  button.addEventListener("click", () => applyScenario(button.dataset.mode));
});

els.senderMessage.addEventListener("input", () => {
  resetStage();
  configureAttackerInput();
});

els.sendToAttacker.addEventListener("click", sendToAttacker);
els.forwardToReceiver.addEventListener("click", forwardToReceiver);
els.clearLog.addEventListener("click", () => {
  els.eventLog.textContent = "";
});

window.addEventListener("pageshow", () => {
  els.attackerMessage.value = "";
});

ensureRsaKeys().then(() => {
  applyScenario("insecure");
  log("RSA anahtar çifti tarayıcı içinde üretildi.");
});

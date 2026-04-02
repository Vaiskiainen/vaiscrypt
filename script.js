"use strict";

const ROUNDS = 8;
const IV_LEN = 16;
const GOLDEN = 0x9e3779b9 >>> 0;

const ioEl = document.getElementById("io");
const keyEl = document.getElementById("key");
const statusEl = document.getElementById("status");

const updateStatus = (msg, isErr = false) => {
  statusEl.innerText = msg;
  statusEl.style.color = isErr ? "#dc2626" : "#6b7280";
};

document.getElementById("clearBtn").addEventListener("click", () => {
  ioEl.value = "";
  updateStatus("Cleared.");
});

document.getElementById("copyBtn").addEventListener("click", () => {
  if (!ioEl.value) return;
  navigator.clipboard.writeText(ioEl.value);
  const oldText = document.getElementById("copyBtn").innerText;
  document.getElementById("copyBtn").innerText = "Copied!";
  setTimeout(() => document.getElementById("copyBtn").innerText = oldText, 2000);
});

document.getElementById("genKey").addEventListener("click", () => {
  keyEl.value = Array.from(crypto.getRandomValues(new Uint8Array(12)))
    .map(b => b.toString(16).padStart(2, "0")).join("");
  updateStatus("Key generated.");
});

document.getElementById("encrypt").addEventListener("click", () => {
  try {
    if (!keyEl.value || !ioEl.value) throw new Error("Key and Message required");
    const k = new TextEncoder().encode(keyEl.value);
    const p = new TextEncoder().encode(ioEl.value);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
    const c = vCrypt(p, k, iv, true);
    const out = new Uint8Array(iv.length + c.length);
    out.set(iv); out.set(c, iv.length);
    ioEl.value = btoa(String.fromCharCode(...out));
    updateStatus("Successfully encrypted.");
  } catch (e) { updateStatus(e.message, true); }
});

document.getElementById("decrypt").addEventListener("click", () => {
  try {
    if (!keyEl.value) throw new Error("Key required");
    const k = new TextEncoder().encode(keyEl.value);
    const raw = Uint8Array.from(atob(ioEl.value.trim()), c => c.charCodeAt(0));
    if (raw.length <= IV_LEN) throw new Error("Invalid encrypted data");
    const iv = raw.slice(0, IV_LEN);
    const c = raw.slice(IV_LEN);
    const p = vCrypt(c, k, iv, false);
    ioEl.value = new TextDecoder().decode(p);
    updateStatus("Successfully decrypted.");
  } catch (e) { updateStatus("Decryption failed. Check key/data.", true); }
});

// Cipher Engine
function vCrypt(data, key, iv, enc) {
  let h = 0x811c9dc5;
  [...key, ...iv].forEach(b => { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; });
  let seed = (h ^ GOLDEN) >>> 0;
  let state = new Uint8Array(data);

  for (let i = 0; i < ROUNDS; i++) {
    let r = enc ? i : ROUNDS - 1 - i;
    let p = (function(s) {
      let x = s >>> 0;
      return () => { x ^= (x << 13) >>> 0; x ^= x >>> 17; x ^= (x << 5) >>> 0; return x >>> 0; };
    })(seed ^ Math.imul(GOLDEN, r + 1));

    let kByte = p() & 0xff, shift = p() & 7, rot = state.length ? p() % state.length : 0;

    if (enc) {
      state = state.map(b => ((((b << (shift & 7)) | (b >>> (8 - (shift & 7)))) & 0xff) ^ kByte));
      let next = new Uint8Array(state.length);
      next.set(state.subarray(rot)); next.set(state.subarray(0, rot), state.length - rot);
      state = next;
    } else {
      let next = new Uint8Array(state.length);
      let s = state.length - (rot % state.length);
      next.set(state.subarray(s)); next.set(state.subarray(0, s), state.length - s);
      state = next.map(b => {
        let x = b ^ kByte;
        return ((x >>> (shift & 7)) | (x << (8 - (shift & 7)))) & 0xff;
      });
    }
  }
  return state;
}

/**
 * chacha20.js — ChaCha20 Stream Cipher Tool
 * Implementasi lengkap algoritma ChaCha20 (RFC 8439) dalam Vanilla JavaScript.
 * Referensi: https://tools.ietf.org/html/rfc8439
 */

"use strict";

/* ============================================================
   BAGIAN 1: UTILITAS UMUM
   ============================================================ */

/**
 * Rotasi bit kiri (Left Rotation / ROTL) 32-bit.
 * Operasi kritis dalam Quarter Round ChaCha20.
 * @param {number} v  — nilai 32-bit yang akan dirotasi
 * @param {number} n  — jumlah posisi rotasi
 * @returns {number}
 */
function rotl32(v, n) {
  // (v << n) : geser kiri n bit
  // (v >>> (32 - n)) : geser kanan sisa bit (unsigned)
  // Gabungkan dengan OR → efek rotasi melingkar
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

/**
 * Penjumlahan 32-bit modulo 2^32 (simulasi integer 32-bit di JS).
 * JS menggunakan floating point, jadi kita paksa dengan >>> 0.
 */
function add32(a, b) {
  return (a + b) >>> 0;
}

/* ============================================================
   BAGIAN 2: QUARTER ROUND (QR)
   Inti operasi difusi ChaCha20.
   Setiap QR menggunakan 4 variabel: a, b, c, d
   dan menjalankan urutan: ADD → XOR → ROTL sebanyak 4 langkah.
   ============================================================ */

/**
 * Jalankan satu Quarter Round pada state array (in-place).
 * @param {Uint32Array} s      — state matrix 16 word
 * @param {number} a,b,c,d    — indeks ke-4 word yang terlibat
 */
function quarterRound(s, a, b, c, d) {
  // Langkah 1: a += b; d ^= a; d <<<= 16
  s[a] = add32(s[a], s[b]);
  s[d] = rotl32(s[d] ^ s[a], 16);

  // Langkah 2: c += d; b ^= c; b <<<= 12
  s[c] = add32(s[c], s[d]);
  s[b] = rotl32(s[b] ^ s[c], 12);

  // Langkah 3: a += b; d ^= a; d <<<= 8
  s[a] = add32(s[a], s[b]);
  s[d] = rotl32(s[d] ^ s[a], 8);

  // Langkah 4: c += d; b ^= c; b <<<= 7
  s[c] = add32(s[c], s[d]);
  s[b] = rotl32(s[b] ^ s[c], 7);
}

/* ============================================================
   BAGIAN 3: CHACHA20 BLOCK FUNCTION
   Menghasilkan 64 byte (512 bit) keystream dari satu blok state.
   ============================================================ */

/**
 * Susun State Matrix awal 4×4 (16 word × 32-bit = 512 bit):
 *
 * [  0] [  1] [  2] [  3]   ← 4 word KONSTANTA "expand 32-byte k"
 * [  4] [  5] [  6] [  7]   ← key[0..7]  (word 0–7 dari kunci 256-bit)
 * [  8] [  9] [ 10] [ 11]   ← key[8..15] (word 8–15, lanjutan kunci)
 * [ 12] [ 13] [ 14] [ 15]   ← counter (1 word) + nonce (3 word)
 *
 * @param {Uint8Array} key      — 32 byte (256-bit) kunci
 * @param {Uint8Array} nonce    — 12 byte (96-bit) nonce
 * @param {number}     counter  — nomor blok (mulai dari 0)
 * @returns {Uint8Array}        — 64 byte keystream
 */
function chaCha20Block(key, nonce, counter) {
  // Helper: baca 4 byte dari Uint8Array sebagai little-endian 32-bit uint
  const u32le = (arr, off) =>
    (arr[off] | (arr[off+1] << 8) | (arr[off+2] << 16) | (arr[off+3] << 24)) >>> 0;

  // Inisialisasi state dengan konstanta "expand 32-byte k"
  // (nilai ASCII dari string tersebut, dalam little-endian)
  const state = new Uint32Array(16);

  state[0]  = 0x61707865; // "expa"
  state[1]  = 0x3320646e; // "nd 3"
  state[2]  = 0x79622d32; // "2-by"
  state[3]  = 0x6b206574; // "te k"

  // Masukkan 8 word kunci (256-bit = 8 × 32-bit)
  for (let i = 0; i < 8; i++) {
    state[4 + i] = u32le(key, i * 4);
  }

  // Blok counter (32-bit, little-endian) — dimulai dari 0
  state[12] = counter >>> 0;

  // Masukkan 3 word nonce (96-bit = 3 × 32-bit)
  state[13] = u32le(nonce, 0);
  state[14] = u32le(nonce, 4);
  state[15] = u32le(nonce, 8);

  // Simpan salinan state awal untuk ditambahkan di akhir (add-back)
  const initial = new Uint32Array(state);

  // ---- Jalankan 20 ROUND (10 Column + 10 Diagonal) ----
  // RFC 8439: ChaCha20 menjalankan 10 iterasi dari pasangan column/diagonal
  for (let i = 0; i < 10; i++) {

    // -- COLUMN ROUND (4 kolom vertikal dari matrix 4×4) --
    quarterRound(state,  0,  4,  8, 12); // kolom 0
    quarterRound(state,  1,  5,  9, 13); // kolom 1
    quarterRound(state,  2,  6, 10, 14); // kolom 2
    quarterRound(state,  3,  7, 11, 15); // kolom 3

    // -- DIAGONAL ROUND (4 diagonal dari matrix 4×4) --
    quarterRound(state,  0,  5, 10, 15); // diagonal utama
    quarterRound(state,  1,  6, 11, 12); // diagonal 1
    quarterRound(state,  2,  7,  8, 13); // diagonal 2
    quarterRound(state,  3,  4,  9, 14); // diagonal 3
  }

  // Tambahkan state awal ke state akhir (modulo 2^32) — "Add-back"
  // Langkah ini penting agar fungsi tidak invertible secara langsung
  for (let i = 0; i < 16; i++) {
    state[i] = add32(state[i], initial[i]);
  }

  // Serialisasi 16 word ke 64 byte keystream (little-endian)
  const keystream = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const w = state[i];
    keystream[i * 4 + 0] = (w >>>  0) & 0xff;
    keystream[i * 4 + 1] = (w >>>  8) & 0xff;
    keystream[i * 4 + 2] = (w >>> 16) & 0xff;
    keystream[i * 4 + 3] = (w >>> 24) & 0xff;
  }

  return keystream;
}

/* ============================================================
   BAGIAN 4: CHACHA20 STREAM CIPHER (ENCRYPT / DECRYPT)
   ChaCha20 bersifat simetris: enkripsi = dekripsi (XOR keystream).
   ============================================================ */

/**
 * Enkripsi/Dekripsi data menggunakan ChaCha20.
 * @param {Uint8Array} data    — byte data input (plaintext/ciphertext)
 * @param {Uint8Array} key     — 32 byte kunci
 * @param {Uint8Array} nonce   — 12 byte nonce
 * @returns {Uint8Array}       — hasil XOR dengan keystream
 */
function chaCha20(data, key, nonce) {
  const output = new Uint8Array(data.length);
  let blockIdx = 0; // nomor blok keystream (block counter)
  let pos = 0;      // posisi byte dalam data

  while (pos < data.length) {
    // Hasilkan satu blok keystream (64 byte) untuk counter saat ini
    const block = chaCha20Block(key, nonce, blockIdx);
    blockIdx++;

    // XOR setiap byte data dengan byte keystream yang sesuai
    // Jika sisa data < 64 byte, hanya XOR sebanyak sisa data
    const end = Math.min(pos + 64, data.length);
    for (let i = pos; i < end; i++) {
      output[i] = data[i] ^ block[i - pos]; // operasi XOR inti
    }
    pos += 64;
  }

  return output;
}

/* ============================================================
   BAGIAN 5: KEY DERIVASI (SHA-256 via Web Crypto API)
   Mengubah teks kunci bebas dari pengguna → 32 byte standar ChaCha20.
   ============================================================ */

/**
 * Derive kunci 256-bit dari string teks menggunakan SHA-256.
 * @param {string} keyText — kunci input pengguna (teks bebas)
 * @returns {Promise<Uint8Array>} — 32 byte hash SHA-256
 */
async function deriveKey(keyText) {
  // Enkode string ke UTF-8 bytes
  const encoded = new TextEncoder().encode(keyText);
  // Hash menggunakan Web Crypto API (built-in browser, tanpa library)
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
  return new Uint8Array(hashBuffer);
}

/* ============================================================
   BAGIAN 6: UTILITAS KONVERSI
   Base64, Hex, byte array ↔ string
   ============================================================ */

/** Konversi Uint8Array → string Base64 */
function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/** Konversi string Base64 → Uint8Array */
function base64ToBytes(b64) {
  try {
    const binary = atob(b64.trim());
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    throw new Error("Format Base64 tidak valid. Pastikan Anda menyalin ciphertext dengan benar.");
  }
}

/** Konversi string hex → Uint8Array (untuk parsing nonce) */
function hexToBytes(hex) {
  hex = hex.trim().replace(/\s+/g, '');
  if (hex.length % 2 !== 0) throw new Error("Hex string harus memiliki jumlah karakter genap.");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    if (isNaN(bytes[i])) throw new Error("Karakter hex tidak valid: " + hex.substr(i * 2, 2));
  }
  return bytes;
}

/** Konversi Uint8Array → hex string (untuk tampilan nonce) */
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/* ============================================================
   BAGIAN 7: GENERATE NONCE ACAK
   ============================================================ */

/**
 * Buat nonce acak 96-bit (12 byte = 24 karakter hex) secara kriptografis aman.
 * @param {string} targetId — ID elemen input yang akan diisi
 */
function generateNonce(targetId) {
  // crypto.getRandomValues: sumber keacakan yang aman secara kriptografis
  const nonce = new Uint8Array(12); // 12 byte = 96 bit
  crypto.getRandomValues(nonce);
  document.getElementById(targetId).value = bytesToHex(nonce);
  showToast('✓ Nonce 96-bit berhasil di-generate', 'success');
}

/* ============================================================
   BAGIAN 8: PARSING & VALIDASI NONCE
   ============================================================ */

/**
 * Parse nonce dari input pengguna (hex string 24 karakter → 12 byte).
 * Jika kosong, berikan peringatan. Jika invalid, lempar error.
 */
function parseNonce(nonceHex) {
  nonceHex = nonceHex.trim();
  if (!nonceHex) throw new Error("Nonce tidak boleh kosong. Klik 'Generate Acak' atau masukkan hex 24 karakter.");
  if (nonceHex.length !== 24) throw new Error(`Nonce harus 24 karakter hex (96-bit). Anda memasukkan ${nonceHex.length} karakter.`);
  return hexToBytes(nonceHex);
}

/* ============================================================
   BAGIAN 9: FUNGSI ENKRIPSI (UI Handler)
   ============================================================ */

async function doEncrypt() {
  const plaintextStr = document.getElementById('enc-plaintext').value;
  const keyStr       = document.getElementById('enc-key').value.trim();
  const nonceHex     = document.getElementById('enc-nonce').value.trim();
  const outputEl     = document.getElementById('enc-output');
  const statusEl     = document.getElementById('enc-output-status');
  const countEl      = document.getElementById('enc-char-count');

  try {
    if (!plaintextStr) throw new Error("Plaintext tidak boleh kosong.");
    if (!keyStr)       throw new Error("Kunci rahasia tidak boleh kosong.");

    const nonce = parseNonce(nonceHex);

    // Derive kunci 256-bit dari teks menggunakan SHA-256
    const key = await deriveKey(keyStr);

    // Enkode plaintext ke UTF-8 bytes (mendukung semua karakter Unicode)
    const plainBytes = new TextEncoder().encode(plaintextStr);

    // Jalankan ChaCha20 → hasilkan ciphertext bytes
    const cipherBytes = chaCha20(plainBytes, key, nonce);

    // Enkode hasil ke Base64 agar aman ditampilkan
    const cipherB64 = bytesToBase64(cipherBytes);

    // Tampilkan hasil
    outputEl.value = cipherB64;
    countEl.textContent = `${cipherB64.length} karakter Base64`;
    statusEl.textContent = '✓ Enkripsi berhasil';
    statusEl.className = 'output-title has-result';
    showToast('🔒 Enkripsi berhasil!', 'success');

  } catch (err) {
    outputEl.value = '';
    statusEl.textContent = '✗ Error: ' + err.message;
    statusEl.className = 'output-title has-error';
    countEl.textContent = '0 karakter';
    showToast('⚠ ' + err.message, 'error');
  }
}

/* ============================================================
   BAGIAN 10: FUNGSI DEKRIPSI (UI Handler)
   ============================================================ */

async function doDecrypt() {
  const cipherB64 = document.getElementById('dec-ciphertext').value;
  const keyStr    = document.getElementById('dec-key').value.trim();
  const nonceHex  = document.getElementById('dec-nonce').value.trim();
  const outputEl  = document.getElementById('dec-output');
  const statusEl  = document.getElementById('dec-output-status');
  const countEl   = document.getElementById('dec-char-count');

  try {
    if (!cipherB64.trim()) throw new Error("Ciphertext tidak boleh kosong.");
    if (!keyStr)           throw new Error("Kunci rahasia tidak boleh kosong.");

    const nonce = parseNonce(nonceHex);

    // Derive kunci yang sama menggunakan SHA-256
    const key = await deriveKey(keyStr);

    // Dekode Base64 → ciphertext bytes
    const cipherBytes = base64ToBytes(cipherB64);

    // ChaCha20 bersifat simetris: dekripsi = enkripsi ulang dengan key & nonce yang sama
    const plainBytes = chaCha20(cipherBytes, key, nonce);

    // Dekode bytes kembali ke string UTF-8
    const plainText = new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);

    // Tampilkan hasil
    outputEl.value = plainText;
    countEl.textContent = `${plainText.length} karakter`;
    statusEl.textContent = '✓ Dekripsi berhasil';
    statusEl.className = 'output-title has-result';
    showToast('🔓 Dekripsi berhasil!', 'success');

  } catch (err) {
    outputEl.value = '';
    // Tangani khusus error TextDecoder (kunci/nonce salah → plaintext tidak valid UTF-8)
    const msg = err.message.includes('TextDecoder') || err.name === 'TypeError'
      ? 'Kunci atau nonce salah — hasil dekripsi bukan UTF-8 valid.'
      : err.message;
    statusEl.textContent = '✗ Error: ' + msg;
    statusEl.className = 'output-title has-error';
    countEl.textContent = '0 karakter';
    showToast('⚠ ' + msg, 'error');
  }
}

/* ============================================================
   BAGIAN 11: UI HELPERS (Tab, Copy, Toast)
   ============================================================ */

/** Pindah antara tab Enkripsi / Dekripsi */
function switchTab(tab) {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
    btn.setAttribute('aria-selected', btn.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === `panel-${tab}`);
  });
}

/** Salin isi textarea ke clipboard */
function copyResult(id, btn) {
  const val = document.getElementById(id).value;
  if (!val.trim()) {
    showToast('⚠ Tidak ada hasil untuk disalin.', 'error');
    return;
  }
  navigator.clipboard.writeText(val).then(() => {
    btn.textContent = '✓ Tersalin!';
    btn.classList.add('copied');
    showToast('📋 Hasil disalin ke clipboard!', 'success');
    setTimeout(() => {
      btn.textContent = '📋 Salin Hasil';
      btn.classList.remove('copied');
    }, 2000);
  }).catch(() => {
    // Fallback untuk browser lama
    const ta = document.getElementById(id);
    ta.select();
    document.execCommand('copy');
    showToast('📋 Hasil disalin!', 'success');
  });
}

/** Tampilkan toast notification */
let toastTimer;
function showToast(msg, type = 'success') {
  const toast = document.getElementById('toast');
  toast.textContent = msg;
  toast.className = `show ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.className = '';
  }, 3000);
}

/** Toggle panel informasi algoritma */
function toggleAlgoInfo() {
  document.getElementById('algo-info').classList.toggle('open');
}

/* ============================================================
   BAGIAN 12: LIVE CHARACTER COUNT & INPUT FILTER
   ============================================================ */

// Live character count untuk output textarea
['enc-output', 'dec-output'].forEach(id => {
  const el = document.getElementById(id);
  const countId = id === 'enc-output' ? 'enc-char-count' : 'dec-char-count';
  el.addEventListener('input', () => {
    document.getElementById(countId).textContent = `${el.value.length} karakter`;
  });
});

// Filter input nonce: hanya izinkan karakter hexadecimal (0-9, a-f)
['enc-nonce', 'dec-nonce'].forEach(id => {
  document.getElementById(id).addEventListener('input', function() {
    const pos = this.selectionStart;
    this.value = this.value.toLowerCase().replace(/[^0-9a-f]/g, '');
    this.setSelectionRange(pos, pos);
  });
});

// ============================================================
//  BagiBagi -> Roblox Donation Bridge
//  Deploy ke Railway. Node.js + Express.
//
//  Alur:
//   1. Player donasi di BagiBagi, nulis USERNAME ROBLOX di kolom nama.
//   2. BagiBagi kirim webhook POST ke  /bagibagi  (dengan header signature).
//   3. Server validasi signature (anti-palsu), simpan donasi ke antrian.
//   4. Roblox server polling GET /pull?key=SECRET tiap beberapa detik,
//      ambil donasi baru, lalu proses (efek + announce + top donors).
//
//  KEAMANAN:
//   - BAGIBAGI_TOKEN : Webhook Token dari BagiBagi (validasi HMAC signature).
//   - ROBLOX_SECRET  : secret rahasia antara server ini <-> Roblox
//                      (biar cuma game kamu yang bisa narik data).
//   Set keduanya sebagai Environment Variables di Railway (JANGAN hardcode).
// ============================================================

const express = require("express");
const crypto = require("crypto");

const app = express();

// Simpan RAW body untuk verifikasi signature (harus body mentah, bukan hasil parse).
app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  })
);

// --- Konfigurasi dari Environment Variables (set di Railway) ---
const BAGIBAGI_TOKEN = process.env.BAGIBAGI_TOKEN || "";   // Webhook Token BagiBagi
const ROBLOX_SECRET = process.env.ROBLOX_SECRET || "";     // secret buat Roblox polling
const PORT = process.env.PORT || 3000;

// --- Antrian donasi yang belum diproses Roblox ---
// (in-memory; kalau server restart antrian kosong. Cukup untuk kasus ini.)
const donationQueue = [];
const seenTransactionIds = new Set();  // anti-duplikat
const MAX_SEEN = 500;

// Validasi signature HMAC-SHA256 dari BagiBagi.
function isValidSignature(rawBody, signature) {
  if (!BAGIBAGI_TOKEN || !signature) return false;
  try {
    const generated = crypto
      .createHmac("sha256", BAGIBAGI_TOKEN)
      .update(rawBody)
      .digest("hex");
    const a = Buffer.from(signature, "hex");
    const b = Buffer.from(generated, "hex");
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
}

// ============================================================
//  WEBHOOK dari BagiBagi
// ============================================================
app.post("/bagibagi", (req, res) => {
  const signature = req.headers["x-bagibagi-signature"];

  // 1. Validasi signature (anti transaksi palsu). Kalau token di-set.
  if (BAGIBAGI_TOKEN) {
    if (!isValidSignature(req.rawBody, signature)) {
      console.warn("[BagiBagi] Signature TIDAK VALID - ditolak.");
      return res.status(401).json({ ok: false, error: "invalid signature" });
    }
  }

  const body = req.body || {};
  const txId = String(body.transaction_id || "");
  const name = String(body.name || "").trim();       // username Roblox donatur
  const amount = Number(body.amount) || 0;           // rupiah
  const message = String(body.message || "");

  // 2. Validasi dasar
  if (!txId || amount <= 0) {
    return res.status(400).json({ ok: false, error: "invalid payload" });
  }

  // 3. Anti-duplikat (BagiBagi bisa retry)
  if (seenTransactionIds.has(txId)) {
    return res.json({ ok: true, duplicate: true });
  }
  seenTransactionIds.add(txId);
  if (seenTransactionIds.size > MAX_SEEN) {
    // buang yang paling lama biar set gak membengkak
    const first = seenTransactionIds.values().next().value;
    seenTransactionIds.delete(first);
  }

  // 4. Masukkan ke antrian buat diambil Roblox
  donationQueue.push({
    transaction_id: txId,
    username: name,
    amount: amount,
    message: message,
    created_at: body.created_at || new Date().toISOString(),
  });

  console.log(`[BagiBagi] Donasi masuk: ${name} - Rp${amount}`);
  return res.json({ ok: true });
});

// ============================================================
//  POLLING dari Roblox
//  Roblox GET /pull?key=SECRET -> ambil SEMUA donasi di antrian & kosongkan.
// ============================================================
app.get("/pull", (req, res) => {
  const key = req.query.key || req.headers["x-roblox-secret"];
  if (!ROBLOX_SECRET || key !== ROBLOX_SECRET) {
    return res.status(401).json({ ok: false, error: "unauthorized" });
  }
  // Ambil semua & kosongkan antrian (Roblox yang jamin proses sekali via txId juga)
  const batch = donationQueue.splice(0, donationQueue.length);
  return res.json({ ok: true, donations: batch });
});

// Endpoint tes manual (buat nyoba tanpa BagiBagi). Butuh ROBLOX_SECRET juga.
app.post("/test-donate", (req, res) => {
  const key = req.query.key || req.headers["x-roblox-secret"];
  if (!ROBLOX_SECRET || key !== ROBLOX_SECRET) {
    return res.status(401).json({ ok: false, error: "unauthorized" });
  }
  const b = req.body || {};
  donationQueue.push({
    transaction_id: "test-" + Date.now(),
    username: String(b.username || "TestUser"),
    amount: Number(b.amount) || 100000,
    message: String(b.message || "test donation"),
    created_at: new Date().toISOString(),
  });
  return res.json({ ok: true });
});

// Healthcheck
app.get("/", (req, res) => {
  res.json({ ok: true, service: "bagibagi-roblox-bridge", queued: donationQueue.length });
});

app.listen(PORT, () => {
  console.log(`BagiBagi bridge jalan di port ${PORT}`);
  if (!BAGIBAGI_TOKEN) console.warn("!! BAGIBAGI_TOKEN belum di-set - signature TIDAK divalidasi (bahaya untuk produksi).");
  if (!ROBLOX_SECRET) console.warn("!! ROBLOX_SECRET belum di-set - endpoint /pull TIDAK aman.");
});
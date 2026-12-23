const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const SIGNING_SECRET = process.env.SIGNING_SECRET;

if (!ADMIN_SECRET || !SIGNING_SECRET) {
  console.error("Set ADMIN_SECRET and SIGNING_SECRET in the hosting environment.");
  process.exit(1);
}

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function sign(payload) {
  const data = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac("sha256", SIGNING_SECRET).update(data).digest("base64url");
  return `${data}.${sig}`;
}
function verify(token) {
  if (typeof token !== "string" || token.length > 1000) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const expected = crypto.createHmac("sha256", SIGNING_SECRET).update(parts[0]).digest("base64url");
  if (!safeEqual(parts[1], expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return payload.iss === "XII-SCRIPT" && Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now()/1000);
  } catch { return false; }
}

const attempts = new Map();
function rateLimit(req, res, next) {
  const ip = req.ip || "unknown";
  const now = Date.now();
  const record = attempts.get(ip) || { count: 0, start: now };
  if (now - record.start > 60_000) { record.count = 0; record.start = now; }
  record.count++;
  attempts.set(ip, record);
  if (record.count > 20) return res.status(429).json({ error: "Terlalu banyak cubaan. Cuba semula selepas seminit." });
  next();
}
app.use("/api", rateLimit);

app.post("/api/admin/create-key", (req, res) => {
  const { secret } = req.body || {};
  if (!safeEqual(secret || "", ADMIN_SECRET)) return res.status(401).json({ error: "Admin Secret salah." });
  const now = Math.floor(Date.now()/1000);
  const key = sign({ iss: "XII-SCRIPT", iat: now, exp: now + 30*60, nonce: crypto.randomBytes(12).toString("hex") });
  res.json({ key, expiresIn: 1800 });
});

app.post("/api/verify", (req, res) => {
  const { key } = req.body || {};
  res.json({ valid: verify(key) });
});

app.get("/api/health", (_req, res) => res.json({ ok: true, version: "V0.1" }));

app.listen(PORT, () => console.log(`XII SCRIPT server running on ${PORT}`));

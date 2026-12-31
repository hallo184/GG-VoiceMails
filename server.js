const express = require("express");
const path = require("path");
const crypto = require("crypto");
const multer = require("multer");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || "";
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const BUCKET = "gg-voicemails";

app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024 } });

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}
function makeToken(email) {
  const payload = Buffer.from(JSON.stringify({ email, exp: Date.now() + 8 * 60 * 60 * 1000 })).toString("base64url");
  return payload + "." + sign(payload);
}
function validToken(token) {
  if (!token || !SESSION_SECRET) return false;
  const parts = token.split(".");
  if (parts.length !== 2 || !safeEqual(sign(parts[0]), parts[1])) return false;
  try {
    const data = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return data.email === ADMIN_EMAIL && Number(data.exp) > Date.now();
  } catch { return false; }
}
function adminOnly(req, res, next) {
  const token = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith("gg_admin="))?.slice(9);
  if (!validToken(token)) return res.status(401).json({ error: "Please sign in to the admin area." });
  next();
}
function configured() { return Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY); }
async function sb(pathname, options = {}) {
  if (!configured()) throw new Error("Cloud storage is not configured yet. Add the Supabase server key in Render.");
  const response = await fetch(SUPABASE_URL + pathname, {
    ...options,
    headers: {
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      Authorization: "Bearer " + SUPABASE_SERVICE_ROLE_KEY,
      ...(options.body && !((typeof FormData !== "undefined") && options.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {})
    }
  });
  const raw = await response.text();
  let data; try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) throw new Error(data?.message || data?.error || data?.hint || "Cloud storage request failed.");
  return data;
}
function cleanTitle(value) { return String(value || "").trim().slice(0, 100); }

app.post("/api/admin/login", (req, res) => {
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD || !SESSION_SECRET) return res.status(503).json({ error: "Admin login is not configured yet. Add the administrator settings in Render." });
  const { email, password } = req.body || {};
  if (!safeEqual(email, ADMIN_EMAIL) || !safeEqual(password, ADMIN_PASSWORD)) return res.status(401).json({ error: "That email or password is incorrect." });
  res.cookie("gg_admin", makeToken(ADMIN_EMAIL), { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 8 * 60 * 60 * 1000 });
  res.json({ ok: true });
});
app.post("/api/admin/logout", (_req, res) => {
  res.clearCookie("gg_admin", { httpOnly: true, secure: true, sameSite: "strict", path: "/" });
  res.json({ ok: true });
});
app.get("/api/admin/session", adminOnly, (_req, res) => res.json({ ok: true }));
app.get("/api/admin/voicemails", adminOnly, async (_req, res) => {
  try { res.json(await sb("/rest/v1/voicemails?select=*&order=created_at.desc")); }
  catch (e) { res.status(503).json({ error: e.message }); }
});
app.post("/api/admin/voicemails", adminOnly, upload.single("audio"), async (req, res) => {
  let storagePath;
  try {
    const title = cleanTitle(req.body.title);
    if (!title) return res.status(400).json({ error: "Please add a title." });
    if (!req.file) return res.status(400).json({ error: "Choose an M4A recording first." });
    if (!/\.m4a$/i.test(req.file.originalname)) return res.status(400).json({ error: "Please upload an .m4a file." });
    if (req.file.buffer.length < 12 || req.file.buffer.toString("ascii", 4, 8) !== "ftyp") return res.status(400).json({ error: "This file does not look like a valid M4A audio recording." });
    storagePath = crypto.randomUUID() + ".m4a";
    const contentType = req.file.mimetype === "audio/mp4" ? "audio/mp4" : "audio/x-m4a";
    await sb("/storage/v1/object/" + BUCKET + "/" + storagePath, {
      method: "POST",
      headers: { "Content-Type": contentType, "x-upsert": "false" },
      body: req.file.buffer
    });
    const rows = await sb("/rest/v1/voicemails", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify([{
        title, recorded_at: req.body.recorded_at || null,
        description: String(req.body.description || "").slice(0, 500),
        storage_path: storagePath, published: req.body.published === "true"
      }])
    });
    res.status(201).json(rows[0]);
  } catch (e) {
    if (storagePath) { try { await sb("/storage/v1/object/" + BUCKET, { method: "DELETE", body: JSON.stringify({ prefixes: [storagePath] }) }); } catch {} }
    res.status(500).json({ error: e.message });
  }
});
app.patch("/api/admin/voicemails/:id", adminOnly, async (req, res) => {
  try {
    const changes = {};
    if (req.body.title !== undefined) changes.title = cleanTitle(req.body.title);
    if (req.body.description !== undefined) changes.description = String(req.body.description).slice(0, 500);
    if (req.body.recorded_at !== undefined) changes.recorded_at = req.body.recorded_at || null;
    if (req.body.published !== undefined) changes.published = Boolean(req.body.published);
    const rows = await sb("/rest/v1/voicemails?id=eq." + encodeURIComponent(req.params.id) + "&select=*", {
      method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify(changes)
    });
    if (!rows.length) return res.status(404).json({ error: "Recording not found." });
    res.json(rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.delete("/api/admin/voicemails/:id", adminOnly, async (req, res) => {
  try {
    const rows = await sb("/rest/v1/voicemails?id=eq." + encodeURIComponent(req.params.id) + "&select=storage_path", { method: "GET" });
    if (!rows.length) return res.status(404).json({ error: "Recording not found." });
    await sb("/rest/v1/voicemails?id=eq." + encodeURIComponent(req.params.id), { method: "DELETE" });
    await sb("/storage/v1/object/" + BUCKET, { method: "DELETE", body: JSON.stringify({ prefixes: [rows[0].storage_path] }) });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get("/api/voicemails", async (_req, res) => {\n  res.set("Access-Control-Allow-Origin", "*");
  try {
    const rows = await sb("/rest/v1/voicemails?select=id,title,recorded_at,description,storage_path&published=eq.true&order=recorded_at.desc.nullslast,created_at.desc");
    const recordings = await Promise.all(rows.map(async row => {
      const signed = await sb("/storage/v1/object/sign/" + BUCKET + "/" + encodeURIComponent(row.storage_path), { method: "POST", body: JSON.stringify({ expiresIn: 3600 }) });
      return { id: row.id, title: row.title, recorded_at: row.recorded_at, description: row.description, audio_url: SUPABASE_URL + "/storage/v1" + signed.signedURL };
    }));
    res.set("Cache-Control", "no-store").json(recordings);
  } catch (e) { res.status(503).json({ error: e.message }); }
});
app.get("/healthz", (_req, res) => res.json({ ok: true }));
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, "0.0.0.0", () => console.log(`GG Voicemails listening on ${PORT}`));

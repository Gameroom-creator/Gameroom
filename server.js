require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const isProd = process.env.NODE_ENV === "production";
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "gameroom.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  game TEXT NOT NULL,
  player_tag TEXT DEFAULT '',
  rank_label TEXT DEFAULT '',
  play_style TEXT DEFAULT 'Santai',
  region TEXT DEFAULT '',
  bio TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS rooms (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  game TEXT NOT NULL,
  description TEXT DEFAULT '',
  region TEXT DEFAULT '',
  rank_label TEXT DEFAULT '',
  max_players INTEGER NOT NULL DEFAULT 5,
  creator_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS room_members (
  room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at TEXT DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(room_id, user_id)
);
CREATE TABLE IF NOT EXISTS venues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  area TEXT NOT NULL,
  description TEXT DEFAULT '',
  type TEXT DEFAULT 'Gaming cafe',
  created_by INTEGER REFERENCES users(id),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reporter_id INTEGER NOT NULL REFERENCES users(id),
  target_type TEXT NOT NULL,
  target_id INTEGER NOT NULL,
  reason TEXT NOT NULL,
  details TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const games = [
  "Mobile Legends", "Free Fire", "PUBG Mobile", "Valorant",
  "Roblox", "Minecraft", "Honor of Kings"
];

// Sample venues are clearly marked as examples, not verified listings.
const venueCount = db.prepare("SELECT COUNT(*) AS n FROM venues").get().n;
if (venueCount === 0) {
  const addVenue = db.prepare("INSERT INTO venues (name, area, description, type) VALUES (?, ?, ?, ?)");
  addVenue.run("Contoh Gaming Cafe", "Pati Kota (contoh)", "Listing contoh — konfirmasi alamat dan jam buka sebelum berkunjung.", "Gaming cafe");
  addVenue.run("Contoh Rental PC", "Juwana (contoh)", "Listing contoh — belum diverifikasi.", "Rental PC");
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    scriptSrc: ["'self'"],
    imgSrc: ["'self'", "data:"],
    connectSrc: ["'self'"]
  }
}}));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.db", dir: dataDir }),
  secret: process.env.SESSION_SECRET || "dev-only-change-this-secret-before-deploying",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));
app.use("/api/", rateLimit({ windowMs: 15 * 60 * 1000, limit: 180, standardHeaders: true, legacyHeaders: false }));

const publicUser = (u) => ({
  id: u.id, username: u.username, game: u.game, playerTag: u.player_tag,
  rank: u.rank_label, playStyle: u.play_style, region: u.region, bio: u.bio
});
const requireAuth = (req, res, next) => req.session.userId
  ? next() : res.status(401).json({ error: "Silakan masuk terlebih dahulu." });
const clean = (v, max = 120) => String(v ?? "").trim().slice(0, max);
const validGame = (g) => games.includes(g);

app.get("/api/config", (req, res) => res.json({ games }));
app.get("/api/me", (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
  res.json({ user: user ? publicUser(user) : null });
});

app.post("/api/register", async (req, res) => {
  const username = clean(req.body.username, 20);
  const password = String(req.body.password || "");
  const game = clean(req.body.game, 40);
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
    return res.status(400).json({ error: "Username harus 3–20 karakter (huruf, angka, underscore)." });
  if (password.length < 10 || password.length > 72)
    return res.status(400).json({ error: "Kata sandi harus 10–72 karakter." });
  if (!validGame(game)) return res.status(400).json({ error: "Game tidak valid." });
  const passwordHash = await new Promise((resolve, reject) =>
    crypto.scrypt(password, process.env.PASSWORD_SALT || "gameroom-v1", 64, (err, key) =>
      err ? reject(err) : resolve(key.toString("hex"))
    )
  );
  try {
    const info = db.prepare("INSERT INTO users (username, password_hash, game) VALUES (?, ?, ?)")
      .run(username, passwordHash, game);
    req.session.userId = info.lastInsertRowid;
    res.status(201).json({ user: publicUser(db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid)) });
  } catch {
    res.status(409).json({ error: "Username sudah digunakan." });
  }
});

app.post("/api/login", async (req, res) => {
  const username = clean(req.body.username, 20);
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username);
  if (!user) return res.status(401).json({ error: "Username atau kata sandi salah." });
  const candidate = await new Promise((resolve, reject) =>
    crypto.scrypt(password, process.env.PASSWORD_SALT || "gameroom-v1", 64, (err, key) =>
      err ? reject(err) : resolve(key.toString("hex"))
    )
  );
  const a = Buffer.from(candidate, "hex"), b = Buffer.from(user.password_hash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
    return res.status(401).json({ error: "Username atau kata sandi salah." });
  req.session.userId = user.id;
  res.json({ user: publicUser(user) });
});
app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.put("/api/profile", requireAuth, (req, res) => {
  const fields = {
    player_tag: clean(req.body.playerTag, 32),
    rank_label: clean(req.body.rank, 40),
    play_style: clean(req.body.playStyle, 30) || "Santai",
    region: clean(req.body.region, 50),
    bio: clean(req.body.bio, 180)
  };
  db.prepare(`UPDATE users SET player_tag=@player_tag, rank_label=@rank_label,
    play_style=@play_style, region=@region, bio=@bio WHERE id=@id`).run({ ...fields, id: req.session.userId });
  res.json({ user: publicUser(db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId)) });
});

app.get("/api/players", (req, res) => {
  const game = clean(req.query.game, 40);
  const region = clean(req.query.region, 50);
  let sql = "SELECT * FROM users WHERE 1=1";
  const params = [];
  if (validGame(game)) { sql += " AND game=?"; params.push(game); }
  if (region) { sql += " AND region LIKE ?"; params.push(`%${region}%`); }
  sql += " ORDER BY created_at DESC LIMIT 60";
  res.json({ players: db.prepare(sql).all(...params).map(publicUser) });
});

app.get("/api/rooms", (req, res) => {
  const rooms = db.prepare(`
    SELECT r.*, u.username AS creator,
      (SELECT COUNT(*) FROM room_members m WHERE m.room_id=r.id) AS member_count,
      EXISTS(SELECT 1 FROM room_members m WHERE m.room_id=r.id AND m.user_id=?) AS joined
    FROM rooms r JOIN users u ON u.id=r.creator_id
    ORDER BY r.created_at DESC LIMIT 60
  `).all(req.session.userId || 0);
  res.json({ rooms });
});
app.post("/api/rooms", requireAuth, (req, res) => {
  const title = clean(req.body.title, 70), game = clean(req.body.game, 40);
  const description = clean(req.body.description, 180);
  const region = clean(req.body.region, 50), rank = clean(req.body.rank, 40);
  const maxPlayers = Math.max(2, Math.min(10, Number(req.body.maxPlayers) || 5));
  if (title.length < 4 || !validGame(game))
    return res.status(400).json({ error: "Judul minimal 4 karakter dan pilih game yang tersedia." });
  const result = db.prepare(`INSERT INTO rooms (title, game, description, region, rank_label, max_players, creator_id)
    VALUES (?, ?, ?, ?, ?, ?, ?)`).run(title, game, description, region, rank, maxPlayers, req.session.userId);
  db.prepare("INSERT INTO room_members (room_id, user_id) VALUES (?, ?)").run(result.lastInsertRowid, req.session.userId);
  res.status(201).json({ ok: true, id: result.lastInsertRowid });
});
app.post("/api/rooms/:id/join", requireAuth, (req, res) => {
  const room = db.prepare("SELECT * FROM rooms WHERE id=?").get(Number(req.params.id));
  if (!room) return res.status(404).json({ error: "Room tidak ditemukan." });
  const count = db.prepare("SELECT COUNT(*) AS n FROM room_members WHERE room_id=?").get(room.id).n;
  const already = db.prepare("SELECT 1 FROM room_members WHERE room_id=? AND user_id=?").get(room.id, req.session.userId);
  if (!already && count >= room.max_players) return res.status(409).json({ error: "Room sudah penuh." });
  db.prepare("INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (?, ?)").run(room.id, req.session.userId);
  res.json({ ok: true });
});

app.get("/api/venues", (req, res) => {
  res.json({ venues: db.prepare("SELECT id,name,area,description,type FROM venues ORDER BY id DESC LIMIT 60").all() });
});
app.post("/api/venues", requireAuth, (req, res) => {
  const name = clean(req.body.name, 80), area = clean(req.body.area, 80);
  const description = clean(req.body.description, 180), type = clean(req.body.type, 30) || "Gaming cafe";
  if (name.length < 3 || area.length < 3) return res.status(400).json({ error: "Nama dan area wajib diisi." });
  const info = db.prepare("INSERT INTO venues (name,area,description,type,created_by) VALUES (?,?,?,?,?)")
    .run(name, area, description, type, req.session.userId);
  res.status(201).json({ id: info.lastInsertRowid });
});

app.post("/api/reports", requireAuth, (req, res) => {
  const targetType = clean(req.body.targetType, 20);
  const targetId = Number(req.body.targetId);
  const reason = clean(req.body.reason, 60), details = clean(req.body.details, 250);
  if (!["player", "room", "venue"].includes(targetType) || !targetId || !reason)
    return res.status(400).json({ error: "Laporan tidak valid." });
  db.prepare("INSERT INTO reports (reporter_id,target_type,target_id,reason,details) VALUES (?,?,?,?,?)")
    .run(req.session.userId, targetType, targetId, reason, details);
  res.status(201).json({ ok: true, message: "Laporan diterima untuk ditinjau moderator." });
});

app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, () => console.log(`GAMEROOM running at http://localhost:${PORT}`));

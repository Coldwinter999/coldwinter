import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

app.use(express.json({ limit: "1mb" }));
app.use(express.static(__dirname, { maxAge: "1h" }));

const URI = process.env.MONGODB_URI;
const PORT = process.env.PORT || 3000;
const ADMIN_PIN = process.env.ADMIN_PIN || "";

if (!URI) {
  console.error("FATAL: Missing MONGODB_URI environment variable.");
  process.exit(1);
}

const client = new MongoClient(URI, {
  maxPoolSize: 5,
  minPoolSize: 1,
  serverSelectionTimeoutMS: 5000,
});

let tracksCol, usersCol, sessionsCol;

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(":");
  const hashBuffer = crypto.scryptSync(password, salt, 64);
  const keyBuffer = Buffer.from(key, "hex");
  return crypto.timingSafeEqual(hashBuffer, keyBuffer);
}

function requireAdmin(req, res, next) {
  if (!ADMIN_PIN) return next();
  if (req.headers["x-admin-pin"] !== ADMIN_PIN) {
    return res.status(401).json({ error: "Invalid Admin PIN" });
  }
  next();
}

async function getUserFromReq(req) {
  const token = req.headers["x-session-token"];
  if (!token) return null;
  const session = await sessionsCol.findOne({ token });
  if (!session) return null;
  return usersCol.findOne({ _id: session.userId });
}

async function requireUser(req, res, next) {
  const user = await getUserFromReq(req);
  if (!user) return res.status(401).json({ error: "Sign in required" });
  req.user = user;
  next();
}

async function init() {
  await client.connect();
  const db = client.db("juice_tracker");
  tracksCol = db.collection("tracks");
  usersCol = db.collection("users");
  sessionsCol = db.collection("sessions");

  await usersCol.createIndex({ usernameLower: 1 }, { unique: true });
  await sessionsCol.createIndex({ token: 1 }, { unique: true });
  await tracksCol.createIndex({ era: 1, status: 1 });

  const count = await tracksCol.estimatedDocumentCount();
  if (count === 0) {
    await tracksCol.insertMany([
      { title: "Wrong Side Of The Bed (feat. Juice WRLD)", alias: "N/A", era: "WOD", producers: "Wheezy", year: 2018, dateAdded: "Dec 2, 2026", status: "Leaked", notes: "Collaborative track recorded during WRLD On Drugs sessions." },
      { title: "Rental", alias: "Cha-Ching", era: "JW3", producers: "Seezyn", year: 2019, dateAdded: "Oct 12, 2026", status: "Leaked", notes: "Samples anime soundtrack; recorded during JW3 sessions." },
      { title: "Lucid Dreams", alias: "Forget Me", era: "GB&GR", producers: "Nick Mira", year: 2017, dateAdded: "May 4, 2018", status: "Released", notes: "Breakout single sampling Sting's 'Shape of My Heart'." },
      { title: "Call Me Whenever", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2018, dateAdded: "Aug 19, 2026", status: "Snippet", notes: "Well-known 2018 studio snippet." },
      { title: "Never Switch", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2018, dateAdded: "Sep 10, 2026", status: "Snippet", notes: "Unsurfaced 2018 snippet." }
    ]);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault running on port ${PORT}`);
  });
}

// --- Auth Routes ---
app.post("/api/auth/signup", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");
    if (username.length < 2 || username.length > 24) {
      return res.status(400).json({ error: "Username must be 2–24 characters." });
    }
    if (password.length < 4) {
      return res.status(400).json({ error: "Password must be at least 4 characters." });
    }

    const usernameLower = username.toLowerCase();
    const existing = await usersCol.findOne({ usernameLower });
    if (existing) {
      return res.status(409).json({ error: "Username already taken." });
    }

    const userDoc = {
      username,
      usernameLower,
      passwordHash: hashPassword(password),
      grails: [],
      createdAt: new Date(),
    };
    const { insertedId } = await usersCol.insertOne(userDoc);

    const token = crypto.randomBytes(24).toString("hex");
    await sessionsCol.insertOne({ token, userId: insertedId, createdAt: new Date() });

    res.status(201).json({
      token,
      user: { username: userDoc.username, grails: [] },
    });
  } catch (err) {
    res.status(500).json({ error: "Sign up failed" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const usernameLower = String(req.body.username || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const user = await usersCol.findOne({ usernameLower });

    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: "Invalid username or password." });
    }

    const token = crypto.randomBytes(24).toString("hex");
    await sessionsCol.insertOne({ token, userId: user._id, createdAt: new Date() });

    res.json({
      token,
      user: { username: user.username, grails: user.grails || [] },
    });
  } catch (err) {
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/auth/me", async (req, res) => {
  const user = await getUserFromReq(req);
  if (!user) return res.json({ user: null });
  res.json({ user: { username: user.username, grails: user.grails || [] } });
});

app.post("/api/auth/logout", async (req, res) => {
  const token = req.headers["x-session-token"];
  if (token) await sessionsCol.deleteOne({ token });
  res.json({ ok: true });
});

// Toggle a personal Grail (only allowed on unsurfaced tracks: Snippet or Unsurfaced)
app.post("/api/users/grails/:trackId", requireUser, async (req, res) => {
  try {
    const { trackId } = req.params;
    if (!ObjectId.isValid(trackId)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }

    const track = await tracksCol.findOne({ _id: new ObjectId(trackId) });
    if (!track) return res.status(404).json({ error: "Track not found" });

    const isUnsurfaced = track.status === "Snippet" || track.status === "Unsurfaced";
    const currentGrails = req.user.grails || [];
    const alreadySaved = currentGrails.includes(trackId);

    if (!alreadySaved && !isUnsurfaced) {
      return res.status(400).json({ error: "Only unsurfaced/snippet songs can be marked as grails." });
    }

    const nextGrails = alreadySaved
      ? currentGrails.filter((id) => id !== trackId)
      : [...currentGrails, trackId];

    await usersCol.updateOne({ _id: req.user._id }, { $set: { grails: nextGrails } });
    res.json({ grails: nextGrails });
  } catch (err) {
    res.status(500).json({ error: "Failed to update grails" });
  }
});

// --- Admin & Track Routes ---
app.post("/api/admin/verify", requireAdmin, (req, res) => {
  res.json({ ok: true });
});

app.get("/api/tracks", async (req, res) => {
  try {
    const { q = "", era = "ALL", status = "ALL" } = req.query;
    const filter = {};

    if (era !== "ALL") filter.era = era;
    if (status !== "ALL") filter.status = status;

    if (q.trim()) {
      const safe = q.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const rx = new RegExp(safe, "i");
      filter.$or = [{ title: rx }, { alias: rx }, { producers: rx }, { era: rx }];
    }

    const tracks = await tracksCol
      .find(filter)
      .sort({ _id: -1 })
      .limit(2000)
      .toArray();

    res.json(tracks);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch tracks" });
  }
});

app.post("/api/tracks", requireAdmin, async (req, res) => {
  try {
    const { title, alias = "N/A", era, producers, year, status, notes = "" } = req.body;
    if (!title || !era || !status) {
      return res.status(400).json({ error: "Title, era, and status are required." });
    }

    const now = new Date().toLocaleDateString("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
    });

    const doc = {
      title: String(title).trim(),
      alias: String(alias || "N/A").trim(),
      era: String(era).trim(),
      producers: String(producers || "Unknown").trim(),
      year: Number(year) || 2019,
      dateAdded: now,
      status: String(status).trim(),
      notes: String(notes).trim(),
    };

    const result = await tracksCol.insertOne(doc);
    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch (err) {
    res.status(500).json({ error: "Failed to add track" });
  }
});

app.put("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }

    const { title, alias, era, producers, year, status, notes } = req.body;
    const update = {};
    if (title !== undefined) update.title = String(title).trim();
    if (alias !== undefined) update.alias = String(alias || "N/A").trim();
    if (era !== undefined) update.era = String(era).trim();
    if (producers !== undefined) update.producers = String(producers || "Unknown").trim();
    if (year !== undefined) update.year = Number(year) || 2019;
    if (status !== undefined) update.status = String(status).trim();
    if (notes !== undefined) update.notes = String(notes).trim();

    await tracksCol.updateOne({ _id: new ObjectId(req.params.id) }, { $set: update });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: "Failed to update track" });
  }
});

app.delete("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }
    await tracksCol.deleteOne({ _id: new ObjectId(req.params.id) });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: "Failed to delete track" });
  }
});

async function shutdown() {
  await client.close();
  process.exit(0);
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

init().catch((err) => {
  console.error("Startup error:", err);
  process.exit(1);
});

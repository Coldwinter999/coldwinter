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

function sanitizeUser(u) {
  return {
    username: u.username,
    bio: u.bio || "",
    accent: u.accent || "#a78bfa",
    grails: u.grails || [],
    alerts: u.alerts || [],
  };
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
      {
        title: "Wrong Side Of The Bed",
        alias: "N/A",
        features: "Juice WRLD",
        era: "WOD",
        producers: "Wheezy",
        session: "WRLD On Drugs Sessions",
        recordedDate: "Jun 2018",
        year: 2018,
        dateAdded: "Dec 2, 2026",
        status: "Leaked",
        notes: "Collaborative track recorded during WRLD On Drugs sessions.",
      },
      {
        title: "Rental",
        alias: "Cha-Ching",
        features: "Solo",
        era: "JW3",
        producers: "Seezyn",
        session: "Paramount Recording Studios, LA",
        recordedDate: "Aug 2019",
        year: 2019,
        dateAdded: "Oct 12, 2026",
        status: "Leaked",
        notes: "Samples anime soundtrack; recorded during JW3 sessions.",
      },
      {
        title: "Lucid Dreams",
        alias: "Forget Me",
        features: "Solo",
        era: "GB&GR",
        producers: "Nick Mira",
        session: "Envios Studios, Chicago",
        recordedDate: "Jun 2017",
        year: 2017,
        dateAdded: "May 4, 2018",
        status: "Released",
        notes: "Breakout single sampling Sting's 'Shape of My Heart'.",
      },
      {
        title: "Call Me Whenever",
        alias: "N/A",
        features: "Solo",
        era: "GB&GR",
        producers: "Nick Mira",
        session: "2018 Studio Sessions",
        recordedDate: "Apr 2018",
        year: 2018,
        dateAdded: "Aug 19, 2026",
        status: "Snippet",
        notes: "Well-known 2018 studio snippet.",
      },
      {
        title: "Never Switch",
        alias: "N/A",
        features: "Solo",
        era: "GB&GR",
        producers: "Nick Mira",
        session: "2018 Studio Sessions",
        recordedDate: "May 2018",
        year: 2018,
        dateAdded: "Sep 10, 2026",
        status: "Snippet",
        notes: "Unsurfaced 2018 snippet.",
      },
    ]);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault running on port ${PORT}`);
  });
}

// --- Auth & Profile Routes ---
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
    if (await usersCol.findOne({ usernameLower })) {
      return res.status(409).json({ error: "Username already taken." });
    }

    const userDoc = {
      username,
      usernameLower,
      bio: "",
      accent: "#a78bfa",
      passwordHash: hashPassword(password),
      grails: [],
      alerts: [],
      createdAt: new Date(),
    };
    const { insertedId } = await usersCol.insertOne(userDoc);

    const token = crypto.randomBytes(24).toString("hex");
    await sessionsCol.insertOne({ token, userId: insertedId, createdAt: new Date() });

    res.status(201).json({ token, user: sanitizeUser(userDoc) });
  } catch {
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

    res.json({ token, user: sanitizeUser(user) });
  } catch {
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/auth/me", async (req, res) => {
  const user = await getUserFromReq(req);
  res.json({ user: user ? sanitizeUser(user) : null });
});

app.post("/api/auth/logout", async (req, res) => {
  const token = req.headers["x-session-token"];
  if (token) await sessionsCol.deleteOne({ token });
  res.json({ ok: true });
});

// Update Profile Settings
app.put("/api/users/profile", requireUser, async (req, res) => {
  try {
    const { username, bio, accent, newPassword } = req.body;
    const update = {};

    if (username !== undefined) {
      const cleanName = String(username).trim();
      if (cleanName.length < 2 || cleanName.length > 24) {
        return res.status(400).json({ error: "Username must be 2–24 characters." });
      }
      const lower = cleanName.toLowerCase();
      if (lower !== req.user.usernameLower) {
        const taken = await usersCol.findOne({ usernameLower: lower });
        if (taken) return res.status(409).json({ error: "Username already taken." });
        update.username = cleanName;
        update.usernameLower = lower;
      }
    }

    if (bio !== undefined) update.bio = String(bio).trim().slice(0, 120);
    if (accent !== undefined && /^#[0-9a-fA-F]{6}$/.test(accent)) update.accent = accent;
    if (newPassword && String(newPassword).length >= 4) {
      update.passwordHash = hashPassword(String(newPassword));
    }

    await usersCol.updateOne({ _id: req.user._id }, { $set: update });
    const updatedUser = await usersCol.findOne({ _id: req.user._id });
    res.json({ user: sanitizeUser(updatedUser) });
  } catch {
    res.status(500).json({ error: "Failed to update profile" });
  }
});

// Toggle Personal Grail (for unsurfaced tracks)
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
  } catch {
    res.status(500).json({ error: "Failed to update grails" });
  }
});

// Dismiss Grail Alerts
app.post("/api/users/alerts/clear", requireUser, async (req, res) => {
  try {
    await usersCol.updateOne({ _id: req.user._id }, { $set: { alerts: [] } });
    res.json({ alerts: [] });
  } catch {
    res.status(500).json({ error: "Failed to clear alerts" });
  }
});

// --- Track & Leaderboard Routes ---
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
      filter.$or = [
        { title: rx },
        { alias: rx },
        { features: rx },
        { producers: rx },
        { session: rx },
        { era: rx },
      ];
    }

    const [tracks, grailCounts] = await Promise.all([
      tracksCol.find(filter).sort({ _id: -1 }).limit(2000).toArray(),
      usersCol
        .aggregate([
          { $unwind: "$grails" },
          { $group: { _id: "$grails", count: { $sum: 1 } } },
        ])
        .toArray(),
    ]);

    const countMap = new Map(grailCounts.map((g) => [g._id, g.count]));
    const enriched = tracks.map((t) => ({
      ...t,
      grailCount: countMap.get(String(t._id)) || 0,
    }));

    res.json(enriched);
  } catch {
    res.status(500).json({ error: "Failed to fetch tracks" });
  }
});

app.post("/api/tracks", requireAdmin, async (req, res) => {
  try {
    const {
      title,
      alias = "N/A",
      features = "Solo",
      era,
      producers,
      session = "",
      recordedDate = "",
      year,
      status,
      notes = "",
    } = req.body;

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
      features: String(features || "Solo").trim(),
      era: String(era).trim(),
      producers: String(producers || "Unknown").trim(),
      session: String(session || "").trim(),
      recordedDate: String(recordedDate || "").trim(),
      year: Number(year) || 2019,
      dateAdded: now,
      status: String(status).trim(),
      notes: String(notes).trim(),
    };

    const result = await tracksCol.insertOne(doc);
    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch {
    res.status(500).json({ error: "Failed to add track" });
  }
});

app.put("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }

    const existing = await tracksCol.findOne({ _id: new ObjectId(req.params.id) });
    if (!existing) return res.status(404).json({ error: "Track not found" });

    const { title, alias, features, era, producers, session, recordedDate, year, status, notes } = req.body;
    const update = {};
    if (title !== undefined) update.title = String(title).trim();
    if (alias !== undefined) update.alias = String(alias || "N/A").trim();
    if (features !== undefined) update.features = String(features || "Solo").trim();
    if (era !== undefined) update.era = String(era).trim();
    if (producers !== undefined) update.producers = String(producers || "Unknown").trim();
    if (session !== undefined) update.session = String(session || "").trim();
    if (recordedDate !== undefined) update.recordedDate = String(recordedDate || "").trim();
    if (year !== undefined) update.year = Number(year) || 2019;
    if (status !== undefined) update.status = String(status).trim();
    if (notes !== undefined) update.notes = String(notes).trim();

    await tracksCol.updateOne({ _id: existing._id }, { $set: update });

    // Trigger Grail Alert if an unsurfaced song just became Leaked or Released
    const wasUnsurfaced = existing.status === "Snippet" || existing.status === "Unsurfaced";
    const nowSurfaced = update.status === "Leaked" || update.status === "Released";

    if (wasUnsurfaced && nowSurfaced) {
      const trackIdStr = String(existing._id);
      const alertObj = {
        trackId: trackIdStr,
        title: update.title || existing.title,
        newStatus: update.status,
        era: update.era || existing.era,
        date: new Date().toLocaleDateString("en-US", { month: "short", day: "numeric" }),
      };

      await usersCol.updateMany(
        { grails: trackIdStr },
        {
          $pull: { grails: trackIdStr },
          $push: { alerts: { $each: [alertObj], $slice: -20 } },
        }
      );
    }

    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Failed to update track" });
  }
});

app.delete("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }
    const idStr = req.params.id;
    await Promise.all([
      tracksCol.deleteOne({ _id: new ObjectId(idStr) }),
      usersCol.updateMany({ grails: idStr }, { $pull: { grails: idStr } }),
    ]);
    res.json({ ok: true });
  } catch {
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

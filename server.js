import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

app.disable("x-powered-by");
app.use(express.json({ limit: "512kb" }));
app.use(express.static(__dirname, { maxAge: "1h", etag: true }));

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
  maxIdleTimeMS: 30000,
  serverSelectionTimeoutMS: 5000,
  socketTimeoutMS: 20000,
});

let db, tracksCol, usersCol, sessionsCol, auditCol;

const VALID_ERAS = [
  "JUTE",
  "AFF",
  "HIH 999",
  "JW 999",
  "BDM",
  "ND </3",
  "GB&GR",
  "WOD",
  "DRFL",
  "OUT",
  "POST",
];

const VALID_STATUSES = ["Released", "Obtained", "Snippet", "Unsurfaced"];
const VALID_METHODS = ["None", "Official Drop", "Album Track", "SoundCloud", "Groupbuy", "Leak", "Snippet Preview"];
const VALID_QUALITIES = ["CDQ", "Studio Bounce", "Mastered", "LQ Snippet", "Remaster", "Stem Edit"];

// Hard-to-get achievement definitions + Admin badge
const ACHIEVEMENT_DEFS = [
  { id: "Newcomer", desc: "Joined winter's vault", target: 1, adminOnly: false },
  { id: "Admin", desc: "Vault Owner & Lead Administrator", target: 1, adminOnly: true },
  { id: "Archivist", desc: "Granted Editor or Verified Archivist status", target: 1, adminOnly: false },
  { id: "Grail Seeker", desc: "Starred 10+ unsurfaced tracks", target: 10, adminOnly: false },
  { id: "Vault Demon", desc: "Starred 35+ unsurfaced tracks", target: 35, adminOnly: false },
  { id: "999 Completionist", desc: "Starred 75+ unsurfaced tracks", target: 75, adminOnly: false },
  { id: "SoundCloud Historian", desc: "Starred 8+ early SoundCloud era grails (JUTE–ND </3)", target: 8, adminOnly: false },
  { id: "Outsiders Loyalist", desc: "Starred 12+ OUT (JW3) era grails", target: 12, adminOnly: false },
  { id: "Inner Circle", desc: "Reached 15+ followers or following", target: 15, adminOnly: false },
  { id: "Grail Witness", desc: "Witnessed 3+ starred Grails surface", target: 3, adminOnly: false },
];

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

function sanitizeUrl(raw) {
  const str = String(raw || "").trim();
  return /^https?:\/\//i.test(str) ? str : "";
}

function normalizeEra(raw) {
  const val = String(raw || "").trim();
  if (VALID_ERAS.includes(val)) return val;
  if (["LND", "FD", "TPNE", "Posthumous"].includes(val)) return "POST";
  if (val === "JW3") return "OUT";
  return "OUT";
}

function computeLevel(xp) {
  // Progressive curve: higher levels take more XP
  const level = Math.min(99, Math.floor(Math.sqrt(xp / 25)) + 1);
  const currentFloor = Math.pow(level - 1, 2) * 25;
  const nextFloor = Math.pow(level, 2) * 25;
  const currentLevelXp = xp - currentFloor;
  const neededForNext = Math.max(25, nextFloor - currentFloor);
  return { level, xp, currentLevelXp, nextLevelXp: neededForNext };
}

async function logAudit(actor, action, target, details = "") {
  try {
    await auditCol.insertOne({
      actor: actor || "winter (PIN)",
      action,
      target,
      details,
      createdAt: new Date(),
    });
  } catch {}
}

async function evaluateUserProgress(user) {
  const grailIds = (user.grails || [])
    .filter((id) => ObjectId.isValid(id))
    .map((id) => new ObjectId(id));

  const grailTracks = grailIds.length
    ? await tracksCol.find({ _id: { $in: grailIds } }).toArray()
    : [];

  const isOwner = user.usernameLower === "winter" || Boolean(user.isAdmin);
  const unlocked = new Set(user.unlockedBadges || ["Newcomer"]);
  unlocked.add("Newcomer");
  if (isOwner) unlocked.add("Admin");
  if (isOwner || user.isEditor || user.isVerified) unlocked.add("Archivist");

  const scEras = new Set(["JUTE", "AFF", "HIH 999", "JW 999", "BDM", "ND </3"]);
  const scCount = grailTracks.filter((t) => scEras.has(t.era)).length;
  const outCount = grailTracks.filter((t) => t.era === "OUT").length;
  const socialMax = Math.max((user.following || []).length, (user.followers || []).length);
  const witnessedCount = user.witnessedCount || 0;

  if (grailTracks.length >= 10) unlocked.add("Grail Seeker");
  if (grailTracks.length >= 35) unlocked.add("Vault Demon");
  if (grailTracks.length >= 75) unlocked.add("999 Completionist");
  if (scCount >= 8) unlocked.add("SoundCloud Historian");
  if (outCount >= 12) unlocked.add("Outsiders Loyalist");
  if (socialMax >= 15) unlocked.add("Inner Circle");
  if (witnessedCount >= 3) unlocked.add("Grail Witness");

  const progressMap = {
    Newcomer: 1,
    Admin: isOwner ? 1 : 0,
    Archivist: unlocked.has("Archivist") ? 1 : 0,
    "Grail Seeker": Math.min(10, grailTracks.length),
    "Vault Demon": Math.min(35, grailTracks.length),
    "999 Completionist": Math.min(75, grailTracks.length),
    "SoundCloud Historian": Math.min(8, scCount),
    "Outsiders Loyalist": Math.min(12, outCount),
    "Inner Circle": Math.min(15, socialMax),
    "Grail Witness": Math.min(3, witnessedCount),
  };

  const unlockedList = ACHIEVEMENT_DEFS.map((a) => a.id).filter((id) => unlocked.has(id));
  const equippedBadge = unlocked.has(user.badge)
    ? user.badge
    : isOwner
    ? "Admin"
    : unlockedList[unlockedList.length - 1] || "Newcomer";

  const xp =
    grailTracks.length * 15 +
    unlockedList.length * 60 +
    (user.followers || []).length * 25 +
    witnessedCount * 120 +
    (user.editsCount || 0) * 35;

  await usersCol.updateOne(
    { _id: user._id },
    {
      $set: {
        unlockedBadges: unlockedList,
        badge: equippedBadge,
        xp,
        isAdmin: isOwner,
      },
    }
  );

  return {
    ...user,
    isAdmin: isOwner,
    unlockedBadges: unlockedList,
    badge: equippedBadge,
    xp,
    progressMap,
  };
}

async function getUserFromReq(req) {
  const token = req.headers["x-session-token"];
  if (!token) return null;
  const session = await sessionsCol.findOne({ token });
  if (!session) return null;
  const user = await usersCol.findOne({ _id: session.userId });
  if (!user) return null;
  return evaluateUserProgress(user);
}

async function requireUser(req, res, next) {
  const user = await getUserFromReq(req);
  if (!user) return res.status(401).json({ error: "Sign in required" });
  req.user = user;
  next();
}

async function requireAdmin(req, res, next) {
  const user = await getUserFromReq(req);
  if (user && (user.isAdmin || user.usernameLower === "winter")) {
    req.user = user;
    return next();
  }
  if (ADMIN_PIN && req.headers["x-admin-pin"] === ADMIN_PIN) {
    return next();
  }
  return res.status(401).json({ error: "Owner / Admin access required" });
}

async function requireEditorOrAdmin(req, res, next) {
  const user = await getUserFromReq(req);
  if (user && (user.isAdmin || user.isEditor || user.usernameLower === "winter")) {
    req.user = user;
    req.isFullAdmin = Boolean(user.isAdmin || user.usernameLower === "winter");
    return next();
  }
  if (ADMIN_PIN && req.headers["x-admin-pin"] === ADMIN_PIN) {
    req.isFullAdmin = true;
    return next();
  }
  return res.status(401).json({ error: "Editor or Admin access required" });
}

function sanitizeUser(u) {
  return {
    username: u.username,
    bio: u.bio || "",
    badge: u.badge || "Newcomer",
    unlockedBadges: u.unlockedBadges || ["Newcomer"],
    progressMap: u.progressMap || {},
    accent: u.accent || "#a78bfa",
    theme: u.theme || "obsidian",
    favoriteEra: u.favoriteEra || "OUT",
    favoriteSongId: u.favoriteSongId || "",
    isPrivate: Boolean(u.isPrivate),
    isVerified: Boolean(u.isVerified),
    isEditor: Boolean(u.isEditor),
    isAdmin: Boolean(u.isAdmin || u.usernameLower === "winter"),
    grails: u.grails || [],
    following: u.following || [],
    followers: u.followers || [],
    alerts: u.alerts || [],
    levelInfo: computeLevel(u.xp || 0),
  };
}

// --- Health Check ---
app.get("/healthz", async (_req, res) => {
  try {
    await db.command({ ping: 1 });
    res.status(200).json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});

// --- Global Badge Rarity ---
app.get("/api/stats/badges", async (_req, res) => {
  try {
    const totalUsers = Math.max(1, await usersCol.countDocuments());
    const agg = await usersCol
      .aggregate([
        { $unwind: "$unlockedBadges" },
        { $group: { _id: "$unlockedBadges", count: { $sum: 1 } } },
      ])
      .toArray();

    const rarity = {};
    for (const def of ACHIEVEMENT_DEFS) {
      const found = agg.find((a) => a._id === def.id);
      const count = found ? found.count : 0;
      const rawPct = (count / totalUsers) * 100;
      rarity[def.id] = count === 0 ? 0 : rawPct < 1 ? Number(rawPct.toFixed(1)) : Math.round(rawPct);
    }
    res.json({ totalUsers, rarity });
  } catch {
    res.status(500).json({ error: "Failed to fetch badge stats" });
  }
});

// --- Auth & Account Routes ---
app.post("/api/auth/signup", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");
    if (!/^[a-zA-Z0-9_]{2,24}$/.test(username)) {
      return res.status(400).json({ error: "Username must be 2–24 letters, numbers, or underscores." });
    }
    if (password.length < 4) {
      return res.status(400).json({ error: "Password must be at least 4 characters." });
    }

    const usernameLower = username.toLowerCase();
    // Case-insensitive unique username check
    if (await usersCol.findOne({ usernameLower })) {
      return res.status(409).json({ error: "Username already taken (case-insensitive)." });
    }

    // Auto-follow "winter" on signup
    const initialFollowing = [];
    if (usernameLower !== "winter") {
      const winterDoc = await usersCol.findOne({ usernameLower: "winter" });
      if (winterDoc) {
        initialFollowing.push("winter");
        await usersCol.updateOne(
          { _id: winterDoc._id },
          { $addToSet: { followers: usernameLower } }
        );
      }
    }

    const isWinter = usernameLower === "winter";
    const userDoc = {
      username,
      usernameLower,
      bio: "",
      badge: isWinter ? "Admin" : "Newcomer",
      unlockedBadges: isWinter ? ["Newcomer", "Admin", "Archivist"] : ["Newcomer"],
      witnessedCount: 0,
      editsCount: 0,
      xp: isWinter ? 500 : 25,
      accent: "#a78bfa",
      theme: "obsidian",
      favoriteEra: "OUT",
      favoriteSongId: "",
      isPrivate: false,
      isVerified: isWinter,
      isEditor: isWinter,
      isAdmin: isWinter,
      passwordHash: hashPassword(password),
      grails: [],
      following: initialFollowing,
      followers: [],
      alerts: [],
      createdAt: new Date(),
    };

    const { insertedId } = await usersCol.insertOne(userDoc);
    const evaluated = await evaluateUserProgress({ ...userDoc, _id: insertedId });

    const token = crypto.randomBytes(24).toString("hex");
    await sessionsCol.insertOne({ token, userId: insertedId, createdAt: new Date() });

    await logAudit(username, "ACCOUNT_CREATED", `@${username}`, initialFollowing.length ? "Auto-followed @winter" : "");
    res.status(201).json({ token, user: sanitizeUser(evaluated) });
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

    const evaluated = await evaluateUserProgress(user);
    const token = crypto.randomBytes(24).toString("hex");
    await sessionsCol.insertOne({ token, userId: user._id, createdAt: new Date() });

    res.json({ token, user: sanitizeUser(evaluated) });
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

// --- Public Profiles, Username Search & Editor Directory ---
app.get("/api/users/search", async (req, res) => {
  try {
    const q = String(req.query.q || "").trim().toLowerCase();
    if (!q) return res.json([]);
    const safe = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const users = await usersCol
      .find({ usernameLower: new RegExp(safe, "i") })
      .project({ username: 1, badge: 1, accent: 1, isVerified: 1, isEditor: 1, isAdmin: 1, xp: 1 })
      .limit(12)
      .toArray();

    res.json(
      users.map((u) => ({
        username: u.username,
        badge: u.badge || "Newcomer",
        accent: u.accent || "#a78bfa",
        isVerified: Boolean(u.isVerified),
        isEditor: Boolean(u.isEditor),
        isAdmin: Boolean(u.isAdmin || u.username.toLowerCase() === "winter"),
        level: computeLevel(u.xp || 0).level,
      }))
    );
  } catch {
    res.status(500).json({ error: "User search failed" });
  }
});

app.get("/api/editors", async (_req, res) => {
  try {
    const staff = await usersCol
      .find({ $or: [{ isEditor: true }, { isAdmin: true }, { isVerified: true }, { usernameLower: "winter" }] })
      .project({ username: 1, bio: 1, badge: 1, accent: 1, isVerified: 1, isEditor: 1, isAdmin: 1, editsCount: 1, createdAt: 1, xp: 1 })
      .toArray();

    res.json(
      staff.map((u) => ({
        username: u.username,
        bio: u.bio || "Vault Curator & Archivist",
        badge: u.badge || "Archivist",
        accent: u.accent || "#a78bfa",
        isVerified: Boolean(u.isVerified),
        isEditor: Boolean(u.isEditor),
        isAdmin: Boolean(u.isAdmin || u.username.toLowerCase() === "winter"),
        editsCount: u.editsCount || 0,
        level: computeLevel(u.xp || 0).level,
        joined: u.createdAt
          ? new Date(u.createdAt).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
          : "2026",
      }))
    );
  } catch {
    res.status(500).json({ error: "Failed to load editor directory" });
  }
});

app.get("/api/users/public/:username", async (req, res) => {
  try {
    const viewer = await getUserFromReq(req);
    const usernameLower = String(req.params.username || "").trim().toLowerCase();
    const rawUser = await usersCol.findOne({ usernameLower });
    if (!rawUser) return res.status(404).json({ error: "User not found" });

    const user = await evaluateUserProgress(rawUser);
    const isSelf = viewer && String(viewer._id) === String(user._id);
    const hideGrails = Boolean(user.isPrivate && !isSelf);

    const grailIds = hideGrails
      ? []
      : (user.grails || []).filter((id) => ObjectId.isValid(id)).map((id) => new ObjectId(id));

    const grailTracks = grailIds.length
      ? await tracksCol.find({ _id: { $in: grailIds } }).toArray()
      : [];

    let favoriteSong = null;
    if (user.favoriteSongId && ObjectId.isValid(user.favoriteSongId)) {
      favoriteSong = await tracksCol.findOne({ _id: new ObjectId(user.favoriteSongId) });
    }

    const joinedStr = user.createdAt
      ? new Date(user.createdAt).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
      : "2026";

    res.json({
      profile: {
        username: user.username,
        bio: user.bio || "",
        badge: user.badge || "Newcomer",
        unlockedBadges: user.unlockedBadges || ["Newcomer"],
        accent: user.accent || "#a78bfa",
        theme: user.theme || "obsidian",
        favoriteEra: user.favoriteEra || "OUT",
        favoriteSong: favoriteSong ? { _id: favoriteSong._id, title: favoriteSong.title, era: favoriteSong.era } : null,
        isPrivate: Boolean(user.isPrivate),
        isVerified: Boolean(user.isVerified),
        isEditor: Boolean(user.isEditor),
        isAdmin: Boolean(user.isAdmin || user.usernameLower === "winter"),
        joined: joinedStr,
        grailCount: (user.grails || []).length,
        followersCount: (user.followers || []).length,
        followingCount: (user.following || []).length,
        isFollowing: Boolean(viewer && (viewer.following || []).includes(user.usernameLower)),
        isSelf: Boolean(isSelf),
        levelInfo: computeLevel(user.xp || 0),
        grails: grailTracks,
      },
    });
  } catch {
    res.status(500).json({ error: "Failed to load profile" });
  }
});

app.post("/api/users/follow/:username", requireUser, async (req, res) => {
  try {
    const targetLower = String(req.params.username || "").trim().toLowerCase();
    if (targetLower === req.user.usernameLower) {
      return res.status(400).json({ error: "You cannot follow yourself." });
    }

    const target = await usersCol.findOne({ usernameLower: targetLower });
    if (!target) return res.status(404).json({ error: "User not found" });

    const alreadyFollowing = (req.user.following || []).includes(targetLower);
    if (alreadyFollowing) {
      await Promise.all([
        usersCol.updateOne({ _id: req.user._id }, { $pull: { following: targetLower } }),
        usersCol.updateOne({ _id: target._id }, { $pull: { followers: req.user.usernameLower } }),
      ]);
    } else {
      await Promise.all([
        usersCol.updateOne({ _id: req.user._id }, { $addToSet: { following: targetLower } }),
        usersCol.updateOne({ _id: target._id }, { $addToSet: { followers: req.user.usernameLower } }),
      ]);
    }

    const updatedViewer = await evaluateUserProgress(await usersCol.findOne({ _id: req.user._id }));
    await evaluateUserProgress(await usersCol.findOne({ _id: target._id }));

    res.json({ following: !alreadyFollowing, user: sanitizeUser(updatedViewer) });
  } catch {
    res.status(500).json({ error: "Failed to update follow status" });
  }
});

app.put("/api/users/profile", requireUser, async (req, res) => {
  try {
    const { username, bio, badge, accent, theme, favoriteEra, favoriteSongId, isPrivate, newPassword } = req.body;
    const update = {};

    if (username !== undefined) {
      const cleanName = String(username).trim();
      if (!/^[a-zA-Z0-9_]{2,24}$/.test(cleanName)) {
        return res.status(400).json({ error: "Username must be 2–24 letters, numbers, or underscores." });
      }
      const lower = cleanName.toLowerCase();
      if (lower !== req.user.usernameLower) {
        if (await usersCol.findOne({ usernameLower: lower })) {
          return res.status(409).json({ error: "Username already taken (case-insensitive)." });
        }
        update.username = cleanName;
        update.usernameLower = lower;
      }
    }

    if (bio !== undefined) update.bio = String(bio).trim().slice(0, 120);
    if (badge !== undefined) {
      if (!(req.user.unlockedBadges || ["Newcomer"]).includes(badge)) {
        return res.status(403).json({ error: "Badge not unlocked yet." });
      }
      update.badge = badge;
    }
    if (accent !== undefined && /^#[0-9a-fA-F]{6}$/.test(accent)) update.accent = accent;
    if (theme !== undefined && ["obsidian", "violet", "emerald", "crimson", "midnight"].includes(theme)) {
      update.theme = theme;
    }
    if (favoriteEra !== undefined) update.favoriteEra = normalizeEra(favoriteEra);
    if (favoriteSongId !== undefined) update.favoriteSongId = String(favoriteSongId).trim();
    if (isPrivate !== undefined) update.isPrivate = Boolean(isPrivate);
    if (newPassword && String(newPassword).length >= 4) {
      update.passwordHash = hashPassword(String(newPassword));
    }

    await usersCol.updateOne({ _id: req.user._id }, { $set: update });
    const updatedUser = await evaluateUserProgress(await usersCol.findOne({ _id: req.user._id }));
    res.json({ user: sanitizeUser(updatedUser) });
  } catch {
    res.status(500).json({ error: "Failed to update profile" });
  }
});

app.post("/api/users/grails/:trackId", requireUser, async (req, res) => {
  try {
    const { trackId } = req.params;
    if (!ObjectId.isValid(trackId)) return res.status(400).json({ error: "Invalid track ID" });

    const track = await tracksCol.findOne({ _id: new ObjectId(trackId) });
    if (!track) return res.status(404).json({ error: "Track not found" });

    const isUnsurfaced = track.status === "Snippet" || track.status === "Unsurfaced";
    const currentGrails = req.user.grails || [];
    const alreadySaved = currentGrails.includes(trackId);

    if (!alreadySaved && !isUnsurfaced) {
      return res.status(400).json({ error: "Only Snippet or Unsurfaced tracks can be starred as Grails." });
    }

    const nextGrails = alreadySaved
      ? currentGrails.filter((id) => id !== trackId)
      : [...currentGrails, trackId];

    await usersCol.updateOne({ _id: req.user._id }, { $set: { grails: nextGrails } });
    const evaluated = await evaluateUserProgress({ ...req.user, grails: nextGrails });

    res.json({ user: sanitizeUser(evaluated) });
  } catch {
    res.status(500).json({ error: "Failed to update grails" });
  }
});

app.post("/api/users/alerts/clear", requireUser, async (req, res) => {
  try {
    await usersCol.updateOne({ _id: req.user._id }, { $set: { alerts: [] } });
    res.json({ alerts: [] });
  } catch {
    res.status(500).json({ error: "Failed to clear alerts" });
  }
});

// --- Mod / Admin Role Management & Audit Log ---
app.post("/api/admin/verify", requireAdmin, (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/admin/users/editor", requireAdmin, async (req, res) => {
  try {
    const usernameLower = String(req.body.username || "").trim().toLowerCase();
    const user = await usersCol.findOne({ usernameLower });
    if (!user) return res.status(404).json({ error: "User not found" });

    const nextEditor = !user.isEditor;
    await usersCol.updateOne({ _id: user._id }, { $set: { isEditor: nextEditor } });
    await evaluateUserProgress(await usersCol.findOne({ _id: user._id }));
    await logAudit(req.user?.username || "winter", nextEditor ? "GRANT_EDITOR" : "REVOKE_EDITOR", `@${user.username}`);

    res.json({ ok: true, username: user.username, isEditor: nextEditor });
  } catch {
    res.status(500).json({ error: "Failed to update editor role" });
  }
});

app.post("/api/admin/users/verify", requireAdmin, async (req, res) => {
  try {
    const usernameLower = String(req.body.username || "").trim().toLowerCase();
    const user = await usersCol.findOne({ usernameLower });
    if (!user) return res.status(404).json({ error: "User not found" });

    const nextVerified = !user.isVerified;
    await usersCol.updateOne({ _id: user._id }, { $set: { isVerified: nextVerified } });
    await evaluateUserProgress(await usersCol.findOne({ _id: user._id }));
    await logAudit(req.user?.username || "winter", nextVerified ? "GRANT_VERIFIED" : "REVOKE_VERIFIED", `@${user.username}`);

    res.json({ ok: true, username: user.username, isVerified: nextVerified });
  } catch {
    res.status(500).json({ error: "Failed to update verified status" });
  }
});

app.get("/api/audit", requireEditorOrAdmin, async (_req, res) => {
  try {
    const logs = await auditCol.find({}).sort({ createdAt: -1 }).limit(120).toArray();
    res.json(logs);
  } catch {
    res.status(500).json({ error: "Failed to load audit log" });
  }
});

// --- Track Routes ---
app.get("/api/tracks", async (_req, res) => {
  try {
    const [tracks, grailCounts] = await Promise.all([
      tracksCol.find({}).sort({ _id: -1 }).limit(2500).toArray(),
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
      era: normalizeEra(t.era),
      grailCount: countMap.get(String(t._id)) || 0,
    }));

    res.json(enriched);
  } catch {
    res.status(500).json({ error: "Failed to fetch tracks" });
  }
});

app.get("/api/tracks/:id", async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ error: "Invalid track ID" });
    const track = await tracksCol.findOne({ _id: new ObjectId(req.params.id) });
    if (!track) return res.status(404).json({ error: "Track not found" });

    const grailCount = await usersCol.countDocuments({ grails: String(track._id) });
    res.json({ ...track, era: normalizeEra(track.era), grailCount });
  } catch {
    res.status(500).json({ error: "Failed to fetch track" });
  }
});

function buildTrackDoc(b, actorUsername, isNew = true) {
  const era = normalizeEra(b.era);
  const status = VALID_STATUSES.includes(b.status) ? b.status : "Snippet";
  const leakMethod = VALID_METHODS.includes(b.leakMethod) ? b.leakMethod : "None";
  const mixQuality = VALID_QUALITIES.includes(b.mixQuality) ? b.mixQuality : "CDQ";

  const doc = {
    title: String(b.title || "").trim(),
    alias: String(b.alias || "").trim(),
    features: String(b.features || "Solo").trim(),
    era,
    status,
    producers: String(b.producers || "Unknown").trim(),
    engineer: String(b.engineer || "").trim(),
    session: String(b.session || "").trim(),
    location: String(b.location || "").trim(),
    recordedDate: String(b.recordedDate || "").trim(),
    firstPreviewed: String(b.firstPreviewed || "").trim(),
    surfacedDate: String(b.surfacedDate || "").trim(),
    leakMethod,
    mixQuality,
    versions: String(b.versions || "v1").trim(),
    ogFilename: String(b.ogFilename || "").trim(),
    bmiRegistered: Boolean(b.bmiRegistered === true || b.bmiRegistered === "true" || b.bmiRegistered === "on"),
    openVerse: Boolean(b.openVerse === true || b.openVerse === "true" || b.openVerse === "on"),
    certification: String(b.certification || "None").trim(),
    sampledSong: String(b.sampledSong || "").trim(),
    bpm: b.bpm ? Number(b.bpm) : null,
    musicalKey: String(b.musicalKey || "").trim(),
    duration: String(b.duration || "").trim(),
    year: Number(b.year) || 2019,
    coverArt: sanitizeUrl(b.coverArt),
    spotifyUrl: sanitizeUrl(b.spotifyUrl),
    appleMusicUrl: sanitizeUrl(b.appleMusicUrl),
    youtubeUrl: sanitizeUrl(b.youtubeUrl),
    instrumentalUrl: sanitizeUrl(b.instrumentalUrl),
    notes: String(b.notes || "").trim(),
    lastEditedBy: actorUsername,
    updatedAt: new Date(),
  };

  if (isNew) {
    doc.addedBy = actorUsername;
    doc.dateAdded = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
  }
  return doc;
}

app.post("/api/tracks", requireEditorOrAdmin, async (req, res) => {
  try {
    if (!String(req.body.title || "").trim()) {
      return res.status(400).json({ error: "Song title is required." });
    }
    const actor = req.user?.username || "winter";
    const doc = buildTrackDoc(req.body, actor, true);
    const result = await tracksCol.insertOne(doc);

    if (req.user) {
      await usersCol.updateOne({ _id: req.user._id }, { $inc: { editsCount: 1 } });
    }
    await logAudit(actor, "ADD_SONG", doc.title, `${doc.era} · ${doc.status}`);

    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch {
    res.status(500).json({ error: "Failed to add song" });
  }
});

app.put("/api/tracks/:id", requireEditorOrAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ error: "Invalid track ID" });
    const existing = await tracksCol.findOne({ _id: new ObjectId(req.params.id) });
    if (!existing) return res.status(404).json({ error: "Track not found" });

    const actor = req.user?.username || "winter";
    const update = buildTrackDoc(req.body, actor, false);

    await tracksCol.updateOne({ _id: existing._id }, { $set: update });

    if (req.user) {
      await usersCol.updateOne({ _id: req.user._id }, { $inc: { editsCount: 1 } });
    }
    await logAudit(actor, "EDIT_SONG", update.title, `${update.era} · ${update.status}`);

    // Trigger Grail alerts if unsurfaced -> Obtained/Released
    const wasUnsurfaced = existing.status === "Snippet" || existing.status === "Unsurfaced";
    const nowSurfaced = update.status === "Obtained" || update.status === "Released";
    if (wasUnsurfaced && nowSurfaced) {
      const trackIdStr = String(existing._id);
      const alertObj = {
        trackId: trackIdStr,
        title: update.title,
        newStatus: update.status,
        era: update.era,
        date: new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
      };

      await usersCol.updateMany(
        { grails: trackIdStr },
        {
          $pull: { grails: trackIdStr },
          $inc: { witnessedCount: 1 },
          $push: { alerts: { $each: [alertObj], $slice: -25 } },
        }
      );
    }

    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Failed to update song" });
  }
});

app.delete("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ error: "Invalid track ID" });
    const existing = await tracksCol.findOne({ _id: new ObjectId(req.params.id) });
    if (!existing) return res.status(404).json({ error: "Track not found" });

    const idStr = req.params.id;
    await Promise.all([
      tracksCol.deleteOne({ _id: existing._id }),
      usersCol.updateMany({ grails: idStr }, { $pull: { grails: idStr } }),
    ]);
    await logAudit(req.user?.username || "winter", "DELETE_SONG", existing.title, existing.era);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Failed to delete song" });
  }
});

// SPA routes
app.get(["/u/editor", "/u/editor/", "/u/:username", "/song/:id"], (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

async function start() {
  await client.connect();
  db = client.db("juice_tracker");
  tracksCol = db.collection("tracks");
  usersCol = db.collection("users");
  sessionsCol = db.collection("sessions");
  auditCol = db.collection("audit_logs");

  await Promise.all([
    usersCol.createIndex({ usernameLower: 1 }, { unique: true }),
    sessionsCol.createIndex({ token: 1 }, { unique: true }),
    sessionsCol.createIndex({ createdAt: 1 }, { expireAfterSeconds: 2592000 }),
    tracksCol.createIndex({ era: 1, status: 1 }),
    auditCol.createIndex({ createdAt: -1 }),
  ]);

  const count = await tracksCol.estimatedDocumentCount();
  if (count === 0) {
    await tracksCol.insertMany([
      {
        title: "Too Smooth",
        alias: "JuiceTheKidd",
        features: "Solo",
        era: "JUTE",
        status: "Released",
        producers: "Sid Roams",
        engineer: "JuiceTheKidd",
        session: "2015 SoundCloud Sessions",
        location: "Homewood, IL",
        recordedDate: "2015",
        firstPreviewed: "2015",
        surfacedDate: "2015",
        leakMethod: "SoundCloud",
        mixQuality: "Mastered",
        versions: "v1 (SoundCloud OG)",
        ogFilename: "TOO_SMOOTH.mp3",
        bmiRegistered: false,
        openVerse: false,
        certification: "None",
        sampledSong: "",
        bpm: 92,
        musicalKey: "C Minor",
        duration: "2:44",
        year: 2015,
        notes: "Early JuiceTheKidd SoundCloud release.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Jan 10, 2026",
      },
      {
        title: "Lucid Dreams",
        alias: "Forget Me",
        features: "Solo",
        era: "JW 999",
        status: "Released",
        producers: "Nick Mira",
        engineer: "Max Lord",
        session: "JuiceWRLD 9 9 9 EP",
        location: "Envios Studios, Chicago",
        recordedDate: "Jun 2017",
        firstPreviewed: "Jun 15, 2017",
        surfacedDate: "May 4, 2018",
        leakMethod: "Official Drop",
        mixQuality: "Mastered",
        versions: "v1 (999 EP), v2 (GB&GR Streaming)",
        ogFilename: "Lucid_Dreams_Master.wav",
        bmiRegistered: true,
        openVerse: false,
        certification: "Diamond",
        sampledSong: "Sting - Shape of My Heart (1993)",
        bpm: 84,
        musicalKey: "F# Minor",
        duration: "3:59",
        year: 2017,
        notes: "Originally released on JuiceWRLD 9 9 9 EP before re-releasing on GB&GR.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Jan 10, 2026",
      },
      {
        title: "All Girls Are The Same",
        alias: "999",
        features: "Solo",
        era: "ND </3",
        status: "Released",
        producers: "Nick Mira",
        engineer: "Max Lord",
        session: "NOTHING'S DIFFERENT </3",
        location: "Chicago, IL",
        recordedDate: "Dec 2017",
        firstPreviewed: "Dec 22, 2017",
        surfacedDate: "Feb 26, 2018",
        leakMethod: "SoundCloud",
        mixQuality: "Mastered",
        versions: "v1 (SoundCloud OG), v2 (GB&GR)",
        ogFilename: "AGATS_999.wav",
        bmiRegistered: true,
        openVerse: false,
        certification: "Multi-Platinum",
        sampledSong: "",
        bpm: 162,
        musicalKey: "C Major",
        duration: "2:45",
        year: 2017,
        notes: "Debuted on NOTHING'S DIFFERENT </3 EP.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Jan 10, 2026",
      },
      {
        title: "Call Me Whenever",
        alias: "N/A",
        features: "Solo",
        era: "GB&GR",
        status: "Snippet",
        producers: "Nick Mira",
        engineer: "Unknown",
        session: "GB&GR Studio Sessions",
        location: "Los Angeles, CA",
        recordedDate: "Apr 2018",
        firstPreviewed: "May 2, 2018",
        surfacedDate: "",
        leakMethod: "Snippet Preview",
        mixQuality: "LQ Snippet",
        versions: "v1 (IG Live Snippet)",
        ogFilename: "",
        bmiRegistered: false,
        openVerse: true,
        certification: "None",
        sampledSong: "",
        bpm: 130,
        musicalKey: "C# Minor",
        duration: "2:54",
        year: 2018,
        notes: "Iconic 2018 studio preview.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Feb 02, 2026",
      },
      {
        title: "Rental",
        alias: "Cha-Ching",
        features: "Solo",
        era: "OUT",
        status: "Obtained",
        producers: "Seezyn",
        engineer: "Max Lord",
        session: "Outsiders / JW3 Sessions",
        location: "Paramount Recording Studios, LA",
        recordedDate: "Aug 2019",
        firstPreviewed: "Aug 24, 2019",
        surfacedDate: "Sep 20, 2020",
        leakMethod: "Groupbuy",
        mixQuality: "CDQ",
        versions: "v1 (OG Mix), v2 (Studio Bounce)",
        ogFilename: "Rental_Seezyn_Master.wav",
        bmiRegistered: true,
        openVerse: false,
        certification: "None",
        sampledSong: "K Project OST",
        bpm: 138,
        musicalKey: "G Minor",
        duration: "3:45",
        year: 2019,
        notes: "Recorded during Outsiders (JW3) sessions.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Mar 14, 2026",
      },
      {
        title: "Never Switch",
        alias: "N/A",
        features: "Solo",
        era: "GB&GR",
        status: "Unsurfaced",
        producers: "Nick Mira",
        engineer: "Unknown",
        session: "2018 Studio Sessions",
        location: "Los Angeles, CA",
        recordedDate: "May 2018",
        firstPreviewed: "Jun 10, 2018",
        surfacedDate: "",
        leakMethod: "Snippet Preview",
        mixQuality: "LQ Snippet",
        versions: "v1 (Studio Preview)",
        ogFilename: "",
        bmiRegistered: false,
        openVerse: false,
        certification: "None",
        sampledSong: "",
        bpm: 142,
        musicalKey: "A Minor",
        duration: "3:12",
        year: 2018,
        notes: "Highly sought-after unsurfaced GB&GR track.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "Apr 19, 2026",
      },
      {
        title: "The Party Never Ends (Intro)",
        alias: "TPNE",
        features: "Solo",
        era: "POST",
        status: "Released",
        producers: "Benny Blanco, Cashmere Cat",
        engineer: "Max Lord",
        session: "Posthumous Compilation (LND / FD / TPNE)",
        location: "Los Angeles, CA",
        recordedDate: "2019",
        firstPreviewed: "Nov 2024",
        surfacedDate: "Nov 29, 2024",
        leakMethod: "Album Track",
        mixQuality: "Mastered",
        versions: "v1 (Album Release)",
        ogFilename: "",
        bmiRegistered: true,
        openVerse: false,
        certification: "None",
        sampledSong: "",
        bpm: 124,
        musicalKey: "D Minor",
        duration: "2:20",
        year: 2024,
        notes: "All posthumous releases (LND, FD, TPNE) are grouped under POST.",
        addedBy: "winter",
        lastEditedBy: "winter",
        dateAdded: "May 01, 2026",
      },
    ]);
  }

  const server = app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault listening on port ${PORT}`);
  });

  const shutdown = async (signal) => {
    console.log(`${signal} received: closing server and MongoDB pool...`);
    server.close(async () => {
      await client.close(false);
      process.exit(0);
    });
  };

  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
}

start().catch((err) => {
  console.error("Startup error:", err);
  process.exit(1);
});

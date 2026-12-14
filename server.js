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

const ACHIEVEMENT_DEFS = [
  { id: "Newcomer", desc: "Joined winter's vault", target: 1 },
  { id: "Supporter", desc: "Early vault member / supporter", target: 1 },
  { id: "First Grail", desc: "Starred 1+ unsurfaced track", target: 1 },
  { id: "Grail Hunter", desc: "Starred 5+ unsurfaced tracks", target: 5 },
  { id: "Vault Archivist", desc: "Starred 15+ unsurfaced tracks", target: 15 },
  { id: "JW3 Collector", desc: "Starred 3+ JW3 era grails", target: 3 },
  { id: "GB&GR Loyalist", desc: "Starred 3+ GB&GR era grails", target: 3 },
  { id: "Social Butterfly", desc: "Follow 3+ collectors or gain 3+ followers", target: 3 },
  { id: "Historian", desc: "Contributed or verified vault archives", target: 1 },
  { id: "Grail Witness", desc: "Witnessed a starred Grail surface", target: 1 },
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

function requireAdmin(req, res, next) {
  if (!ADMIN_PIN) return next();
  if (req.headers["x-admin-pin"] !== ADMIN_PIN) {
    return res.status(401).json({ error: "Invalid Admin PIN" });
  }
  next();
}

// Allows either Admin PIN OR a logged-in user with isEditor === true
async function requireEditorOrAdmin(req, res, next) {
  if (ADMIN_PIN && req.headers["x-admin-pin"] === ADMIN_PIN) {
    req.isFullAdmin = true;
    return next();
  }
  const user = await getUserFromReq(req);
  if (user && user.isEditor) {
    req.user = user;
    req.isFullAdmin = false;
    return next();
  }
  return res.status(401).json({ error: "Editor or Admin access required" });
}

function computeLevel(xp) {
  const level = Math.min(99, Math.floor(xp / 100) + 1);
  const currentLevelXp = xp % 100;
  return { level, xp, nextLevelXp: 100, currentLevelXp };
}

async function evaluateUserProgress(user) {
  const grailIds = (user.grails || [])
    .filter((id) => ObjectId.isValid(id))
    .map((id) => new ObjectId(id));

  const grailTracks = grailIds.length
    ? await tracksCol.find({ _id: { $in: grailIds } }).toArray()
    : [];

  const unlocked = new Set(user.unlockedBadges || ["Newcomer", "Supporter"]);
  unlocked.add("Newcomer");
  unlocked.add("Supporter");

  const jw3Count = grailTracks.filter((t) => t.era === "JW3").length;
  const gbgrCount = grailTracks.filter((t) => t.era === "GB&GR").length;
  const followingCount = (user.following || []).length;
  const followersCount = (user.followers || []).length;
  const socialMax = Math.max(followingCount, followersCount);
  const witnessedCount = Math.max(user.witnessedCount || 0, (user.alerts || []).length);

  if (grailTracks.length >= 1) unlocked.add("First Grail");
  if (grailTracks.length >= 5) unlocked.add("Grail Hunter");
  if (grailTracks.length >= 15) unlocked.add("Vault Archivist");
  if (jw3Count >= 3) unlocked.add("JW3 Collector");
  if (gbgrCount >= 3) unlocked.add("GB&GR Loyalist");
  if (socialMax >= 3) unlocked.add("Social Butterfly");
  if (witnessedCount >= 1) unlocked.add("Grail Witness");
  if (user.isVerified || user.isEditor || (user.historianPoints || 0) >= 1) unlocked.add("Historian");

  const progressMap = {
    Newcomer: 1,
    Supporter: 1,
    "First Grail": Math.min(1, grailTracks.length),
    "Grail Hunter": Math.min(5, grailTracks.length),
    "Vault Archivist": Math.min(15, grailTracks.length),
    "JW3 Collector": Math.min(3, jw3Count),
    "GB&GR Loyalist": Math.min(3, gbgrCount),
    "Social Butterfly": Math.min(3, socialMax),
    Historian: unlocked.has("Historian") ? 1 : 0,
    "Grail Witness": Math.min(1, witnessedCount),
  };

  const unlockedList = ACHIEVEMENT_DEFS.map((a) => a.id).filter((id) => unlocked.has(id));
  const equippedBadge = unlocked.has(user.badge)
    ? user.badge
    : unlockedList[unlockedList.length - 1] || "Newcomer";

  const xp =
    grailTracks.length * 25 +
    unlockedList.length * 40 +
    followersCount * 20 +
    witnessedCount * 100 +
    (user.historianPoints || 0) * 50;

  await usersCol.updateOne(
    { _id: user._id },
    { $set: { unlockedBadges: unlockedList, badge: equippedBadge, xp } }
  );

  return {
    ...user,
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

function sanitizeUser(u) {
  return {
    username: u.username,
    bio: u.bio || "",
    badge: u.badge || "Newcomer",
    unlockedBadges: u.unlockedBadges || ["Newcomer", "Supporter"],
    progressMap: u.progressMap || {},
    accent: u.accent || "#a78bfa",
    favoriteEra: u.favoriteEra || "JW3",
    favoriteSongId: u.favoriteSongId || "",
    isPrivate: Boolean(u.isPrivate),
    isVerified: Boolean(u.isVerified),
    isEditor: Boolean(u.isEditor),
    grails: u.grails || [],
    following: u.following || [],
    followers: u.followers || [],
    alerts: u.alerts || [],
    levelInfo: computeLevel(u.xp || 0),
  };
}

function sanitizeUrl(raw) {
  const str = String(raw || "").trim();
  if (!str) return "";
  if (/^https?:\/\//i.test(str)) return str;
  return "";
}

function parseSearchSyntax(rawQuery) {
  const conditions = [];
  const remaining = [];
  const tokenRegex = /(\w+):(?:"([^"]+)"|(\S+))/g;
  let lastIndex = 0;
  let match;

  while ((match = tokenRegex.exec(rawQuery)) !== null) {
    if (match.index > lastIndex) {
      remaining.push(rawQuery.slice(lastIndex, match.index));
    }
    lastIndex = tokenRegex.lastIndex;

    const key = match[1].toLowerCase();
    const val = (match[2] || match[3] || "").trim();
    if (!val) continue;

    const safe = val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const rx = new RegExp(safe, "i");

    if (key === "era") conditions.push({ era: rx });
    else if (key === "status") conditions.push({ status: rx });
    else if (key === "prod" || key === "producer") conditions.push({ producers: rx });
    else if (key === "eng" || key === "engineer") conditions.push({ engineer: rx });
    else if (key === "loc" || key === "location") conditions.push({ location: rx });
    else if (key === "session") conditions.push({ session: rx });
    else if (key === "key") conditions.push({ musicalKey: rx });
    else if (key === "cert") conditions.push({ certification: rx });
    else if (key === "open") conditions.push({ openVerse: val.toLowerCase() === "true" || val.toLowerCase() === "yes" });
    else if (key === "bpm") {
      const num = Number(val);
      if (!Number.isNaN(num)) conditions.push({ bpm: num });
    } else if (key === "year") {
      const num = Number(val);
      if (!Number.isNaN(num)) conditions.push({ year: num });
    } else if (key === "feat" || key === "features") {
      conditions.push({ features: rx });
    } else {
      remaining.push(match[0]);
    }
  }

  if (lastIndex < rawQuery.length) {
    remaining.push(rawQuery.slice(lastIndex));
  }

  const text = remaining.join(" ").trim();
  if (text) {
    const safe = text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const rx = new RegExp(safe, "i");
    conditions.push({
      $or: [
        { title: rx },
        { alias: rx },
        { features: rx },
        { producers: rx },
        { engineer: rx },
        { session: rx },
        { location: rx },
        { musicalKey: rx },
        { era: rx },
      ],
    });
  }

  return conditions;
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
        title: "Lucid Dreams",
        alias: "Forget Me",
        features: "Solo",
        era: "GB&GR",
        producers: "Nick Mira",
        engineer: "Max Lord",
        session: "GB&GR Sessions",
        location: "Envios Studios, Chicago",
        recordedDate: "Jun 2017",
        firstPreviewed: "Jun 15, 2017",
        surfacedDate: "May 4, 2018",
        takesCount: "3 versions",
        openVerse: false,
        certification: "Diamond",
        coverArt: "",
        spotifyUrl: "https://open.spotify.com",
        appleMusicUrl: "https://music.apple.com",
        youtubeUrl: "https://youtube.com",
        instrumentalUrl: "",
        bpm: 84,
        musicalKey: "F# Minor",
        duration: "3:59",
        year: 2017,
        dateAdded: "May 4, 2018",
        status: "Released",
        notes: "Breakout single sampling Sting's 'Shape of My Heart'.",
      },
      {
        title: "Rental",
        alias: "Cha-Ching",
        features: "Solo",
        era: "JW3",
        producers: "Seezyn",
        engineer: "Max Lord",
        session: "JW3 Sessions",
        location: "Paramount Recording Studios, Los Angeles",
        recordedDate: "Aug 2019",
        firstPreviewed: "Aug 24, 2019",
        surfacedDate: "Sep 20, 2020",
        takesCount: "2 versions",
        openVerse: false,
        certification: "None",
        coverArt: "",
        spotifyUrl: "",
        appleMusicUrl: "",
        youtubeUrl: "",
        instrumentalUrl: "",
        bpm: 138,
        musicalKey: "G Minor",
        duration: "3:45",
        year: 2019,
        dateAdded: "Oct 12, 2026",
        status: "Obtained",
        notes: "Samples anime soundtrack; recorded during JW3 sessions.",
      },
      {
        title: "Call Me Whenever",
        alias: "N/A",
        features: "Solo",
        era: "GB&GR",
        producers: "Nick Mira",
        engineer: "Unknown",
        session: "2018 Studio Sessions",
        location: "Los Angeles, CA",
        recordedDate: "Apr 2018",
        firstPreviewed: "May 2, 2018",
        surfacedDate: "",
        takesCount: "1 snippet",
        openVerse: true,
        certification: "None",
        coverArt: "",
        spotifyUrl: "",
        appleMusicUrl: "",
        youtubeUrl: "",
        instrumentalUrl: "",
        bpm: 130,
        musicalKey: "C# Minor",
        duration: "2:54",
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
        engineer: "Unknown",
        session: "2018 Studio Sessions",
        location: "Los Angeles, CA",
        recordedDate: "May 2018",
        firstPreviewed: "Jun 10, 2018",
        surfacedDate: "",
        takesCount: "1 snippet",
        openVerse: false,
        certification: "None",
        coverArt: "",
        spotifyUrl: "",
        appleMusicUrl: "",
        youtubeUrl: "",
        instrumentalUrl: "",
        bpm: 142,
        musicalKey: "A Minor",
        duration: "3:12",
        year: 2018,
        dateAdded: "Sep 10, 2026",
        status: "Unsurfaced",
        notes: "Unsurfaced 2018 studio recording.",
      },
    ]);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault running on port ${PORT}`);
  });
}

// --- Badge Rarity Stats ---
app.get("/api/stats/badges", async (req, res) => {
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
      rarity[def.id] = Math.max(1, Math.round((count / totalUsers) * 100));
    }
    res.json({ totalUsers, rarity });
  } catch {
    res.status(500).json({ error: "Failed to fetch badge rarity" });
  }
});

// --- Auth & Public Profile Routes ---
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
    if (await usersCol.findOne({ usernameLower })) {
      return res.status(409).json({ error: "Username already taken." });
    }

    // Automatically follow "winter" if the account exists and the new user isn't "winter"
    const initialFollowing = [];
    if (usernameLower !== "winter") {
      const winterUser = await usersCol.findOne({ usernameLower: "winter" });
      if (winterUser) {
        initialFollowing.push("winter");
        await usersCol.updateOne(
          { _id: winterUser._id },
          { $addToSet: { followers: usernameLower } }
        );
      }
    }

    const userDoc = {
      username,
      usernameLower,
      bio: "",
      badge: "Newcomer",
      unlockedBadges: ["Newcomer", "Supporter"],
      witnessedCount: 0,
      historianPoints: 0,
      xp: 80,
      accent: "#a78bfa",
      favoriteEra: "JW3",
      favoriteSongId: "",
      isPrivate: false,
      isVerified: usernameLower === "winter",
      isEditor: usernameLower === "winter",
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

// Public User Profile Endpoint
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
      ? new Date(user.createdAt).toLocaleDateString("en-US", { month: "short", year: "numeric" })
      : "2026";

    res.json({
      profile: {
        username: user.username,
        bio: user.bio || "",
        badge: user.badge || "Newcomer",
        unlockedBadges: user.unlockedBadges || ["Newcomer", "Supporter"],
        accent: user.accent || "#a78bfa",
        favoriteEra: user.favoriteEra || "JW3",
        favoriteSong: favoriteSong ? { _id: favoriteSong._id, title: favoriteSong.title, era: favoriteSong.era } : null,
        isPrivate: Boolean(user.isPrivate),
        isVerified: Boolean(user.isVerified),
        isEditor: Boolean(user.isEditor),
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

// Follow / Unfollow Collector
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

    res.json({
      following: !alreadyFollowing,
      user: sanitizeUser(updatedViewer),
    });
  } catch {
    res.status(500).json({ error: "Failed to update follow status" });
  }
});

// Update Profile Settings
app.put("/api/users/profile", requireUser, async (req, res) => {
  try {
    const { username, bio, badge, accent, favoriteEra, favoriteSongId, isPrivate, newPassword } = req.body;
    const update = {};

    if (username !== undefined) {
      const cleanName = String(username).trim();
      if (!/^[a-zA-Z0-9_]{2,24}$/.test(cleanName)) {
        return res.status(400).json({ error: "Username must be 2–24 letters, numbers, or underscores." });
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
    if (badge !== undefined) {
      if (!(req.user.unlockedBadges || ["Newcomer"]).includes(badge)) {
        return res.status(403).json({ error: "You haven't unlocked that achievement badge yet." });
      }
      update.badge = badge;
    }
    if (accent !== undefined && /^#[0-9a-fA-F]{6}$/.test(accent)) update.accent = accent;
    if (favoriteEra !== undefined) update.favoriteEra = String(favoriteEra).trim();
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

// Admin: Grant Verified Archivist Status
app.post("/api/admin/users/verify", requireAdmin, async (req, res) => {
  try {
    const usernameLower = String(req.body.username || "").trim().toLowerCase();
    const user = await usersCol.findOne({ usernameLower });
    if (!user) return res.status(404).json({ error: "User not found" });

    const nextVerified = !user.isVerified;
    await usersCol.updateOne(
      { _id: user._id },
      {
        $set: { isVerified: nextVerified },
        $inc: { historianPoints: nextVerified ? 1 : 0 },
      }
    );
    await evaluateUserProgress(await usersCol.findOne({ _id: user._id }));
    res.json({ ok: true, username: user.username, isVerified: nextVerified });
  } catch {
    res.status(500).json({ error: "Failed to verify user" });
  }
});

// Admin: Grant / Revoke Editor Role (Required to see & use the Editor Panel)
app.post("/api/admin/users/editor", requireAdmin, async (req, res) => {
  try {
    const usernameLower = String(req.body.username || "").trim().toLowerCase();
    const user = await usersCol.findOne({ usernameLower });
    if (!user) return res.status(404).json({ error: "User not found" });

    const nextEditor = !user.isEditor;
    await usersCol.updateOne(
      { _id: user._id },
      {
        $set: { isEditor: nextEditor },
        $inc: { historianPoints: nextEditor ? 1 : 0 },
      }
    );
    await evaluateUserProgress(await usersCol.findOne({ _id: user._id }));
    res.json({ ok: true, username: user.username, isEditor: nextEditor });
  } catch {
    res.status(500).json({ error: "Failed to update editor role" });
  }
});

// Toggle Personal Grail & Re-evaluate Achievements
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
    const evaluated = await evaluateUserProgress({ ...req.user, grails: nextGrails });

    res.json({ user: sanitizeUser(evaluated) });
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

// --- Track Routes ---
app.post("/api/admin/verify", requireAdmin, (req, res) => {
  res.json({ ok: true });
});

app.get("/api/tracks", async (req, res) => {
  try {
    const { q = "", eras = "ALL", status = "ALL" } = req.query;
    const andConditions = [];

    if (eras && eras !== "ALL") {
      const eraList = String(eras).split(",").map((e) => e.trim()).filter(Boolean);
      if (eraList.length) andConditions.push({ era: { $in: eraList } });
    }
    if (status !== "ALL") andConditions.push({ status });

    if (q.trim()) {
      andConditions.push(...parseSearchSyntax(q.trim()));
    }

    const filter = andConditions.length ? { $and: andConditions } : {};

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

// Editors & Admins can add tracks
app.post("/api/tracks", requireEditorOrAdmin, async (req, res) => {
  try {
    const b = req.body;
    if (!b.title || !b.era || !b.status) {
      return res.status(400).json({ error: "Title, era, and status are required." });
    }

    const now = new Date().toLocaleDateString("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
    });

    const doc = {
      title: String(b.title).trim(),
      alias: String(b.alias || "N/A").trim(),
      features: String(b.features || "Solo").trim(),
      era: String(b.era).trim(),
      producers: String(b.producers || "Unknown").trim(),
      engineer: String(b.engineer || "").trim(),
      session: String(b.session || "").trim(),
      location: String(b.location || "").trim(),
      recordedDate: String(b.recordedDate || "").trim(),
      firstPreviewed: String(b.firstPreviewed || "").trim(),
      surfacedDate: String(b.surfacedDate || "").trim(),
      takesCount: String(b.takesCount || "").trim(),
      openVerse: b.openVerse === true || b.openVerse === "true" || b.openVerse === "on",
      certification: String(b.certification || "None").trim(),
      coverArt: sanitizeUrl(b.coverArt),
      spotifyUrl: sanitizeUrl(b.spotifyUrl),
      appleMusicUrl: sanitizeUrl(b.appleMusicUrl),
      youtubeUrl: sanitizeUrl(b.youtubeUrl),
      instrumentalUrl: sanitizeUrl(b.instrumentalUrl),
      bpm: b.bpm ? Number(b.bpm) : null,
      musicalKey: String(b.musicalKey || "").trim(),
      duration: String(b.duration || "").trim(),
      year: Number(b.year) || 2019,
      dateAdded: now,
      status: String(b.status).trim(),
      notes: String(b.notes).trim(),
    };

    const result = await tracksCol.insertOne(doc);
    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch {
    res.status(500).json({ error: "Failed to add track" });
  }
});

// Editors & Admins can edit tracks
app.put("/api/tracks/:id", requireEditorOrAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }

    const existing = await tracksCol.findOne({ _id: new ObjectId(req.params.id) });
    if (!existing) return res.status(404).json({ error: "Track not found" });

    const b = req.body;
    const update = {};
    if (b.title !== undefined) update.title = String(b.title).trim();
    if (b.alias !== undefined) update.alias = String(b.alias || "N/A").trim();
    if (b.features !== undefined) update.features = String(b.features || "Solo").trim();
    if (b.era !== undefined) update.era = String(b.era).trim();
    if (b.producers !== undefined) update.producers = String(b.producers || "Unknown").trim();
    if (b.engineer !== undefined) update.engineer = String(b.engineer || "").trim();
    if (b.session !== undefined) update.session = String(b.session || "").trim();
    if (b.location !== undefined) update.location = String(b.location || "").trim();
    if (b.recordedDate !== undefined) update.recordedDate = String(b.recordedDate || "").trim();
    if (b.firstPreviewed !== undefined) update.firstPreviewed = String(b.firstPreviewed || "").trim();
    if (b.surfacedDate !== undefined) update.surfacedDate = String(b.surfacedDate || "").trim();
    if (b.takesCount !== undefined) update.takesCount = String(b.takesCount || "").trim();
    update.openVerse = b.openVerse === true || b.openVerse === "true" || b.openVerse === "on";
    if (b.certification !== undefined) update.certification = String(b.certification || "None").trim();
    if (b.coverArt !== undefined) update.coverArt = sanitizeUrl(b.coverArt);
    if (b.spotifyUrl !== undefined) update.spotifyUrl = sanitizeUrl(b.spotifyUrl);
    if (b.appleMusicUrl !== undefined) update.appleMusicUrl = sanitizeUrl(b.appleMusicUrl);
    if (b.youtubeUrl !== undefined) update.youtubeUrl = sanitizeUrl(b.youtubeUrl);
    if (b.instrumentalUrl !== undefined) update.instrumentalUrl = sanitizeUrl(b.instrumentalUrl);
    if (b.bpm !== undefined) update.bpm = b.bpm ? Number(b.bpm) : null;
    if (b.musicalKey !== undefined) update.musicalKey = String(b.musicalKey || "").trim();
    if (b.duration !== undefined) update.duration = String(b.duration || "").trim();
    if (b.year !== undefined) update.year = Number(b.year) || 2019;
    if (b.status !== undefined) update.status = String(b.status).trim();
    if (b.notes !== undefined) update.notes = String(b.notes).trim();

    await tracksCol.updateOne({ _id: existing._id }, { $set: update });

    const wasUnsurfaced = existing.status === "Snippet" || existing.status === "Unsurfaced";
    const nowSurfaced = update.status === "Obtained" || update.status === "Released";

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
          $inc: { witnessedCount: 1 },
          $addToSet: { unlockedBadges: "Grail Witness" },
          $push: { alerts: { $each: [alertObj], $slice: -20 } },
        }
      );
    }

    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Failed to update track" });
  }
});

// Only Full Admin PIN can delete tracks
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

app.get("/u/:username", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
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

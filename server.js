import express from "express";
import { MongoClient, ObjectId } from "mongodb";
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

let tracksCol;

function requireAdmin(req, res, next) {
  if (!ADMIN_PIN) return next();
  if (req.headers["x-admin-pin"] !== ADMIN_PIN) {
    return res.status(401).json({ error: "Invalid Admin PIN" });
  }
  next();
}

async function init() {
  await client.connect();
  const db = client.db("juice_tracker");
  tracksCol = db.collection("tracks");

  const count = await tracksCol.estimatedDocumentCount();
  if (count === 0) {
    await tracksCol.insertMany([
      { title: "Wrong Side Of The Bed (feat. Juice WRLD)", alias: "N/A", era: "WOD", producers: "Wheezy", year: 2018, dateAdded: "Dec 2, 2026", status: "Leaked", grail: false, notes: "Collaborative track recorded during WRLD On Drugs sessions." },
      { title: "Rental", alias: "Cha-Ching", era: "JW3", producers: "Seezyn", year: 2019, dateAdded: "Oct 12, 2026", status: "Leaked", grail: true, notes: "Samples anime soundtrack; one of the most sought-after JW3 tracks." },
      { title: "Lucid Dreams", alias: "Forget Me", era: "GB&GR", producers: "Nick Mira", year: 2017, dateAdded: "May 4, 2018", status: "Released", grail: false, notes: "Breakout single sampling Sting's 'Shape of My Heart'." },
      { title: "Call Me Whenever", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2018, dateAdded: "Aug 19, 2026", status: "Snippet", grail: true, notes: "Well-known 2018 studio snippet." }
    ]);
  }

  await tracksCol.createIndex({ era: 1, status: 1, grail: 1 });

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault running on port ${PORT}`);
  });
}

// Verify Admin PIN
app.post("/api/admin/verify", requireAdmin, (req, res) => {
  res.json({ ok: true });
});

// GET /api/tracks
app.get("/api/tracks", async (req, res) => {
  try {
    const { q = "", era = "ALL", status = "ALL", grail = "ALL" } = req.query;
    const filter = {};

    if (era !== "ALL") filter.era = era;
    if (status !== "ALL") filter.status = status;
    if (grail === "true") filter.grail = true;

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

// POST /api/tracks
app.post("/api/tracks", requireAdmin, async (req, res) => {
  try {
    const { title, alias = "N/A", era, producers, year, status, grail = false, notes = "" } = req.body;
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
      grail: Boolean(grail),
      notes: String(notes).trim(),
    };

    const result = await tracksCol.insertOne(doc);
    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch (err) {
    res.status(500).json({ error: "Failed to add track" });
  }
});

// PUT /api/tracks/:id (Edit track or toggle grail)
app.put("/api/tracks/:id", requireAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: "Invalid track ID" });
    }

    const { title, alias, era, producers, year, status, grail, notes } = req.body;
    const update = {};
    if (title !== undefined) update.title = String(title).trim();
    if (alias !== undefined) update.alias = String(alias || "N/A").trim();
    if (era !== undefined) update.era = String(era).trim();
    if (producers !== undefined) update.producers = String(producers || "Unknown").trim();
    if (year !== undefined) update.year = Number(year) || 2019;
    if (status !== undefined) update.status = String(status).trim();
    if (grail !== undefined) update.grail = Boolean(grail);
    if (notes !== undefined) update.notes = String(notes).trim();

    await tracksCol.updateOne({ _id: new ObjectId(req.params.id) }, { $set: update });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: "Failed to update track" });
  }
});

// DELETE /api/tracks/:id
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

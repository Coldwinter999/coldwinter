import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

app.use(express.json({ limit: "2mb" }));
app.use(express.static(__dirname, { maxAge: "1h" }));

const URI = process.env.MONGODB_URI;
const PORT = process.env.PORT || 3000;
const ADMIN_PIN = process.env.ADMIN_PIN || ""; // Optional: set in Render Environment tab

if (!URI) {
  console.error("FATAL: Missing MONGODB_URI environment variable.");
  process.exit(1);
}

// Single pooled MongoClient instance (prevents connection leaks)
const client = new MongoClient(URI, {
  maxPoolSize: 5,
  minPoolSize: 1,
  serverSelectionTimeoutMS: 5000,
});

let tracksCol;

// Middleware to protect write/delete routes if ADMIN_PIN is configured
function requireAdmin(req, res, next) {
  if (!ADMIN_PIN) return next();
  const provided = req.headers["x-admin-pin"];
  if (provided !== ADMIN_PIN) {
    return res.status(401).json({ error: "Invalid Admin PIN" });
  }
  next();
}

async function init() {
  await client.connect();
  const db = client.db("juice_tracker");
  tracksCol = db.collection("tracks");

  // Seed starter data only if collection is empty
  const count = await tracksCol.estimatedDocumentCount();
  if (count === 0) {
    await tracksCol.insertMany([
      { title: "Lucid Dreams", alias: "Forget Me", era: "GB&GR", producers: "Nick Mira", year: 2017, status: "Released", notes: "Breakout single sampling Sting's 'Shape of My Heart'." },
      { title: "All Girls Are the Same", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2017, status: "Released", notes: "Recorded in late 2017; debuted alongside Cole Bennett video." },
      { title: "Robbery", alias: "N/A", era: "DRFL", producers: "Nick Mira", year: 2018, status: "Released", notes: "Lead single for Death Race For Love." },
      { title: "Rental", alias: "Cha-Ching", era: "JW3", producers: "Seezyn", year: 2019, status: "Unreleased", notes: "Recorded during the 2019 JW3 sessions; samples anime soundtrack." },
      { title: "Starstruck", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2018, status: "Unreleased", notes: "Acoustic-driven track recorded during the GB&GR era." },
      { title: "Fine China", alias: "N/A", era: "WOD", producers: "Wheezy, Psymun", year: 2018, status: "Released", notes: "Lead single from the collaborative project with Future." },
      { title: "KTM Drip", alias: "N/A", era: "JW3", producers: "Nick Mira, DT", year: 2019, status: "Released", notes: "Country-trap crossover track posthumously released on TPNE." },
      { title: "Biscotti in the Air", alias: "N/A", era: "JW3", producers: "CBmix", year: 2019, status: "Unreleased", notes: "Previewed on Instagram Live in 2019." },
      { title: "Empty", alias: "N/A", era: "DRFL", producers: "Nick Mira", year: 2018, status: "Released", notes: "Opening track on Death Race For Love." },
      { title: "Call Me Whenever", alias: "N/A", era: "GB&GR", producers: "Nick Mira", year: 2018, status: "Snippet", notes: "Well-known 2018 studio snippet." }
    ]);
    console.log("Seeded starter tracks.");
  }

  await tracksCol.createIndex({ era: 1, status: 1, year: -1 });

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`999 Tracker running on port ${PORT}`);
  });
}

// GET /api/tracks?q=&era=&status=&sort=
app.get("/api/tracks", async (req, res) => {
  try {
    const { q = "", era = "ALL", status = "ALL", sort = "year_desc" } = req.query;
    const filter = {};

    if (era !== "ALL") filter.era = era;
    if (status !== "ALL") filter.status = status;

    if (q.trim()) {
      const safe = q.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const rx = new RegExp(safe, "i");
      filter.$or = [{ title: rx }, { alias: rx }, { producers: rx }];
    }

    const sortMap = {
      year_desc: { year: -1, title: 1 },
      year_asc: { year: 1, title: 1 },
      title_asc: { title: 1 },
      title_desc: { title: -1 },
    };

    const tracks = await tracksCol
      .find(filter)
      .sort(sortMap[sort] || sortMap.year_desc)
      .limit(2000)
      .toArray();

    res.json(tracks);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch tracks" });
  }
});

// POST /api/tracks (Add single track)
app.post("/api/tracks", requireAdmin, async (req, res) => {
  try {
    const { title, alias = "N/A", era, producers, year, status, notes = "" } = req.body;
    if (!title || !era || !status) {
      return res.status(400).json({ error: "Title, era, and status are required." });
    }

    const doc = {
      title: String(title).trim(),
      alias: String(alias || "N/A").trim(),
      era: String(era).trim(),
      producers: String(producers || "Unknown").trim(),
      year: Number(year) || 2019,
      status: String(status).trim(),
      notes: String(notes).trim(),
    };

    const result = await tracksCol.insertOne(doc);
    res.status(201).json({ ...doc, _id: result.insertedId });
  } catch (err) {
    res.status(500).json({ error: "Failed to add track" });
  }
});

// POST /api/tracks/bulk (Import JSON array of tracks)
app.post("/api/tracks/bulk", requireAdmin, async (req, res) => {
  try {
    const items = req.body;
    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: "Expected a non-empty JSON array." });
    }

    const docs = items
      .filter((item) => item && item.title)
      .map((item) => ({
        title: String(item.title).trim(),
        alias: String(item.alias || "N/A").trim(),
        era: String(item.era || "JW3").trim(),
        producers: String(item.producers || "Unknown").trim(),
        year: Number(item.year) || 2019,
        status: String(item.status || "Unreleased").trim(),
        notes: String(item.notes || "").trim(),
      }));

    if (docs.length === 0) {
      return res.status(400).json({ error: "No valid tracks found in array." });
    }

    const result = await tracksCol.insertMany(docs);
    res.status(201).json({ insertedCount: result.insertedCount });
  } catch (err) {
    res.status(500).json({ error: "Bulk import failed" });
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

// Clean graceful shutdown on Render restarts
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

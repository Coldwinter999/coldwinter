import express from "express";
import { MongoClient } from "mongodb";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

app.disable("x-powered-by");
app.use(express.json({ limit: "256kb" }));
app.use(express.static(__dirname, { maxAge: "1h", etag: true }));

const URI = process.env.MONGODB_URI;
const PORT = process.env.PORT || 3000;

if (!URI) {
  console.error("FATAL: Missing MONGODB_URI environment variable.");
  process.exit(1);
}

// Tuned for Render instances: small pool + idle socket cleanup prevents RAM creep
const client = new MongoClient(URI, {
  maxPoolSize: 5,
  minPoolSize: 1,
  maxIdleTimeMS: 30000,
  serverSelectionTimeoutMS: 5000,
  socketTimeoutMS: 20000,
});

let db, tracksCol, usersCol, sessionsCol;

// Health check endpoint for Render zero-downtime deploys
app.get("/healthz", async (_req, res) => {
  try {
    await db.command({ ping: 1 });
    res.status(200).json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});

// Lightweight counts endpoint for the sidenav badges
app.get("/api/nav-stats", async (_req, res) => {
  try {
    const totalTracks = await tracksCol.estimatedDocumentCount();
    res.json({ totalTracks });
  } catch {
    res.status(500).json({ error: "Failed to load stats" });
  }
});

// SPA fallback
app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

async function start() {
  await client.connect();
  db = client.db("juice_tracker");
  tracksCol = db.collection("tracks");
  usersCol = db.collection("users");
  sessionsCol = db.collection("sessions");

  // Ensure clean indexes (TTL index auto-purges expired sessions after 30 days)
  await Promise.all([
    usersCol.createIndex({ usernameLower: 1 }, { unique: true }),
    sessionsCol.createIndex({ token: 1 }, { unique: true }),
    sessionsCol.createIndex({ createdAt: 1 }, { expireAfterSeconds: 2592000 }),
  ]);

  const server = app.listen(PORT, "0.0.0.0", () => {
    console.log(`winter's vault listening on port ${PORT}`);
  });

  // Clean shutdown on Render redeploy / SIGTERM
  const shutdown = async (signal) => {
    console.log(`${signal} received: closing HTTP server and MongoDB client...`);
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

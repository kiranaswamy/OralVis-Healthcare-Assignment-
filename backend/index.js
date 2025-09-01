import express from "express";
import cors from "cors";
import sqlite3 from "sqlite3";
import { open } from "sqlite";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import multer from "multer";

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = "oralvis_secret"; // replace with env var in production

// DB setup
const dbPromise = open({
  filename: "./oralvis.db",
  driver: sqlite3.Database,
});

// Initialize tables
async function initDB() {
  const db = await dbPromise;
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password TEXT,
      role TEXT
    );
  `);
  await db.exec(`
    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      patientName TEXT,
      patientId TEXT,
      scanType TEXT,
      region TEXT,
      imageUrl TEXT,
      uploadedBy INTEGER,
      FOREIGN KEY (uploadedBy) REFERENCES users(id)
    );
  `);

  // Seed sample users
  const existing = await db.get("SELECT * FROM users WHERE username='tech1'");
  if (!existing) {
    const hashedTech = await bcrypt.hash("techpass", 10);
    const hashedDent = await bcrypt.hash("dentpass", 10);
    await db.run(
      "INSERT INTO users (username,password,role) VALUES (?,?,?)",
      ["tech1", hashedTech, "technician"]
    );
    await db.run(
      "INSERT INTO users (username,password,role) VALUES (?,?,?)",
      ["dent1", hashedDent, "dentist"]
    );
  }
}
initDB();

// Middleware for JWT auth
function authMiddleware(role) {
  return (req, res, next) => {
    const token = req.headers["authorization"]?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "No token" });
    try {
      const decoded = jwt.verify(token, SECRET);
      if (role && decoded.role !== role) {
        return res.status(403).json({ error: "Forbidden" });
      }
      req.user = decoded;
      next();
    } catch (err) {
      res.status(401).json({ error: "Invalid token" });
    }
  };
}

// Login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  const db = await dbPromise;
  const user = await db.get("SELECT * FROM users WHERE username=?", [username]);
  if (!user) return res.status(400).json({ error: "Invalid credentials" });

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(400).json({ error: "Invalid credentials" });

  const token = jwt.sign({ id: user.id, role: user.role }, SECRET, {
    expiresIn: "1h",
  });
  res.json({ token, role: user.role });
});

// Upload scan (technician only)
const upload = multer({ dest: "uploads/" });
app.post("/upload", authMiddleware("technician"), upload.single("image"), async (req, res) => {
  const { patientName, patientId, scanType, region } = req.body;
  const imageUrl = `/uploads/${req.file.filename}`;
  const db = await dbPromise;
  await db.run(
    "INSERT INTO scans (patientName,patientId,scanType,region,imageUrl,uploadedBy) VALUES (?,?,?,?,?,?)",
    [patientName, patientId, scanType, region, imageUrl, req.user.id]
  );
  res.json({ success: true });
});

// Get all scans (dentist only)
app.get("/scans", authMiddleware("dentist"), async (req, res) => {
  const db = await dbPromise;
  const scans = await db.all("SELECT * FROM scans");
  res.json(scans);
});

app.listen(5000, () => console.log("Backend running on http://localhost:5000"));

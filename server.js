require("dotenv").config();

const crypto = require("crypto");
const path = require("path");
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcrypt");
const Joi = require("joi");
const sqlite3 = require("sqlite3").verbose();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === "production";
const SALT_ROUNDS = 10;

// Use SESSION_SECRET from .env; generate a temporary random secret for local dev if missing
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
if (!process.env.SESSION_SECRET) {
  console.warn(
    "[warn] SESSION_SECRET not set in .env — using a temporary secret for this session."
  );
}

// 1. Security Headers (Helmet)
app.use(helmet());

// Parse JSON and form bodies
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// 2. Session Management
app.use(
  session({
    name: "sec_log_sid",
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: IS_PROD,
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  })
);

// 3. Rate Limiting for auth endpoints (brute-force protection)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20, // max 20 auth requests per IP per window
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts. Please try again later." },
});

// 4. SQLite Database (with parameterized queries to prevent SQL injection)
const dbPath = path.join(__dirname, "users.db");
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error("[db] Failed to connect to SQLite:", err.message);
    process.exit(1);
  }
});

db.run(
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`
);

// 5. Input Validation Schemas (Joi)
const registerSchema = Joi.object({
  name: Joi.string().trim().min(2).max(60).required(),
  email: Joi.string().trim().email().max(120).required(),
  password: Joi.string().min(8).max(128).required(),
});

const loginSchema = Joi.object({
  email: Joi.string().trim().email().max(120).required(),
  password: Joi.string().min(1).max(128).required(),
});

// Serve static frontend
app.use(express.static(path.join(__dirname, "public")));

// Auth middleware
function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: "Authentication required." });
  }
  return next();
}

// POST /api/register
app.post("/api/register", authLimiter, async (req, res, next) => {
  try {
    const { error, value } = registerSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ error: error.details[0].message });
    }

    const name = value.name;
    const email = value.email.toLowerCase();
    const passwordHash = await bcrypt.hash(value.password, SALT_ROUNDS);

    // Parameterized query prevents SQL injection
    db.run(
      "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
      [name, email, passwordHash],
      function (dbErr) {
        if (dbErr) {
          if (dbErr.message.includes("UNIQUE")) {
            return res
              .status(409)
              .json({ error: "An account with this email already exists." });
          }
          return next(dbErr);
        }

        return res.status(201).json({
          message: "Account created successfully. You can now log in.",
          user: { id: this.lastID, name, email },
        });
      }
    );
  } catch (err) {
    next(err);
  }
});

// POST /api/login
app.post("/api/login", authLimiter, (req, res, next) => {
  const { error, value } = loginSchema.validate(req.body);
  if (error) {
    return res.status(400).json({ error: error.details[0].message });
  }

  const email = value.email.toLowerCase();

  // Parameterized query prevents SQL injection
  db.get(
    "SELECT id, name, email, password_hash FROM users WHERE email = ?",
    [email],
    async (dbErr, user) => {
      if (dbErr) return next(dbErr);

      if (!user) {
        return res.status(401).json({ error: "Invalid email or password." });
      }

      try {
        const match = await bcrypt.compare(value.password, user.password_hash);
        if (!match) {
          return res.status(401).json({ error: "Invalid email or password." });
        }

        // Regenerate session ID on login to prevent session fixation
        req.session.regenerate((regenErr) => {
          if (regenErr) return next(regenErr);

          req.session.user = {
            id: user.id,
            name: user.name,
            email: user.email,
          };

          return res.json({
            message: "Login successful.",
            user: req.session.user,
          });
        });
      } catch (bcryptErr) {
        return next(bcryptErr);
      }
    }
  );
});

// GET /api/me (protected route)
app.get("/api/me", requireAuth, (req, res) => {
  return res.json({ user: req.session.user });
});

// POST /api/logout
app.post("/api/logout", (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie("sec_log_sid");
    return res.json({ message: "Logged out successfully." });
  });
});

// 6. Global Error Handler (never leak stack traces in production)
app.use((err, req, res, _next) => {
  console.error("[error]", err.stack || err.message);
  return res.status(500).json({
    error: IS_PROD ? "Internal server error." : err.message || "Internal server error.",
  });
});

app.listen(PORT, () => {
  console.log(`sec-log running at http://localhost:${PORT}`);
});

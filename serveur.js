require("dotenv").config();

const express = require("express");
const path = require("node:path");
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const { Pool } = require("pg");
const { rateLimit } = require("express-rate-limit");

const app = express();
const port = Number(process.env.PORT) || 10000;
const scryptAsync = promisify(crypto.scrypt);
const homePage = path.join(__dirname, "index.html");

if (!process.env.DATABASE_URL) {
  console.error("La variable DATABASE_URL doit être ajoutée aux variables d'environnement.");
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));

function makeLimiter(limit, windowMs, message) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { erreur: message }
  });
}

const accountLimiter = makeLimiter(
  10,
  15 * 60 * 1000,
  "Trop de tentatives. Réessayez dans quelques minutes."
);
const historyLimiter = makeLimiter(
  120,
  60 * 60 * 1000,
  "Trop de messages enregistrés. Réessayez plus tard."
);
const reviewLimiter = makeLimiter(
  5,
  60 * 60 * 1000,
  "Trop d'avis envoyés. Réessayez plus tard."
);
const newsletterLimiter = makeLimiter(
  5,
  60 * 60 * 1000,
  "Trop de tentatives d'inscription à la newsletter. Réessayez plus tard."
);
const adminLimiter = makeLimiter(
  8,
  15 * 60 * 1000,
  "Trop de tentatives d'accès. Réessayez plus tard."
);

function logDatabaseError(error) {
  console.error("Erreur de base de données. Code :", error.code || "inconnu");
}

function normalizeEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function isValidEmail(email) {
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function secureStringEqual(first, second) {
  if (typeof first !== "string" || typeof second !== "string") return false;
  const a = Buffer.from(first, "utf8");
  const b = Buffer.from(second, "utf8");
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(password, salt, 64);
  return `${salt.toString("hex")}:${Buffer.from(derived).toString("hex")}`;
}

async function verifyPassword(password, savedHash) {
  if (typeof savedHash !== "string") return false;
  const [saltHex, keyHex] = savedHash.split(":");
  if (!saltHex || !keyHex) return false;

  const salt = Buffer.from(saltHex, "hex");
  const savedKey = Buffer.from(keyHex, "hex");
  if (salt.length !== 16 || savedKey.length !== 64) return false;

  const derived = Buffer.from(await scryptAsync(password, salt, savedKey.length));
  return crypto.timingSafeEqual(derived, savedKey);
}

async function initializeDatabase() {
  const statements = [
    `CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS app_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE INDEX IF NOT EXISTS app_sessions_expiry_idx
      ON app_sessions (expires_at)`,
    `CREATE TABLE IF NOT EXISTS app_history (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
      texte TEXT NOT NULL,
      cat TEXT NOT NULL,
      ton TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE INDEX IF NOT EXISTS app_history_user_date_idx
      ON app_history (user_id, created_at DESC)`,
    `CREATE TABLE IF NOT EXISTS app_reviews (
      id BIGSERIAL PRIMARY KEY,
      pseudo TEXT NOT NULL,
      texte TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE INDEX IF NOT EXISTS app_reviews_date_idx
      ON app_reviews (created_at DESC)`,
    `CREATE TABLE IF NOT EXISTS app_newsletter (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`
  ];

  for (const statement of statements) {
    await pool.query(statement);
  }
}

async function createSession(user) {
  const token = crypto.randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

  await pool.query("DELETE FROM app_sessions WHERE expires_at <= NOW()");
  await pool.query(
    "INSERT INTO app_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
    [hashToken(token), user.id, expiresAt]
  );

  return { token, email: user.email };
}

async function requireSession(req, res, next) {
  const authorization = req.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return res.status(401).json({ erreur: "Veuillez vous connecter." });
  }

  try {
    const result = await pool.query(
      `SELECT u.id, u.email
       FROM app_sessions s
       JOIN app_users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
      [hashToken(match[1])]
    );

    if (!result.rowCount) {
      return res.status(401).json({ erreur: "Session expirée. Reconnectez-vous." });
    }

    req.user = result.rows[0];
    return next();
  } catch (error) {
    logDatabaseError(error);
    return res.status(500).json({ erreur: "Erreur interne. Réessayez plus tard." });
  }
}

function reportInternalError(res, error) {
  logDatabaseError(error);
  return res.status(500).json({ erreur: "Erreur interne. Réessayez plus tard." });
}

app.get("/", (_req, res) => {
  res.sendFile(homePage, (error) => {
    if (error && !res.headersSent) {
      res.status(500).send("La page index.html est introuvable.");
    }
  });
});

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    return res.status(200).send("ok");
  } catch (error) {
    logDatabaseError(error);
    return res.status(503).send("database unavailable");
  }
});

app.post("/api/inscrire", accountLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = typeof req.body?.mdp === "string" ? req.body.mdp : "";

  if (!isValidEmail(email)) {
    return res.status(400).json({ erreur: "Adresse e-mail invalide." });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({
      erreur: "Le mot de passe doit contenir entre 8 et 128 caractères."
    });
  }

  try {
    const passwordHash = await hashPassword(password);
    const result = await pool.query(
      "INSERT INTO app_users (email, password_hash) VALUES ($1, $2) RETURNING id, email",
      [email, passwordHash]
    );
    const session = await createSession(result.rows[0]);
    return res.status(201).json(session);
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ erreur: "Un compte existe déjà avec cette adresse." });
    }
    return reportInternalError(res, error);
  }
});

app.post("/api/connexion", accountLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = typeof req.body?.mdp === "string" ? req.body.mdp : "";

  if (!isValidEmail(email) || !password) {
    return res.status(400).json({ erreur: "Adresse e-mail ou mot de passe invalide." });
  }

  try {
    const result = await pool.query(
      "SELECT id, email, password_hash FROM app_users WHERE email = $1",
      [email]
    );
    const user = result.rows[0];
    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return res.status(401).json({ erreur: "Adresse e-mail ou mot de passe incorrect." });
    }

    return res.json(await createSession(user));
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.get("/api/historique", requireSession, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT texte, cat, ton, created_at
       FROM app_history
       WHERE user_id = $1
       ORDER BY created_at DESC, id DESC
       LIMIT 100`,
      [req.user.id]
    );
    const historique = result.rows.map((row) => ({
      texte: row.texte,
      cat: row.cat,
      ton: row.ton,
      date: new Date(row.created_at).getTime()
    }));
    return res.json({ historique });
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.post("/api/historique", requireSession, historyLimiter, async (req, res) => {
  const texte = typeof req.body?.texte === "string" ? req.body.texte.trim() : "";
  const cat = typeof req.body?.cat === "string" ? req.body.cat.trim() : "";
  const ton = typeof req.body?.ton === "string" ? req.body.ton.trim() : "";

  if (!texte || texte.length > 3000 || cat.length > 120 || ton.length > 60) {
    return res.status(400).json({ erreur: "Les informations du message sont invalides." });
  }

  try {
    await pool.query(
      "INSERT INTO app_history (user_id, texte, cat, ton) VALUES ($1, $2, $3, $4)",
      [req.user.id, texte, cat || "Autre", ton || "Autre"]
    );
    await pool.query(
      `DELETE FROM app_history
       WHERE user_id = $1
         AND id NOT IN (
           SELECT id FROM app_history
           WHERE user_id = $1
           ORDER BY created_at DESC, id DESC
           LIMIT 100
         )`,
      [req.user.id]
    );
    return res.status(201).json({ ok: true });
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.post("/api/avis", reviewLimiter, async (req, res) => {
  const texte = typeof req.body?.texte === "string" ? req.body.texte.trim() : "";
  const pseudoSaisi = typeof req.body?.pseudo === "string" ? req.body.pseudo.trim() : "";
  const pseudo = pseudoSaisi || "Anonyme";

  if (texte.length < 3 || texte.length > 1500 || pseudo.length > 80) {
    return res.status(400).json({ erreur: "L'avis est trop court ou trop long." });
  }

  try {
    await pool.query(
      "INSERT INTO app_reviews (pseudo, texte) VALUES ($1, $2)",
      [pseudo, texte]
    );
    return res.status(201).json({ ok: true });
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.post("/api/newsletter", newsletterLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);

  if (!isValidEmail(email)) {
    return res.status(400).json({ erreur: "Adresse e-mail invalide." });
  }

  try {
    await pool.query(
      "INSERT INTO app_newsletter (email) VALUES ($1) ON CONFLICT (email) DO NOTHING",
      [email]
    );
    return res.status(201).json({ ok: true });
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.post("/api/admin", adminLimiter, async (req, res) => {
  const adminKey = process.env.CLE_ADMIN;
  if (!adminKey) {
    return res.status(503).json({ erreur: "L'accès propriétaire n'est pas configuré." });
  }
  if (!secureStringEqual(req.body?.cle, adminKey)) {
    return res.status(401).json({ erreur: "Clé propriétaire incorrecte." });
  }

  try {
    const [
      countResult,
      membersResult,
      historyResult,
      reviewsResult,
      newsletterResult
    ] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total FROM app_users"),
      pool.query(
        `SELECT u.email, u.created_at AS cree, COUNT(h.id)::int AS nb_messages
         FROM app_users u
         LEFT JOIN app_history h ON h.user_id = u.id
         GROUP BY u.id
         ORDER BY u.created_at DESC
         LIMIT 500`
      ),
      pool.query(
        `SELECT u.email, h.texte, h.cat, h.ton, h.created_at
         FROM app_history h
         JOIN app_users u ON u.id = h.user_id
         ORDER BY h.created_at DESC
         LIMIT 5000`
      ),
      pool.query(
        `SELECT pseudo, texte, created_at
         FROM app_reviews
         ORDER BY created_at DESC
         LIMIT 500`
      ),
      pool.query(
        `SELECT email, created_at
         FROM app_newsletter
         ORDER BY created_at DESC
         LIMIT 2000`
      )
    ]);

    const historiques = {};
    for (const row of historyResult.rows) {
      if (!historiques[row.email]) historiques[row.email] = [];
      historiques[row.email].push({
        texte: row.texte,
        cat: row.cat,
        ton: row.ton,
        date: new Date(row.created_at).getTime()
      });
    }

    const membres = membersResult.rows.map((row) => ({
      email: row.email,
      nbMessages: row.nb_messages,
      cree: new Date(row.cree).toISOString()
    }));
    const avis = reviewsResult.rows.map((row) => ({
      pseudo: row.pseudo,
      texte: row.texte,
      date: new Date(row.created_at).toISOString()
    }));
    const newsletter = newsletterResult.rows.map((row) => ({
      email: row.email,
      date: new Date(row.created_at).toISOString()
    }));

    return res.json({
      nombreMembres: countResult.rows[0].total,
      membres,
      historiques,
      avis,
      newsletter
    });
  } catch (error) {
    return reportInternalError(res, error);
  }
});

app.use("/api", (_req, res) => {
  res.status(404).json({ erreur: "Cette fonction n'existe pas." });
});

app.use((_req, res) => {
  res.status(404).send("Page introuvable.");
});

app.use((error, _req, res, _next) => {
  if (error.type === "entity.parse.failed") {
    return res.status(400).json({ erreur: "La requête reçue n'est pas un JSON valide." });
  }
  console.error("Erreur serveur. Code :", error.code || "inconnu");
  return res.status(500).json({ erreur: "Erreur interne. Réessayez plus tard." });
});

async function start() {
  await initializeDatabase();
  const server = app.listen(port, "0.0.0.0", () => {
    console.log(`Serveur lancé sur le port ${port}`);
    if (!process.env.CLE_ADMIN) {
      console.warn("CLE_ADMIN n'est pas configurée : l'espace propriétaire restera désactivé.");
    }
  });

  process.on("SIGTERM", () => {
    server.close(() => {
      pool.end().finally(() => process.exit(0));
    });
  });
}

start().catch((error) => {
  logDatabaseError(error);
  console.error("Vérifiez la variable DATABASE_URL et l'accès à la base PostgreSQL.");
  process.exit(1);
});

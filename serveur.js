// serveur.js — Délicatement avec PostgreSQL (Neon)
require("dotenv").config();
const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const CLE_ADMIN = process.env.CLE_ADMIN || "changez-moi";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function initBase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS membres (
      email TEXT PRIMARY KEY,
      mdp TEXT NOT NULL,
      token TEXT,
      cree BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS historiques (
      id SERIAL PRIMARY KEY,
      email TEXT NOT NULL,
      texte TEXT NOT NULL,
      cat TEXT,
      ton TEXT,
      date BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS avis (
      id SERIAL PRIMARY KEY,
      pseudo TEXT,
      texte TEXT NOT NULL,
      date BIGINT NOT NULL
    );
  `);
  console.log("Base de donnees prete.");
}
initBase().catch(e => { console.error("Erreur base :", e.message); process.exit(1); });

app.use(express.json());
app.use(express.static(path.join(__dirname)));

function hacher(mdp, sel) {
  sel = sel || crypto.randomBytes(16).toString("hex");
  return sel + ":" + crypto.scryptSync(mdp, sel, 32).toString("hex");
}
function verifier(mdp, stocke) {
  const [sel] = stocke.split(":");
  return hacher(mdp, sel) === stocke;
}
function jeton() { return crypto.randomBytes(24).toString("hex"); }

const requetes = new Map();
app.use((req, res, next) => {
  const t = Date.now(), f = 10 * 60 * 1000;
  const i = requetes.get(req.ip) || { c: 0, d: t };
  if (t - i.d > f) { i.c = 0; i.d = t; }
  i.c++; requetes.set(req.ip, i);
  if (i.c > 60) return res.status(429).json({ erreur: "Trop de demandes, revenez plus tard." });
  next();
});

app.post("/api/inscrire", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const mdp = String(req.body.mdp || "");
  if (!email.includes("@") || email.length > 100) return res.status(400).json({ erreur: "E-mail invalide." });
  if (mdp.length < 6) return res.status(400).json({ erreur: "Mot de passe : 6 caracteres minimum." });
  try {
    const existe = await pool.query("SELECT 1 FROM membres WHERE email=$1", [email]);
    if (existe.rows.length) return res.status(409).json({ erreur: "Ce compte existe deja. Connectez-vous." });
    const token = jeton();
    await pool.query("INSERT INTO membres (email, mdp, token, cree) VALUES ($1,$2,$3,$4)",
      [email, hacher(mdp), token, Date.now()]);
    res.json({ token, email });
  } catch (e) { res.status(500).json({ erreur: "Erreur serveur." }); }
});

app.post("/api/connexion", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const mdp = String(req.body.mdp || "");
  try {
    const r = await pool.query("SELECT mdp FROM membres WHERE email=$1", [email]);
    if (!r.rows.length || !verifier(mdp, r.rows[0].mdp))
      return res.status(401).json({ erreur: "E-mail ou mot de passe incorrect." });
    const token = jeton();
    await pool.query("UPDATE membres SET token=$1 WHERE email=$2", [token, email]);
    res.json({ token, email });
  } catch (e) { res.status(500).json({ erreur: "Erreur serveur." }); }
});

async function membre(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  const r = await pool.query("SELECT email FROM membres WHERE token=$1", [token]);
  if (!r.rows.length) return res.status(401).json({ erreur: "Session expiree, reconnectez-vous." });
  req.email = r.rows[0].email;
  next();
}

app.get("/api/historique", membre, async (req, res) => {
  const r = await pool.query(
    "SELECT texte, cat, ton, date FROM historiques WHERE email=$1 ORDER BY date DESC LIMIT 100",
    [req.email]);
  res.json({ historique: r.rows });
});

app.post("/api/historique", membre, async (req, res) => {
  const texte = String(req.body.texte || "").slice(0, 2000);
  const cat = String(req.body.cat || "").slice(0, 100);
  const ton = String(req.body.ton || "").slice(0, 20);
  const deja = await pool.query(
    "SELECT 1 FROM historiques WHERE email=$1 AND texte=$2", [req.email, texte]);
  if (!deja.rows.length) {
    await pool.query(
      "INSERT INTO historiques (email, texte, cat, ton, date) VALUES ($1,$2,$3,$4,$5)",
      [req.email, texte, cat, ton, Date.now()]);
  }
  res.json({ ok: true });
});

app.post("/api/avis", async (req, res) => {
  const texte = String(req.body.texte || "").trim().slice(0, 800);
  const pseudo = String(req.body.pseudo || "Anonyme").trim().slice(0, 40);
  if (texte.length < 3) return res.status(400).json({ erreur: "Message trop court." });
  await pool.query("INSERT INTO avis (pseudo, texte, date) VALUES ($1,$2,$3)",
    [pseudo, texte, Date.now()]);
  res.json({ ok: true });
});

app.post("/api/admin", async (req, res) => {
  if (String(req.body.cle || "") !== CLE_ADMIN) return res.status(401).json({ erreur: "Cle incorrecte." });
  const membres = await pool.query("SELECT email, cree FROM membres ORDER BY cree DESC");
  const avis = await pool.query("SELECT pseudo, texte, date FROM avis ORDER BY date DESC LIMIT 200");
  const historiques = {};
  for (const m of membres.rows) {
    const h = await pool.query(
      "SELECT texte, cat, ton, date FROM historiques WHERE email=$1 ORDER BY date DESC LIMIT 50",
      [m.email]);
    historiques[m.email] = h.rows;
  }
  res.json({
    nombreMembres: membres.rows.length,
    membres: membres.rows.map(m => ({
      email: m.email, cree: m.cree,
      nbMessages: (historiques[m.email] || []).length
    })),
    historiques,
    avis: avis.rows
  });
});

app.listen(PORT, () => {
  console.log("Delicatement demarre sur le port " + PORT);
});

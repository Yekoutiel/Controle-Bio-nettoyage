const express = require("express");
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const nodemailer = require("nodemailer");

const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL est manquante dans les variables d'environnement.");
}

// Connexion à Neon PostgreSQL
const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5
});

// Création des tables
async function initDb() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      salt TEXT NOT NULL,
      hash TEXT NOT NULL,
      role TEXT NOT NULL
    );

    CREATE UNIQUE INDEX IF NOT EXISTS users_name_lower_idx
    ON users (LOWER(name));

    CREATE TABLE IF NOT EXISTS results (
      id BIGSERIAL PRIMARY KEY,
      row JSONB NOT NULL,
      created TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS lists (
      k TEXT PRIMARY KEY,
      items JSONB NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      uid INTEGER,
      exp BIGINT
    );

    CREATE TABLE IF NOT EXISTS mail_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      sender_email TEXT NOT NULL DEFAULT '',
      smtp_host TEXT NOT NULL DEFAULT '',
      smtp_port INTEGER NOT NULL DEFAULT 587,
      smtp_secure BOOLEAN NOT NULL DEFAULT false,
      smtp_user TEXT NOT NULL DEFAULT '',
      smtp_pass_enc TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS mail_recipients (
      id SERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      created TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  // Chargement des listes initiales
  const defaultsPath = path.join(__dirname, "defaults.json");

  if (fs.existsSync(defaultsPath)) {
    const defaults = JSON.parse(fs.readFileSync(defaultsPath, "utf8"));

    for (const k of Object.keys(defaults)) {
      await db.query(
        `INSERT INTO lists(k, items)
         VALUES($1, $2::jsonb)
         ON CONFLICT(k) DO NOTHING`,
        [k, JSON.stringify(defaults[k])]
      );
    }
  }

  // Création des comptes initiaux si aucun utilisateur n'existe
  const count = await db.query("SELECT COUNT(*) AS n FROM users");

  if (Number(count.rows[0].n) === 0) {
    const adminName = process.env.ADMIN_NAME || "admin";
    const adminCode = process.env.ADMIN_CODE || "MonCode12345";
    const controllerCode = process.env.CONTROLLER_CODE || "Controle123456";

    await saveUser(adminName, adminCode, "admin");
    await saveUser("controleur", controllerCode, "controleur");

    console.log("Comptes initiaux créés.");
  }
}

const hashPw = (code, salt) =>
  crypto.scryptSync(code, salt, 32).toString("hex");

async function saveUser(name, code, role) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPw(code, salt);

  const existing = await db.query(
    "SELECT id FROM users WHERE LOWER(name) = LOWER($1)",
    [name]
  );

  if (existing.rows.length) {
    const id = existing.rows[0].id;

    await db.query(
      "UPDATE users SET salt=$1, hash=$2, role=$3 WHERE id=$4",
      [salt, hash, role, id]
    );

    await db.query("DELETE FROM sessions WHERE uid=$1", [id]);

    return id;
  }

  const result = await db.query(
    `INSERT INTO users(name, salt, hash, role)
     VALUES($1, $2, $3, $4)
     RETURNING id`,
    [name, salt, hash, role]
  );

  return result.rows[0].id;
}

const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");

app.use((q, r, n) => {
  r.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
"Content-Security-Policy":
  "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  });

  n();
});

// Autorisation pour les photos
app.use(express.json({ limit: "30mb" }));

app.use("/api", (q, r, n) => {
  if (q.method !== "GET" && q.get("X-Req") !== "1") {
    return r.status(400).json({ error: "Requête refusée" });
  }

  r.set("Cache-Control", "no-store");
  n();
});

const SID = "sid";
const TTL = 12 * 3600 * 1000;
const tries = new Map();

const cookie = q =>
  Object.fromEntries(
    (q.headers.cookie || "")
      .split(";")
      .map(s => s.trim().split("="))
      .filter(a => a[0])
  );

const th = t =>
  crypto.createHash("sha256").update(t).digest("hex");

// Gestion des erreurs des routes asynchrones
const asyncHandler = fn => (q, r, n) =>
  Promise.resolve(fn(q, r, n)).catch(n);

// Authentification
const auth = asyncHandler(async (q, r, n) => {
  const t = cookie(q)[SID];

  if (t) {
    const result = await db.query(
      `SELECT u.id, u.name, u.role
       FROM sessions s
       JOIN users u ON u.id = s.uid
       WHERE s.token = $1 AND s.exp > $2`,
      [th(t), Date.now()]
    );

    if (result.rows.length) {
      q.user = result.rows[0];
      return n();
    }
  }

  r.status(401).json({ error: "Non connecté" });
});

const admin = (q, r, n) =>
  q.user.role === "admin"
    ? n()
    : r.status(403).json({ error: "Réservé aux administrateurs" });

// CHIFFREMENT DU MOT DE PASSE SMTP
function getMailEncryptionKey() {
  const secret = process.env.SMTP_ENCRYPTION_KEY;

  if (!secret || secret.length < 32) {
    throw new Error("Clé SMTP_ENCRYPTION_KEY absente ou trop courte.");
  }

  return crypto.createHash("sha256").update(secret).digest();
}

function encryptMailPassword(password) {
  const key = getMailEncryptionKey();
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(password, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex")
  ].join(":");
}

function decryptMailPassword(value) {
  const key = getMailEncryptionKey();
  const parts = value.split(":");

  if (parts.length !== 3) {
    throw new Error("Mot de passe SMTP chiffré invalide.");
  }

  const iv = Buffer.from(parts[0], "hex");
  const tag = Buffer.from(parts[1], "hex");
  const encrypted = Buffer.from(parts[2], "hex");

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]).toString("utf8");
}


// CONNEXION
app.post("/api/login", asyncHandler(async (q, r) => {
  const ip = q.ip;
  const t = tries.get(ip) || { n: 0, t: Date.now() };

  if (Date.now() - t.t > 9e5) {
    t.n = 0;
    t.t = Date.now();
  }

  if (t.n >= 10) {
    return r.status(429).json({ error: "Trop d’essais" });
  }

  const name = String(q.body.name || "").trim();
  const code = String(q.body.code || "");

  const result = await db.query(
    "SELECT * FROM users WHERE LOWER(name) = LOWER($1)",
    [name]
  );

  const u = result.rows[0];

  let ok = false;

  if (u) {
    const calculated = Buffer.from(hashPw(code, u.salt), "hex");
    const stored = Buffer.from(u.hash, "hex");

    if (calculated.length === stored.length) {
      ok = crypto.timingSafeEqual(calculated, stored);
    }
  }

  if (!ok) {
    t.n++;
    tries.set(ip, t);

    return r.status(401).json({
      error: "Identifiant ou code incorrect"
    });
  }

  tries.delete(ip);

  const tok = crypto.randomBytes(32).toString("hex");

  await db.query("DELETE FROM sessions WHERE exp < $1", [Date.now()]);

  await db.query(
    "INSERT INTO sessions(token, uid, exp) VALUES($1, $2, $3)",
    [th(tok), u.id, Date.now() + TTL]
  );

  r.set(
    "Set-Cookie",
    `${SID}=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${TTL / 1000}${q.secure ? "; Secure" : ""}`
  );

  r.json({
    user: {
      id: u.id,
      name: u.name,
      role: u.role
    }
  });
}));

// DÉCONNEXION
app.post("/api/logout", asyncHandler(async (q, r) => {
  const t = cookie(q)[SID];

  if (t) {
    await db.query("DELETE FROM sessions WHERE token=$1", [th(t)]);
  }

  r.set("Set-Cookie", `${SID}=; Max-Age=0; Path=/`);
  r.json({ ok: 1 });
}));

// UTILISATEUR CONNECTÉ
app.get("/api/me", auth, (q, r) => {
  r.json({ user: q.user });
});

// CHARGEMENT DES DONNÉES
app.get("/api/data", auth, asyncHandler(async (q, r) => {
  const listsResult = await db.query("SELECT * FROM lists");
  const lists = {};

  for (const l of listsResult.rows) {
    lists[l.k] = l.items;
  }

  const resultsResult = await db.query(
    "SELECT id, row FROM results ORDER BY id"
  );

  const results = resultsResult.rows.map(x => ({
    id: Number(x.id),
    row: x.row
  }));

  r.json({ lists, results });
}));



// ENREGISTREMENT DES CONTRÔLES
app.post("/api/results", auth, asyncHandler(async (q, r) => {
  const w = q.body && q.body.row;

  if (!Array.isArray(w)) {
    return r.status(400).json({ error: "Données invalides" });
  }

  // COMPATIBILITÉ AVEC LES ANCIENS CONTRÔLES
  if (w.length >= 9 && w.length <= 11) {
    const validOld =
      w.slice(0, 6).every(
        x => typeof x === "string" && x.length < 200
      ) &&
      w.slice(6, 9).every(Number.isFinite);

    if (!validOld) {
      return r.status(400).json({ error: "Données invalides" });
    }

    const oldRow = [
      ...w.slice(0, 9),
      Array.isArray(w[9])
        ? w[9].slice(0, 40).map(
            v => v === 0 || v === 1 ? v : null
          )
        : [],
      String(w[10] || "").slice(0, 2000)
    ];

    const result = await db.query(
      "INSERT INTO results(row) VALUES($1::jsonb) RETURNING id",
      [JSON.stringify(oldRow)]
    );

    return r.json({ id: Number(result.rows[0].id) });
  }

  // NOUVEAU FORMAT : 18 CHAMPS AVEC SIGNATURES
  if (w.length !== 18) {
    return r.status(400).json({ error: "Données invalides" });
  }

  const validHeader = w.slice(0, 6).every(
    x => typeof x === "string" && x.length < 200
  );

  const validScores = w.slice(6, 9).every(
    x => typeof x === "number" && Number.isFinite(x)
  );

  const validAnswers =
    Array.isArray(w[9]) &&
    w[9].length <= 40 &&
    w[9].every(v => v === null || v === 0 || v === 1);

  const validObservation =
    typeof w[10] === "string" &&
    w[10].length <= 2000;

  const validType =
    w[11] === "interne" ||
    w[11] === "contradictoire";

  const validAgent =
    typeof w[12] === "string" &&
    w[12].length < 200;

  const validStamp =
    typeof w[13] === "string" &&
    w[13].length <= 50 &&
    typeof w[14] === "string" &&
    w[14].length <= 20;

  const validPhotos =
    Array.isArray(w[15]) &&
    w[15].length <= 20 &&
    w[15].every(photo =>
      typeof photo === "string" &&
      /^data:image\/[a-z0-9.+-]+;base64,/i.test(photo)
    );

  const validSignatures =
    typeof w[16] === "string" &&
    w[16].length <= 500000 &&
    typeof w[17] === "string" &&
    w[17].length <= 500000;

  // Signature obligatoire pour les contrôles contradictoires
  const signaturesRequired =
    w[11] !== "contradictoire" ||
    (w[16].length > 0 && w[17].length > 0);

if (
    !validHeader ||
    !validScores ||
    !validAnswers ||
    !validObservation ||
    !validType ||
    !validAgent ||
    !validStamp ||
    !validPhotos ||
    !validSignatures ||
    !signaturesRequired
  ) {
    console.log("ERREUR VALIDATION :", {
      longueur: w.length,
      validHeader,
      validScores,
      validAnswers,
      validObservation,
      validType,
      validAgent,
      validStamp,
      validPhotos,
      validSignatures,
      signaturesRequired
    });

    return r.status(400).json({
      error: "Données invalides ou signatures manquantes"
    });
  }

  const cleanRow = [
    ...w.slice(0, 9),
    w[9].map(v => v === 0 || v === 1 ? v : null),
    w[10].slice(0, 2000),
    w[11],
    w[12].slice(0, 200),
    w[13].slice(0, 50),
    w[14].slice(0, 20),
    w[15].slice(0, 20),
    w[16],
    w[17]
  ];

  const result = await db.query(
    "INSERT INTO results(row) VALUES($1::jsonb) RETURNING id",
    [JSON.stringify(cleanRow)]
  );

  r.json({ id: Number(result.rows[0].id) });
}));


// SUPPRESSION D'UN CONTRÔLE
app.delete("/api/results/:id", auth, admin, asyncHandler(async (q, r) => {
  const id = Number(q.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return r.status(400).json({ error: "Identifiant invalide" });
  }

  await db.query("DELETE FROM results WHERE id=$1", [id]);
  r.json({ ok: 1 });
}));

// SUPPRESSION DE TOUS LES CONTRÔLES
app.delete("/api/results", auth, admin, asyncHandler(async (q, r) => {
  await db.query("DELETE FROM results");
  r.json({ ok: 1 });
}));

// MODIFICATION DES LISTES
app.put("/api/lists/:k", auth, admin, asyncHandler(async (q, r) => {
  const k = q.params.k;
  const it = q.body.items;

  if (!["sites", "reps", "ctl"].includes(k) || !Array.isArray(it)) {
    return r.status(400).json({ error: "Données invalides" });
  }

  const items = it
    .map(s => String(s).trim().slice(0, 100))
    .filter(Boolean)
    .slice(0, 500);

  await db.query(
    `INSERT INTO lists(k, items)
     VALUES($1, $2::jsonb)
     ON CONFLICT(k) DO UPDATE SET items=EXCLUDED.items`,
    [k, JSON.stringify(items)]
  );

  r.json({ ok: 1 });
}));

// LISTE DES UTILISATEURS
app.get("/api/users", auth, admin, asyncHandler(async (q, r) => {
  const result = await db.query(
    "SELECT id, name, role FROM users ORDER BY name"
  );

  r.json({ users: result.rows });
}));

// AJOUT OU MODIFICATION D'UN UTILISATEUR
app.post("/api/users", auth, admin, asyncHandler(async (q, r) => {
  const n = String(q.body.name || "").trim();
  const c = String(q.body.code || "");
  const role = q.body.role === "admin" ? "admin" : "user";

  if (!n || n.length > 60 || c.length < 8) {
    return r.status(400).json({
      error: "Nom requis, code de 8 caractères minimum"
    });
  }

  const id = await saveUser(n, c, role);
  r.json({ id });
}));

// SUPPRESSION D'UN UTILISATEUR
app.delete("/api/users/:id", auth, admin, asyncHandler(async (q, r) => {
  const id = Number(q.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return r.status(400).json({ error: "Identifiant invalide" });
  }

  if (id === q.user.id) {
    return r.status(400).json({
      error: "Vous ne pouvez pas vous supprimer"
    });
  }

  await db.query("DELETE FROM sessions WHERE uid=$1", [id]);
  await db.query("DELETE FROM users WHERE id=$1", [id]);

  r.json({ ok: 1 });
}));

// ==========================================
// GESTION DES PARAMÈTRES ET DESTINATAIRES EMAIL
// ==========================================


// CONSULTER LA CONFIGURATION EMAIL
app.get("/api/mail/settings", auth, admin, asyncHandler(async (q, r) => {
  const result = await db.query(
    "SELECT sender_email FROM mail_settings WHERE id=1"
  );

  const s = result.rows[0];

  r.json({
    settings: {
      sender_email: s ? s.sender_email : ""
    }
  });
}));

// ENREGISTRER L'ADRESSE EMAIL D'EXPEDITION
app.put("/api/mail/settings", auth, admin, asyncHandler(async (q, r) => {
  const sender = String((q.body || {}).sender_email || "").trim().toLowerCase();

  const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  if (!validEmail.test(sender) || sender.length > 254) {
    return r.status(400).json({
      error: "Adresse e-mail invalide."
    });
  }

  await db.query(
    `INSERT INTO mail_settings (id, sender_email)
     VALUES (1, $1)
     ON CONFLICT(id) DO UPDATE SET
       sender_email = EXCLUDED.sender_email`,
    [sender]
  );

  r.json({ ok: 1 });
}));


// CONSULTER LES DESTINATAIRES
app.get("/api/mail/recipients", auth, admin, asyncHandler(async (q, r) => {
  const result = await db.query(
    "SELECT id, email FROM mail_recipients ORDER BY email"
  );

  r.json({ recipients: result.rows });
}));

// AJOUTER UN DESTINATAIRE
app.post("/api/mail/recipients", auth, admin, asyncHandler(async (q, r) => {
  const email = String((q.body || {}).email || "").trim().toLowerCase();

  if (
    email.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
    return r.status(400).json({
      error: "Adresse email invalide"
    });
  }

  const result = await db.query(
    `INSERT INTO mail_recipients(email)
     VALUES($1)
     ON CONFLICT(email) DO NOTHING
     RETURNING id, email`,
    [email]
  );

  if (!result.rows.length) {
    return r.status(409).json({
      error: "Cette adresse email existe déjà"
    });
  }

  r.json({ recipient: result.rows[0] });
}));

// SUPPRIMER UN DESTINATAIRE
app.delete("/api/mail/recipients/:id", auth, admin, asyncHandler(async (q, r) => {
  const id = Number(q.params.id);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return r.status(400).json({
      error: "Identifiant invalide"
    });
  }

  await db.query(
    "DELETE FROM mail_recipients WHERE id=$1",
    [id]
  );

  r.json({ ok: 1 });
}));


// ENVOYER UN EMAIL DE TEST VIA L'API BREVO
app.post("/api/mail/test", auth, admin, asyncHandler(async (q, r) => {
  const apiKey = process.env.BREVO_API_KEY;

  if (!apiKey) {
    return r.status(500).json({
      error: "La clé API Brevo est absente de Render."
    });
  }

  const settingsResult = await db.query(
    "SELECT sender_email FROM mail_settings WHERE id=1"
  );

  const s = settingsResult.rows[0];

  if (!s || !s.sender_email) {
    return r.status(400).json({
      error: "Adresse e-mail d'expédition manquante."
    });
  }

  const recipientsResult = await db.query(
    "SELECT email FROM mail_recipients ORDER BY email"
  );

  const recipients = recipientsResult.rows.map(x => ({
    email: x.email
  }));

  if (!recipients.length) {
    return r.status(400).json({
      error: "Ajoutez au moins un destinataire avant le test."
    });
  }

  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "accept": "application/json",
      "api-key": apiKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      sender: {
        name: "Contrôle qualité des prestations",
        email: s.sender_email
      },
      to: recipients,
      subject: "Test - Contrôle qualité des prestations",
      textContent: "Ceci est un e-mail de test. La configuration de l'envoi des e-mails de votre application fonctionne."
    })
  });

  if (!response.ok) {
    const errorText = await response.text();

    console.error("Erreur API Brevo :", response.status, errorText);

    return r.status(502).json({
      error: "Brevo a refusé l'envoi. Vérifiez la configuration de votre compte et de votre adresse expéditrice."
    });
  }

  r.json({ ok: 1 });
}));


// ENVOI AUTOMATIQUE DU PDF DU CONTROLE VIA BREVO
app.post("/api/mail/send-pdf", auth, asyncHandler(async (q, r) => {
  const apiKey = process.env.BREVO_API_KEY;

  if (!apiKey) {
    return r.status(500).json({
      error: "La clé API Brevo est absente."
    });
  }

  const filename = String((q.body || {}).filename || "Controle.pdf");
  const pdfBase64 = String((q.body || {}).pdfBase64 || "");

  if (!pdfBase64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(pdfBase64)) {
    return r.status(400).json({
      error: "Le fichier PDF est absent ou invalide."
    });
  }

  if (pdfBase64.length > 28 * 1024 * 1024) {
    return r.status(413).json({
      error: "Le PDF est trop volumineux."
    });
  }

  const settingsResult = await db.query(
    "SELECT sender_email FROM mail_settings WHERE id=1"
  );

  const sender = settingsResult.rows[0]?.sender_email;

  if (!sender) {
    return r.status(400).json({
      error: "Adresse e-mail d'expédition non configurée."
    });
  }

  const recipientsResult = await db.query(
    "SELECT email FROM mail_recipients ORDER BY email"
  );

  const recipients = recipientsResult.rows.map(x => ({
    email: x.email
  }));

  if (!recipients.length) {
    return r.status(400).json({
      error: "Aucun destinataire enregistré."
    });
  }

  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "accept": "application/json",
      "api-key": apiKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      sender: {
        name: "Contrôle qualité des prestations",
        email: sender
      },
      to: recipients,
      subject: "Rapport de contrôle qualité",
      textContent: "Veuillez trouver en pièce jointe le PDF du contrôle qualité.",
      attachment: [{
        name: filename.replace(/[^A-Za-z0-9_.-]/g, "_"),
        content: pdfBase64
      }]
    })
  });

  if (!response.ok) {
    const errorText = await response.text();
    console.error("Erreur envoi PDF Brevo :", response.status, errorText);

    return r.status(502).json({
      error: "Brevo n'a pas pu envoyer le PDF."
    });
  }

  r.json({ ok: 1 });
}));


// FICHIER jsPDF
app.get("/vendor/pdf.min.js", (q, r) => {
  r.sendFile(require.resolve("pdfjs-dist/build/pdf.min.js"));
});
app.get("/vendor/pdf.worker.min.js", (q, r) => {
  r.sendFile(require.resolve("pdfjs-dist/build/pdf.worker.min.js"));
});

// FICHIERS DU SITE
app.use(
  express.static(path.join(__dirname, "public"), {
    maxAge: "5m"
  })
);

// GESTION DES ERREURS
app.use((err, q, r, n) => {
  console.error("Erreur serveur :", err);
  if (!r.headersSent) {
    r.status(500).json({ error: "Erreur interne du serveur" });
  }
});

// DÉMARRAGE
initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log("Serveur prêt sur le port", PORT);
    });
  })
  .catch(err => {
    console.error("Impossible de démarrer le serveur :", err);
    process.exit(1);
  });

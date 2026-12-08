
const express = require("express");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, "data");

fs.mkdirSync(DATA, { recursive: true });

const db = new Database(path.join(DATA, "controle.db"));
db.pragma("journal_mode=WAL");

db.exec(`
  create table if not exists users(
    id integer primary key,
    name text unique collate nocase,
    salt text,
    hash text,
    role text
  );

  create table if not exists results(
    id integer primary key,
    row text not null,
    created text default (datetime('now'))
  );

  create table if not exists lists(
    k text primary key,
    items text
  );

  create table if not exists sessions(
    token text primary key,
    uid integer,
    exp integer
  );
`);

const defaults = JSON.parse(
  fs.readFileSync(path.join(__dirname, "defaults.json"), "utf8")
);

for (const k of Object.keys(defaults)) {
  db.prepare("insert or ignore into lists(k,items) values(?,?)")
    .run(k, JSON.stringify(defaults[k]));
}

const hashPw = (c, s) =>
  crypto.scryptSync(c, s, 32).toString("hex");

function saveUser(name, code, role) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPw(code, salt);

  const ex = db.prepare("select id from users where name=?").get(name);

  if (ex) {
    db.prepare("update users set salt=?,hash=?,role=? where id=?")
      .run(salt, hash, role, ex.id);

    db.prepare("delete from sessions where uid=?").run(ex.id);

    return ex.id;
  }

  return db.prepare(
    "insert into users(name,salt,hash,role) values(?,?,?,?)"
  ).run(name, salt, hash, role).lastInsertRowid;
}

if (!db.prepare("select count(*) n from users").get().n) {
  const n = "admin";
  const c = "MonCode12345";

  if (n && c && c.length >= 8) {
    saveUser(n, c, "admin");
    saveUser("controleur", "Controle123456", "controleur");

    console.log("Compte administrateur créé :", n);
  } else {
    console.warn(
      "ATTENTION : aucun utilisateur. Définissez ADMIN_NAME et ADMIN_CODE (8 caractères min.) puis redémarrez."
    );
  }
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
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  });

  n();
});

// Augmentation de la taille autorisée pour les photos.
app.use(express.json({ limit: "15mb" }));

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

function auth(q, r, n) {
  const t = cookie(q)[SID];

  if (t) {
    const s = db.prepare(`
      select u.id,u.name,u.role
      from sessions s
      join users u on u.id=s.uid
      where s.token=? and s.exp>?
    `).get(th(t), Date.now());

    if (s) {
      q.user = s;
      return n();
    }
  }

  r.status(401).json({ error: "Non connecté" });
}

const admin = (q, r, n) =>
  q.user.role === "admin"
    ? n()
    : r.status(403).json({ error: "Réservé aux administrateurs" });

// CONNEXION
app.post("/api/login", (q, r) => {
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

  const u = db.prepare("select * from users where name=?").get(name);

  const ok = u && crypto.timingSafeEqual(
    Buffer.from(hashPw(code, u.salt), "hex"),
    Buffer.from(u.hash, "hex")
  );

  if (!ok) {
    t.n++;
    tries.set(ip, t);

    return r.status(401).json({
      error: "Identifiant ou code incorrect"
    });
  }

  tries.delete(ip);

  const tok = crypto.randomBytes(32).toString("hex");

  db.prepare("delete from sessions where exp<?").run(Date.now());

  db.prepare("insert into sessions values(?,?,?)")
    .run(th(tok), u.id, Date.now() + TTL);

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
});

// DÉCONNEXION
app.post("/api/logout", (q, r) => {
  const t = cookie(q)[SID];

  if (t) {
    db.prepare("delete from sessions where token=?").run(th(t));
  }

  r.set("Set-Cookie", `${SID}=; Max-Age=0; Path=/`);

  r.json({ ok: 1 });
});

// UTILISATEUR CONNECTÉ
app.get("/api/me", auth, (q, r) => {
  r.json({ user: q.user });
});

// CHARGEMENT DES DONNÉES
app.get("/api/data", auth, (q, r) => {
  const lists = {};

  for (const l of db.prepare("select * from lists").all()) {
    lists[l.k] = JSON.parse(l.items);
  }

  const results = db.prepare(
    "select id,row from results order by id"
  ).all().map(x => ({
    id: x.id,
    row: JSON.parse(x.row)
  }));

  r.json({ lists, results });
});

// ENREGISTREMENT DES CONTRÔLES
app.post("/api/results", auth, (q, r) => {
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

    const id = db.prepare(
      "insert into results(row) values(?)"
    ).run(JSON.stringify(oldRow)).lastInsertRowid;

    return r.json({ id });
  }

  // NOUVEAU FORMAT : 16 CHAMPS
  // 0 site
  // 1 repère
  // 2 famille
  // 3 date
  // 4 heure
  // 5 contrôleur
  // 6 note
  // 7 ratio
  // 8 résultat
  // 9 réponses
  // 10 observation
  // 11 type de contrôle
  // 12 agent
  // 13 date du visa
  // 14 heure du visa
  // 15 photos

  if (w.length !== 16) {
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

  if (
    !validHeader ||
    !validScores ||
    !validAnswers ||
    !validObservation ||
    !validType ||
    !validAgent ||
    !validStamp ||
    !validPhotos
  ) {
    return r.status(400).json({ error: "Données invalides" });
  }

  const cleanRow = [
    ...w.slice(0, 9),
    w[9].map(v => v === 0 || v === 1 ? v : null),
    w[10].slice(0, 2000),
    w[11],
    w[12].slice(0, 200),
    w[13].slice(0, 50),
    w[14].slice(0, 20),
    w[15].slice(0, 20)
  ];

  const id = db.prepare(
    "insert into results(row) values(?)"
  ).run(JSON.stringify(cleanRow)).lastInsertRowid;

  r.json({ id });
});

// SUPPRESSION D'UN CONTRÔLE
app.delete("/api/results/:id", auth, admin, (q, r) => {
  db.prepare("delete from results where id=?")
    .run(+q.params.id);

  r.json({ ok: 1 });
});

// SUPPRESSION DE TOUS LES CONTRÔLES
app.delete("/api/results", auth, admin, (q, r) => {
  db.prepare("delete from results").run();

  r.json({ ok: 1 });
});

// MODIFICATION DES LISTES
app.put("/api/lists/:k", auth, admin, (q, r) => {
  const k = q.params.k;
  const it = q.body.items;

  if (!["sites", "reps", "ctl"].includes(k) || !Array.isArray(it)) {
    return r.status(400).json({ error: "Données invalides" });
  }

  db.prepare("insert or replace into lists values(?,?)")
    .run(
      k,
      JSON.stringify(
        it.map(s => String(s).trim().slice(0, 100))
          .filter(Boolean)
          .slice(0, 500)
      )
    );

  r.json({ ok: 1 });
});

// LISTE DES UTILISATEURS
app.get("/api/users", auth, admin, (q, r) => {
  r.json({
    users: db.prepare(
      "select id,name,role from users order by name"
    ).all()
  });
});

// AJOUT OU MODIFICATION D'UN UTILISATEUR
app.post("/api/users", auth, admin, (q, r) => {
  const n = String(q.body.name || "").trim();
  const c = String(q.body.code || "");
  const role = q.body.role === "admin" ? "admin" : "user";

  if (!n || n.length > 60 || c.length < 8) {
    return r.status(400).json({
      error: "Nom requis, code de 8 caractères minimum"
    });
  }

  r.json({ id: saveUser(n, c, role) });
});

// SUPPRESSION D'UN UTILISATEUR
app.delete("/api/users/:id", auth, admin, (q, r) => {
  const id = +q.params.id;

  if (id === q.user.id) {
    return r.status(400).json({
      error: "Vous ne pouvez pas vous supprimer"
    });
  }

  db.prepare("delete from sessions where uid=?").run(id);
  db.prepare("delete from users where id=?").run(id);

  r.json({ ok: 1 });
});

// FICHIERS ET DÉMARRAGE DU SERVEUR
app.get("/vendor/jspdf.umd.min.js", (q, r) => {
  r.sendFile(require.resolve("jspdf/dist/jspdf.umd.min.js"));
});

app.use(
  express.static(path.join(__dirname, "public"), {
    maxAge: "5m"
  })
);

app.listen(PORT, () => {
  console.log("Serveur prêt sur le port", PORT);
});

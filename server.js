const express=require("express"),Database=require("better-sqlite3"),crypto=require("crypto"),path=require("path"),fs=require("fs");
const PORT=process.env.PORT||3000,DATA=process.env.DATA_DIR||path.join(__dirname,"data");
fs.mkdirSync(DATA,{recursive:true});
const db=new Database(path.join(DATA,"controle.db"));db.pragma("journal_mode=WAL");
db.exec(`create table if not exists users(id integer primary key,name text unique collate nocase,salt text,hash text,role text);
create table if not exists results(id integer primary key,row text not null,created text default (datetime('now')));
create table if not exists lists(k text primary key,items text);
create table if not exists sessions(token text primary key,uid integer,exp integer);`);
const defaults=JSON.parse(fs.readFileSync(path.join(__dirname,"defaults.json"),"utf8"));
for(const k of Object.keys(defaults))db.prepare("insert or ignore into lists(k,items) values(?,?)").run(k,JSON.stringify(defaults[k]));
const hashPw=(c,s)=>crypto.scryptSync(c,s,32).toString("hex");
function saveUser(name,code,role){
  const salt=crypto.randomBytes(16).toString("hex"),hash=hashPw(code,salt),ex=db.prepare("select id from users where name=?").get(name);
  if(ex){db.prepare("update users set salt=?,hash=?,role=? where id=?").run(salt,hash,role,ex.id);db.prepare("delete from sessions where uid=?").run(ex.id);return ex.id}
  return db.prepare("insert into users(name,salt,hash,role) values(?,?,?,?)").run(name,salt,hash,role).lastInsertRowid}
if(!db.prepare("select count(*) n from users").get().n){
  const n="admin",c="MonCode12345";
  if(n&&c&&c.length>=8){saveUser(n,c,"admin");saveUser("controleur","Controle123456","controleur");console.log("Compte administrateur créé :",n)}
  else console.warn("ATTENTION : aucun utilisateur. Définissez ADMIN_NAME et ADMIN_CODE (8 caractères min.) puis redémarrez.")}
const app=express();app.set("trust proxy",1);app.disable("x-powered-by");
app.use((q,r,n)=>{r.set({"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"same-origin",
 "Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"});n()});
app.use(express.json({limit:"100kb"}));
app.use("/api",(q,r,n)=>{if(q.method!=="GET"&&q.get("X-Req")!=="1")return r.status(400).json({error:"Requête refusée"});r.set("Cache-Control","no-store");n()});
const SID="sid",TTL=12*3600*1000,tries=new Map();
const cookie=q=>Object.fromEntries((q.headers.cookie||"").split(";").map(s=>s.trim().split("=")).filter(a=>a[0]));
const th=t=>crypto.createHash("sha256").update(t).digest("hex");
function auth(q,r,n){const t=cookie(q)[SID];if(t){const s=db.prepare("select u.id,u.name,u.role from sessions s join users u on u.id=s.uid where s.token=? and s.exp>?").get(th(t),Date.now());if(s){q.user=s;return n()}}r.status(401).json({error:"Non connecté"})}
const admin=(q,r,n)=>q.user.role==="admin"?n():r.status(403).json({error:"Réservé aux administrateurs"});
app.post("/api/login",(q,r)=>{
  const ip=q.ip,t=tries.get(ip)||{n:0,t:Date.now()};if(Date.now()-t.t>9e5){t.n=0;t.t=Date.now()}
  if(t.n>=10)return r.status(429).json({error:"Trop d’essais"});
  const name=String(q.body.name||"").trim(),code=String(q.body.code||""),u=db.prepare("select * from users where name=?").get(name);
  const ok=u&&crypto.timingSafeEqual(Buffer.from(hashPw(code,u.salt),"hex"),Buffer.from(u.hash,"hex"));
  if(!ok){t.n++;tries.set(ip,t);return r.status(401).json({error:"Identifiant ou code incorrect"})}
  tries.delete(ip);const tok=crypto.randomBytes(32).toString("hex");
  db.prepare("delete from sessions where exp<?").run(Date.now());db.prepare("insert into sessions values(?,?,?)").run(th(tok),u.id,Date.now()+TTL);
  r.set("Set-Cookie",`${SID}=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${TTL/1000}${q.secure?"; Secure":""}`);
  r.json({user:{id:u.id,name:u.name,role:u.role}})});
app.post("/api/logout",(q,r)=>{const t=cookie(q)[SID];if(t)db.prepare("delete from sessions where token=?").run(th(t));r.set("Set-Cookie",`${SID}=; Max-Age=0; Path=/`);r.json({ok:1})});
app.get("/api/me",auth,(q,r)=>r.json({user:q.user}));
app.get("/api/data",auth,(q,r)=>{
  const lists={};for(const l of db.prepare("select * from lists").all())lists[l.k]=JSON.parse(l.items);
  r.json({lists,results:db.prepare("select id,row from results order by id").all().map(x=>({id:x.id,row:JSON.parse(x.row)}))})});
app.post("/api/results",auth,(q,r)=>{
  const w=q.body.row;if(!Array.isArray(w)||w.length<9||w.length>11||!w.slice(0,6).every(x=>typeof x==="string"&&x.length<200)||!w.slice(6,9).every(Number.isFinite))return r.status(400).json({error:"Données invalides"});
  const row=[...w.slice(0,9),Array.isArray(w[9])?w[9].slice(0,40).map(v=>v===0||v===1?v:null):[],String(w[10]||"").slice(0,2000)];
  r.json({id:db.prepare("insert into results(row) values(?)").run(JSON.stringify(row)).lastInsertRowid})});
app.delete("/api/results/:id",auth,admin,(q,r)=>{db.prepare("delete from results where id=?").run(+q.params.id);r.json({ok:1})});
app.delete("/api/results",auth,admin,(q,r)=>{db.prepare("delete from results").run();r.json({ok:1})});
app.put("/api/lists/:k",auth,admin,(q,r)=>{
  const k=q.params.k,it=q.body.items;if(!["sites","reps","ctl"].includes(k)||!Array.isArray(it))return r.status(400).json({error:"Données invalides"});
  db.prepare("insert or replace into lists values(?,?)").run(k,JSON.stringify(it.map(s=>String(s).trim().slice(0,100)).filter(Boolean).slice(0,500)));r.json({ok:1})});
app.get("/api/users",auth,admin,(q,r)=>r.json({users:db.prepare("select id,name,role from users order by name").all()}));
app.post("/api/users",auth,admin,(q,r)=>{
  const n=String(q.body.name||"").trim(),c=String(q.body.code||""),role=q.body.role==="admin"?"admin":"user";
  if(!n||n.length>60||c.length<8)return r.status(400).json({error:"Nom requis, code de 8 caractères minimum"});
  r.json({id:saveUser(n,c,role)})});
app.delete("/api/users/:id",auth,admin,(q,r)=>{
  const id=+q.params.id;if(id===q.user.id)return r.status(400).json({error:"Vous ne pouvez pas vous supprimer"});
  db.prepare("delete from sessions where uid=?").run(id);db.prepare("delete from users where id=?").run(id);r.json({ok:1})});
app.get("/vendor/jspdf.umd.min.js",(q,r)=>r.sendFile(require.resolve("jspdf/dist/jspdf.umd.min.js")));
app.use(express.static(path.join(__dirname,"public"),{maxAge:"5m"}));
app.listen(PORT,()=>console.log("Serveur prêt sur le port",PORT));

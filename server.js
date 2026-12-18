import express from "express";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import crypto from "node:crypto";
import { promisify } from "node:util";
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";

const app = express();
const port = Number(process.env.PORT || 8080);
const { Pool } = pg;
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, connectionTimeoutMillis: 10000 });
const secretDir = "/workspace/.security";
const secretFile = secretDir + "/jwt_secret";
mkdirSync(secretDir, { recursive: true, mode: 0o700 });
chmodSync(secretDir, 0o700);
let jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) {
  if (!existsSync(secretFile)) {
    try { writeFileSync(secretFile, crypto.randomBytes(64).toString("hex"), { mode: 0o600, flag: "wx" }); }
    catch (e) { if (e.code !== "EEXIST") throw e; }
  }
  jwtSecret = readFileSync(secretFile, "utf8").trim();
  chmodSync(secretFile, 0o600);
}
if (jwtSecret.length < 64) throw new Error("JWT_SECRET must contain at least 64 characters");
const JWT_ALGORITHM = "HS256";
app.set("trust proxy", 1);
app.use(helmet());
app.use((req, res, next) => {
  req.cspNonce = crypto.randomBytes(18).toString("base64");
  res.setHeader("Content-Security-Policy", `default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; img-src 'self' data:; connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-${req.cspNonce}'; upgrade-insecure-requests`);
  res.setHeader("Vary", "Origin, Sec-Fetch-Site");
  next();
});
app.use(express.json({ limit: "32kb", strict: true }));
app.use(cookieParser());
function sameOrigin(req, res, next) {
  if (req.get("x-requested-with") !== "XMLHttpRequest") return res.status(403).json({ error: "Request verification header missing." });
  const fetchSite = req.get("sec-fetch-site");
  if (fetchSite === "cross-site") return res.status(403).json({ error: "Cross-origin request rejected." });
  const source = req.get("origin") || req.get("referer");
  try {
    if (!source || new URL(source).host !== req.get("host") || new URL(source).protocol !== "https:") throw new Error("origin");
  } catch { return res.status(403).json({ error: "Request origin could not be verified." }); }
  next();
}
app.use("/api", (req, res, next) => ["POST", "PUT", "PATCH", "DELETE"].includes(req.method) ? sameOrigin(req, res, next) : next());
app.use("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));
app.use("/api/setup", rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false }));

const roles = ["Managing Director","Director of Administration and Finance","Production Manager","Milk Grader","Quality Control Manager","Production Supervisor","Packing Supervisor","Stock Manager","Sales and Marketing Manager","Secretary","Dispatch Products Manager"];
async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS staff (
    id BIGSERIAL PRIMARY KEY, full_name VARCHAR(120) NOT NULL,
    username VARCHAR(80) UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role VARCHAR(80) NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query("ALTER TABLE staff ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0");
  await pool.query(`CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY, actor_id BIGINT, action VARCHAR(80) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}
const cookieOptions = { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 8 * 60 * 60 * 1000 };
const scryptAsync = promisify(crypto.scrypt);
// OWASP-equivalent scrypt profile: N=2^15, r=8, p=3.
// A single in-flight derivation keeps peak memory predictable on the 256 MB container.
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 3;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
let scryptInFlight = 0;
const scryptWaiters = [];
async function runScrypt(password, salt, keylen, p = SCRYPT_P) {
  if (scryptInFlight >= 1) await new Promise(resolve => scryptWaiters.push(resolve));
  scryptInFlight++;
  try {
    return await scryptAsync(password, salt, keylen, { N: SCRYPT_N, r: SCRYPT_R, p, maxmem: SCRYPT_MAXMEM });
  } finally {
    scryptInFlight--;
    const next = scryptWaiters.shift();
    if (next) next();
  }
}
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await runScrypt(password, salt, 64, SCRYPT_P);
  return "$bd-scrypt$" + SCRYPT_N + "$" + SCRYPT_R + "$" + SCRYPT_P + "$" + salt.toString("hex") + "$" + Buffer.from(derived).toString("hex");
}
async function verifyPassword(password, storedHash) {
  if (storedHash.startsWith("$bd-scrypt$")) {
    const match = /^\$bd-scrypt\$(32768)\$(8)\$(1|3)\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(storedHash);
    if (!match) return false;
    const salt = Buffer.from(match[4], "hex");
    const expected = Buffer.from(match[5], "hex");
    const actual = Buffer.from(await runScrypt(password, salt, expected.length, Number(match[3])));
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }
  if (storedHash.startsWith("$bd-sha256$")) {
    return bcrypt.compare(crypto.createHash("sha256").update(password, "utf8").digest("hex"), storedHash.slice("$bd-sha256$".length));
  }
  if (Buffer.byteLength(password, "utf8") > 72) return false;
  return bcrypt.compare(password, storedHash);
}
function page(nonce) {
return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BLESSED DAIRIES LTD Management System</title><style>
:root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:#17352a;background:#f4f6ef}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 8% 8%,#e5efdf 0,transparent 32%),#f4f6ef}.wrap{width:100%;max-width:none;min-height:100vh;margin:0;padding:24px clamp(12px,2vw,32px)}.brand{display:flex;align-items:center;gap:12px;color:#245b3f;font-size:12px;font-weight:850;letter-spacing:2px}.brandmark{width:42px;height:42px;display:grid;place-items:center;border-radius:14px;background:#e4efdf;color:#245b3f;font-size:17px;font-weight:900}.login{width:min(1280px,100%);max-width:none;min-height:min(760px,calc(100vh - 48px));margin:0 auto;display:grid;grid-template-columns:1.02fr .98fr;padding:0;overflow:hidden;border:1px solid #e3e9de;border-radius:28px;background:#fff;box-shadow:0 28px 80px #173b2518}.login-art{position:relative;display:flex;flex-direction:column;justify-content:space-between;padding:42px;background:linear-gradient(145deg,#173e2d,#286044 58%,#4c8057);color:#fff;overflow:hidden}.login-art:before,.login-art:after{content:"";position:absolute;border:1px solid #ffffff20;border-radius:50%;width:380px;height:380px;right:-155px;top:90px}.login-art:after{width:260px;height:260px;right:-95px;top:150px}.art-copy{position:relative;z-index:1;margin-top:55px}.art-copy h2{font-size:clamp(32px,4vw,48px);line-height:1.08;letter-spacing:-1.8px;margin:0 0 18px;max-width:390px}.art-copy p{color:#d7e8d9;font-size:15px;line-height:1.8;max-width:350px}.art-bottom{position:relative;z-index:1;color:#d4e4d7;font-size:12px}.art-pill{display:inline-flex;align-items:center;gap:8px;padding:9px 13px;border:1px solid #ffffff35;background:#ffffff12;border-radius:30px;font-size:11px;font-weight:750;letter-spacing:1px}.art-dot{width:8px;height:8px;border-radius:50%;background:#c9e5a9;box-shadow:0 0 0 5px #c9e5a920}.login-panel{padding:54px 52px;display:flex;flex-direction:column;justify-content:center}.login-panel .brand{margin-bottom:38px}.login-panel h1{font-size:30px;letter-spacing:-1px;margin:0 0 9px;color:#17352a}.intro{color:#78877b;font-size:14px;line-height:1.65;margin:0 0 27px}label{display:block;color:#304c3c;font-size:12px;font-weight:750;margin:17px 0}input,select{width:100%;padding:15px 16px;border:1px solid #dce5dc;border-radius:12px;margin-top:8px;font:inherit;font-size:14px;color:#17352a;background:#fbfcf9;outline:none}input:focus,select:focus{border-color:#5a956d;box-shadow:0 0 0 4px #5a956d18}button{background:#286044;color:white;border:0;border-radius:12px;padding:15px 18px;font-weight:800;font-size:14px;cursor:pointer;transition:transform .15s,background .15s,box-shadow .15s}button:hover{background:#1d5037;box-shadow:0 8px 18px #245b3f25;transform:translateY(-1px)}button:disabled{opacity:.6;cursor:wait;transform:none}.error{color:#a52c2c;font-size:13px;min-height:20px;margin:8px 0 12px}.muted{font-size:12px;color:#89958b;line-height:1.6}.wide{width:100%;margin-top:5px}.hidden{display:none!important}.dashboard-head{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:8px 2px 28px}.dashboard-head h1{font-size:30px;letter-spacing:-1px;margin:12px 0 4px}.dashboard-head p{margin:0;color:#7a897e;font-size:14px}.user-chip{display:flex;align-items:center;gap:12px;background:#fff;border:1px solid #e2e9df;border-radius:16px;padding:10px 14px}.user-avatar{width:38px;height:38px;border-radius:12px;background:#e6f0e2;color:#286044;display:grid;place-items:center;font-weight:900}.user-info b{display:block;font-size:12px}.user-info span{font-size:11px;color:#829084}.signout{padding:11px 15px;font-size:12px}.dashboard-card{background:#fff;border:1px solid #e2e9df;border-radius:24px;padding:28px;box-shadow:0 12px 34px #1e3e2910}.section-eyebrow{font-size:10px;letter-spacing:1.7px;font-weight:850;color:#568064}.dashboard-card h2{font-size:22px;letter-spacing:-.5px;margin:8px 0}.section-desc{color:#7a897e;font-size:13px;margin:0 0 23px}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.tile{background:linear-gradient(145deg,#fff,#fbfcf8);padding:19px;border:1px solid #e6ece3;border-radius:17px;min-height:135px;transition:transform .18s,border-color .18s,box-shadow .18s}.tile:hover{transform:translateY(-3px);border-color:#c8dbc8;box-shadow:0 12px 22px #1e3e2910}.tile-icon{width:36px;height:36px;border-radius:11px;background:#eaf2e6;color:#286044;display:grid;place-items:center;font-size:17px;margin-bottom:14px}.tile b{display:block;margin-bottom:6px;font-size:14px;color:#244333}.tile .muted{font-size:11px;color:#829084}.tag{color:#63856b;font-size:9px;font-weight:850;letter-spacing:1px}.staff{margin-top:18px}.staff table{width:100%;border-collapse:collapse}.staff td,.staff th{text-align:left;padding:13px;border-bottom:1px solid #edf1eb;font-size:13px}.staff th{font-size:11px;color:#728276;text-transform:uppercase;letter-spacing:.7px}.staff h2{font-size:20px}@media(max-width:760px){.wrap{padding:10px;min-height:100vh}.login{width:100%;min-height:calc(100vh - 20px);grid-template-columns:1fr;margin:0;border-radius:22px}.login-art{min-height:245px;padding:25px}.art-copy{margin-top:28px}.art-copy h2{font-size:32px}.art-copy p{font-size:13px;margin-bottom:8px}.art-bottom{font-size:10px}.login-panel{padding:30px 25px}.login-panel .brand{margin-bottom:27px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-head{align-items:flex-start;flex-direction:column}.dashboard-head h1{font-size:25px}.user-chip{width:100%;justify-content:space-between}}@media(max-width:420px){.grid{grid-template-columns:1fr}.dashboard-card{padding:20px}.login-art{min-height:220px}}

/* Hide the hosting notice injected by the platform proxy. */
body{padding-bottom:0!important}
div[style*="z-index:2147483647"]{display:none!important}
.staff-tools{display:grid;gap:22px}.staff-form,.staff-directory{border:1px solid #e6ece3;border-radius:17px;padding:20px;background:#fcfdfb}.staff-form h3,.staff-directory h3{margin:0 0 12px;font-size:15px}.staff-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}.staff-fields label{margin:10px 0}.staff-form button{margin-top:5px}.table-wrap{overflow-x:auto}.staff-directory table{min-width:720px}.staff-directory td,.staff-directory th{vertical-align:middle}.staff-directory select{margin:0;min-width:170px;padding:9px 10px;font-size:12px}.status{display:inline-flex;padding:5px 9px;border-radius:20px;font-size:10px;font-weight:800}.status.on{background:#e8f4e8;color:#286044}.status.off{background:#fbeceb;color:#a52c2c}.row-actions{display:flex;gap:6px;flex-wrap:wrap}.small-btn{padding:8px 10px;font-size:10px;border-radius:8px;white-space:nowrap}.danger-btn{background:#a94442}.danger-btn:hover{background:#8c302f}@media(max-width:600px){.staff-fields{grid-template-columns:1fr}.staff-form,.staff-directory{padding:15px}}\n/* Navigation and strict footer cleanup */
footer,.footer,[class*="footer"],#footer{display:none!important}
.app-shell{display:grid;grid-template-columns:252px minmax(0,1fr);gap:22px;align-items:stretch;min-height:calc(100vh - 190px)}
.sidebar{position:sticky;top:18px;align-self:stretch;min-height:calc(100vh - 220px);background:linear-gradient(155deg,#102b50 0%,#174675 55%,#23659a 100%);border:1px solid #244f78;border-radius:22px;padding:18px;box-shadow:0 16px 36px #102b5030;color:#f5f8fc}
.sidebar-brand{display:flex;align-items:center;gap:10px;padding:5px 5px 18px;border-bottom:1px solid #ffffff24;margin-bottom:14px;color:#f4f8fc;font-size:11px;font-weight:850;letter-spacing:1px}
.sidebar-brand .brandmark{background:#ffffff18;color:#f5f8f1;box-shadow:inset 0 0 0 1px #ffffff25}
.nav-caption{font-size:9px;font-weight:850;letter-spacing:1.5px;color:#b9cde2;padding:10px 10px 8px}
.nav-list{display:grid;gap:5px}
.nav-item{display:flex;align-items:center;gap:11px;width:100%;text-align:left;background:transparent;color:#e1edf8;border-radius:11px;padding:11px 12px;font-size:12px;font-weight:700;box-shadow:none}
.nav-item:hover{background:#ffffff16;color:#fff;box-shadow:none;transform:none}
.nav-item.active{background:#e5effb;color:#153e68;box-shadow:inset 3px 0 #7fb4e6}
.nav-symbol{width:24px;height:24px;display:grid;place-items:center;background:#ffffff18;color:#e8f1fb;border-radius:8px;font-size:13px}
.nav-item.active .nav-symbol{background:#d2e5f7;color:#153e68}
.content-area{min-width:0}
.module-view{background:#fff;border:1px solid #e2e9df;border-radius:24px;padding:30px;min-height:320px;box-shadow:0 12px 34px #1e3e2910}
.module-view h2{font-size:25px;margin:9px 0}.module-view p{color:#7a897e;font-size:14px;line-height:1.65}
.module-status{display:inline-flex;padding:7px 10px;border-radius:20px;background:#f2f4e9;color:#65734d;font-size:10px;font-weight:850;letter-spacing:1px}
.mobile-nav-title{display:none}
@media(max-width:850px){.app-shell{grid-template-columns:1fr;gap:14px;min-height:0}.sidebar{position:relative;top:auto;min-height:0;padding:12px}.sidebar-brand{display:none}.nav-caption{padding:5px 7px}.nav-list{display:flex;overflow-x:auto;padding-bottom:3px;scrollbar-width:thin}.nav-item{width:auto;white-space:nowrap;flex:0 0 auto;padding:9px 11px}.nav-item.active{box-shadow:inset 0 -3px #7fb4e6}.nav-symbol{display:none}.mobile-nav-title{display:block;font-size:10px;color:#849287;font-weight:800;letter-spacing:1px;padding:2px 7px 8px}.module-view{padding:22px}.dashboard-head{padding-bottom:18px}.content-area,.dashboard-card{width:100%;min-width:0}}

/* Brighter, more polished navigation typography */
.nav-caption{color:#d8eaff;font-size:10px;font-weight:900;letter-spacing:1.9px;text-shadow:0 1px 8px #8bc8ff35}
.nav-item{font-family:Inter,"Manrope","Segoe UI",sans-serif;font-size:13px;font-weight:800;letter-spacing:.15px;line-height:1.35;color:#f2f8ff;text-shadow:0 1px 7px #b8dcff25;padding:12px 13px}
.nav-item:hover{color:#fff;background:linear-gradient(90deg,#ffffff24,#ffffff12)}
.nav-item.active{color:#10365e;background:linear-gradient(100deg,#f0f8ff,#cfe7ff);font-weight:900;text-shadow:none;box-shadow:inset 3px 0 #55b8ff,0 5px 16px #071d3638}
.nav-symbol{color:#f4faff;background:#ffffff25}
.nav-item.active .nav-symbol{color:#10365e;background:#b9dcfb}
@media(max-width:850px){.nav-item{font-size:13px;font-weight:850;padding:10px 13px}.nav-caption{font-size:10px}}

</style></head><body><main class="wrap"><section id="login" class="card login"><div class="login-art"><div class="brand" style="color:#fff"><span class="brandmark" style="background:#ffffff18;color:#fff;box-shadow:inset 0 0 0 1px #ffffff30">BD</span><span>BLESSED DAIRIES LTD</span></div><div class="art-copy"><div class="art-pill"><span class="art-dot"></span> OPERATIONS · PEOPLE · GROWTH</div><h2>Better systems.<br>Stronger dairy.</h2><p>A central workspace for managing dairy operations, teams and business performance.</p></div><div class="art-bottom">A smarter way to manage every part of the dairy business.</div></div><div class="login-panel"><div class="brand"><span class="brandmark">BD</span><span>MANAGEMENT PORTAL</span></div><h1 id="heading">Welcome back</h1><p id="intro" class="intro">Sign in securely to continue to your management workspace.</p><form id="form"><div id="namebox" class="hidden"><label>Full name<input id="fullname" autocomplete="name" placeholder="Enter your full name"></label></div><label>Username<input id="username" required minlength="3" maxlength="80" autocomplete="username" placeholder="Your username"></label><label>Password<input id="password" type="password" required minlength="1" autocomplete="current-password" placeholder="Enter your password"></label><div id="rolebox" class="hidden"><label>Position<select id="role">\${roles.map(r=>"<option>"+r+"</option>").join("")}</select></label></div><div id="error" class="error" role="alert"></div><button id="submit" class="wide">Checking account setup…</button></form><p class="muted" style="margin-top:19px">Secure access for authorised BLESSED DAIRIES LTD personnel.</p></div></section>
<section id="dashboard" class="hidden"><div class="dashboard-head"><div><div class="brand"><span class="brandmark">BD</span><span>BLESSED DAIRIES LTD</span></div><h1>Management workspace</h1><p id="welcome"></p></div><div class="user-chip"><div class="user-avatar">BD</div><div class="user-info"><b>Signed in</b><span>Authorised staff access</span></div><button id="logout" class="signout">Sign out</button></div></div><div class="app-shell"><aside class="sidebar"><div class="sidebar-brand"><span class="brandmark">BD</span><span>DAIRY MANAGEMENT</span></div><div class="mobile-nav-title">MENU · SELECT A DEPARTMENT</div><div class="nav-caption">WORKSPACE</div><div class="nav-list" id="navlist"></div></aside><div class="content-area"><div id="view" class="dashboard-card"></div><section id="staff" class="dashboard-card staff hidden"><h2>Staff & access</h2><p class="section-desc">Staff account directory.</p><div id="stafflist"></div></section></div></div></section></section></section></main>
<script nonce="${nonce}">
/* Remove the BasicDeploy proxy notice if it is inserted before or after this app's HTML. */
(()=>{const clean=()=>document.querySelectorAll('div[style*="z-index:2147483647"]').forEach(el=>{if((el.textContent||"").includes("This app is user-hosted on")&&el.querySelector('a[href*="basicdeploy.com"]'))el.remove()});const observer=new MutationObserver(clean);observer.observe(document.documentElement,{childList:true,subtree:true});clean();document.addEventListener("DOMContentLoaded",clean)})();
const $=id=>document.getElementById(id);let setup=false,setupReady=false,currentUser=null;const roles=["Managing Director","Director of Administration and Finance","Production Manager","Milk Grader","Quality Control Manager","Production Supervisor","Packing Supervisor","Stock Manager","Sales and Marketing Manager","Secretary","Dispatch Products Manager"];const access={"Managing Director":"all","Director of Administration and Finance":"all","Production Manager":[2,3,4,5,6],"Milk Grader":[2],"Quality Control Manager":[2,3],"Production Supervisor":[3],"Packing Supervisor":[4],"Stock Manager":[5,6],"Sales and Marketing Manager":[8,9],"Secretary":[0,1,7,8,11],"Dispatch Products Manager":[6,7]};const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));const canOpen=i=>!!currentUser&&(access[currentUser.role]==="all"||access[currentUser.role]?.includes(Number(i)));const modules=[["Farmers","Registration, deliveries and farmer accounts"],["MCCs & Transporters","Collection centres, vehicles and routes"],["Milk Reception","Measurement, grading and quality checks"],["Production","Processing plans, batches and yields"],["Packing","Packaging operations and finished goods"],["Raw Materials & Inventory","Suppliers, stores and stock control"],["Storage","Warehouses, transfers and expiry"],["Dispatch","Orders, loading and delivery records"],["Sales & Marketing","Customers, pricing and sales performance"],["Customers","Accounts, invoices and statements"],["Finance","Cashbook, ledgers, payables and receivables"],["Reports & Audit","Management reports and accountability"]];
const symbols=["♧","⌖","◉","⚙","▣","▤","▥","➜","↗","♙","＄","▦"];
function renderView(index){
  const view=$("view");
  if(index==="overview"){
    view.innerHTML='<span class="section-eyebrow">YOUR BUSINESS AT A GLANCE</span><h2>Departments & operations</h2><p class="section-desc">Choose a department from the menu to open its workspace.</p><div class="grid" id="modules"></div>';
    $("modules").innerHTML=modules.map((m,i)=>({m,i})).filter(x=>canOpen(x.i)).map(({m,i})=>'<article class="tile" data-open="'+i+'" role="button" tabindex="0"><div class="tile-icon">'+symbols[i]+'</div><span class="tag">DEPARTMENT 0'+(i+1)+'</span><b>'+m[0]+'</b><span class="muted">'+m[1]+'</span></article>').join("");
    view.querySelectorAll("[data-open]").forEach(el=>{const go=()=>selectView(el.dataset.open);el.addEventListener("click",go);el.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();go()}})});
  }else if(index==="staff"){
    view.innerHTML='<span class="section-eyebrow">PEOPLE & PERMISSIONS</span><h2>Staff & access</h2><p class="section-desc">Create staff accounts, assign positions and control account access.</p><div class="staff-tools"><form id="staffform" class="staff-form"><h3>Add a staff member</h3><div class="staff-fields"><label>Full name<input id="staffname" required maxlength="120" placeholder="Staff member name"></label><label>Username<input id="staffusername" required minlength="3" maxlength="80" placeholder="Unique username"></label><label>Temporary password<input id="staffpassword" type="password" required minlength="12" placeholder="At least 12 characters"></label><label>Position<select id="staffrole">'+roles.map(r=>'<option>'+esc(r)+'</option>').join('')+'</select></label></div><div id="stafferror" class="error"></div><button id="staffsubmit" type="submit">Create staff account</button></form><div class="staff-directory"><h3>Staff directory</h3><div id="stafflist">Loading staff accounts…</div></div></div>';
    bindStaffForm();
  }else{
    const m=modules[Number(index)];
    if(!m)return;
    view.innerHTML='<span class="section-eyebrow">DEPARTMENT WORKSPACE</span><h2>'+m[0]+'</h2><p>'+m[1]+'.</p><div class="module-view"><span class="module-status">FOUNDATION STAGE</span><h2>'+m[0]+'</h2><p>This department is listed in the system navigation. Its working screens, records and reports will be implemented and tested in its development stage.</p></div>';
  }
}
function selectView(index){
  if(index!=="overview"&&index!=="staff"&&!canOpen(index))return;
  if(index==="staff"&&!["Managing Director","Director of Administration and Finance"].includes(currentUser?.role))return;
  $("staff").classList.add("hidden");
  document.querySelectorAll(".nav-item").forEach(el=>el.classList.toggle("active",el.dataset.view===String(index)));
  renderView(index);
}
function buildNavigation(user){
  const items=[["overview","⌂","Overview"],...modules.map((m,i)=>[String(i),symbols[i],m[0]]).filter(x=>canOpen(x[0]))];
  if(["Managing Director","Director of Administration and Finance"].includes(user.role))items.push(["staff","♙","Staff & Access"]);
  $("navlist").innerHTML=items.map(x=>'<button type="button" class="nav-item" data-view="'+x[0]+'"><span class="nav-symbol">'+x[1]+'</span><span>'+x[2]+'</span></button>').join("");
  $("navlist").querySelectorAll(".nav-item").forEach(el=>el.addEventListener("click",()=>selectView(el.dataset.view)));
  selectView("overview");
}
async function call(path,opts={}){const r=await fetch("/api"+path,{credentials:"same-origin",headers:{"Content-Type":"application/json","X-Requested-With":"XMLHttpRequest"},...opts});const d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d}
async function refresh(){try{const d=await call("/me");show(d.user)}catch{await checkSetup()}}
function show(u){currentUser=u;$("login").classList.add("hidden");$("dashboard").classList.remove("hidden");$("welcome").textContent="Signed in as "+u.fullName+" · "+u.role;buildNavigation(u)}
async function checkSetup(){try{const d=await call("/setup-status");setup=!d.hasAdmin;$("heading").textContent=setup?"Create your administrator account":"Welcome back";$("intro").textContent=setup?"Set up secure administrator access to your management workspace.":"Sign in securely to continue to your management workspace.";$("namebox").classList.toggle("hidden",!setup);$("rolebox").classList.add("hidden");$("password").minLength=setup?12:1;$("password").placeholder=setup?"At least 12 characters":"Enter your password";$("submit").textContent=setup?"Create administrator":"Sign in"}catch(e){$("error").textContent="Cannot connect to the server. Please try again.";$("submit").textContent="Try again"}finally{setupReady=true;$("submit").disabled=false}}
$("form").onsubmit=async e=>{e.preventDefault();if(!setupReady){$("error").textContent="Please wait while account setup is checked.";return;}if($("submit").disabled)return;$("error").textContent="";$("submit").disabled=true;try{const body={username:$("username").value,password:$("password").value};if(setup){body.fullName=$("fullname").value;body.role="Managing Director";const d=await call("/setup",{method:"POST",body:JSON.stringify(body)});show(d.user)}else{const d=await call("/login",{method:"POST",body:JSON.stringify(body)});show(d.user)}}catch(e){$("error").textContent=e.message}finally{$("submit").disabled=false}};
$("logout").onclick=async()=>{await call("/logout",{method:"POST"}).catch(()=>{});$("dashboard").classList.add("hidden");$("login").classList.remove("hidden");await checkSetup()};
async function loadStaff(){const host=$("stafflist");if(!host)return;try{const d=await call("/staff");if(!d.staff.length){host.innerHTML='<p class="muted">No staff accounts found.</p>';return}host.innerHTML='<div class="table-wrap"><table><thead><tr><th>Staff member</th><th>Username</th><th>Position</th><th>Status</th><th>Actions</th></tr></thead><tbody>'+d.staff.map(s=>'<tr><td>'+esc(s.fullName)+'</td><td>'+esc(s.username)+'</td><td><select class="role-change" data-id="'+s.id+'" aria-label="Change role for '+esc(s.fullName)+'">'+roles.map(r=>'<option '+(r===s.role?'selected':'')+'>'+esc(r)+'</option>').join('')+'</select></td><td><span class="status '+(s.active?'on':'off')+'">'+(s.active?'Active':'Inactive')+'</span></td><td><div class="row-actions"><button type="button" class="small-btn password-btn" data-id="'+s.id+'">Set password</button><button type="button" class="small-btn '+(s.active?'danger-btn':'')+' toggle-btn" data-id="'+s.id+'" data-active="'+s.active+'">'+(s.active?'Deactivate':'Activate')+'</button></div></td></tr>').join('')+'</tbody></table></div>';host.querySelectorAll('.role-change').forEach(el=>el.addEventListener('change',()=>updateStaff(el.dataset.id,{role:el.value})));host.querySelectorAll('.toggle-btn').forEach(el=>el.addEventListener('click',()=>updateStaff(el.dataset.id,{active:el.dataset.active!=="true"})));host.querySelectorAll('.password-btn').forEach(el=>el.addEventListener('click',()=>setStaffPassword(el.dataset.id)));}catch(e){host.innerHTML='<p class="error">'+esc(e.message)+'</p>'}}
function bindStaffForm(){const form=$("staffform");if(!form)return;form.onsubmit=async e=>{e.preventDefault();const btn=$("staffsubmit"),err=$("stafferror");btn.disabled=true;err.textContent="";try{await call("/staff",{method:"POST",body:JSON.stringify({fullName:$("staffname").value,username:$("staffusername").value,password:$("staffpassword").value,role:$("staffrole").value})});form.reset();await loadStaff();err.style.color="#286044";err.textContent="Staff account created successfully."}catch(e){err.style.color="#a52c2c";err.textContent=e.message}finally{btn.disabled=false}};loadStaff()}
async function updateStaff(id,changes){try{await call("/staff/"+encodeURIComponent(id),{method:"PATCH",body:JSON.stringify(changes)});await loadStaff()}catch(e){alert(e.message);await loadStaff()}}
async function setStaffPassword(id){const password=prompt("Enter a new temporary password (at least 12 characters). Do not share it.");if(password===null)return;if(password.length<12){alert("Use at least 12 characters.");return}try{await call("/staff/"+encodeURIComponent(id)+"/password",{method:"POST",body:JSON.stringify({password})});alert("Password updated. Give the new password directly to the staff member.");}catch(e){alert(e.message)}}
refresh();
</script></body></html>`;
}
app.get("/",(req,res)=>{res.set("Cache-Control","no-store, no-cache, must-revalidate, proxy-revalidate");res.set("Pragma","no-cache");res.set("Expires","0");res.type("html").send(page(req.cspNonce))});
app.get("/health",async(req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,service:"blessed-dairies",version:"0.0.1"})}catch{res.status(503).json({ok:false})}});
app.get("/api/setup-status",async(req,res)=>{const r=await pool.query("SELECT COUNT(*)::int AS n FROM staff");res.json({hasAdmin:r.rows[0].n>0})});
app.post("/api/setup",async(req,res)=>{const {fullName,username,password}=req.body||{};if(typeof fullName!=="string"||fullName.trim().length<2||fullName.length>120||typeof username!=="string"||username.trim().length<3||username.length>80||typeof password!=="string"||password.length<12||password.length>200)return res.status(400).json({error:"Enter a valid name, username and a password of at least 12 characters."});const c=await pool.connect();try{await c.query("BEGIN");await c.query("SELECT pg_advisory_xact_lock(741852963)");const n=await c.query("SELECT COUNT(*)::int AS n FROM staff");if(n.rows[0].n)throw Error("Initial administrator already exists.");const hash=await hashPassword(password);const r=await c.query("INSERT INTO staff(full_name,username,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,full_name,username,role,session_version",[fullName.trim(),username.trim(),hash,"Managing Director"]);await c.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'initial_admin_created')",[r.rows[0].id]);await c.query("COMMIT");const user={id:r.rows[0].id,fullName:r.rows[0].full_name,username:r.rows[0].username,role:r.rows[0].role};res.cookie("bd_session",jwt.sign({id:user.id,sv:r.rows[0].session_version},jwtSecret,{expiresIn:"8h",algorithm:JWT_ALGORITHM}),cookieOptions).json({ok:true,user})}catch(e){await c.query("ROLLBACK");res.status(e.message.includes("already exists")?409:e.code==="23505"?409:400).json({error:e.code==="23505"?"That username is already in use.":e.message.includes("already exists")?e.message:"Could not complete administrator setup."})}finally{c.release()}});
app.post("/api/login",async(req,res)=>{
  const username=String(req.body?.username||"").trim();
  const password=String(req.body?.password||"");
  if(!username||!password||username.length>80||password.length>200)return res.status(401).json({error:"Invalid username or password."});
  const c=await pool.connect();
  try {
    await c.query("BEGIN");
    const r=await c.query("SELECT * FROM staff WHERE LOWER(BTRIM(username))=LOWER($1) AND active=TRUE FOR UPDATE",[username]);
    if(!r.rowCount||!await verifyPassword(password,r.rows[0].password_hash)){
      await c.query("ROLLBACK");
      return res.status(401).json({error:"Invalid username or password."});
    }
    const u=r.rows[0];
    if(!u.password_hash.startsWith("$bd-scrypt$")){
      const upgradedHash=await hashPassword(password);
      await c.query("UPDATE staff SET password_hash=$1 WHERE id=$2",[upgradedHash,u.id]);
    }
    await c.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_in')",[u.id]);
    await c.query("COMMIT");
    const user={id:u.id,fullName:u.full_name,username:u.username,role:u.role};
    res.cookie("bd_session",jwt.sign({id:u.id,sv:u.session_version},jwtSecret,{expiresIn:"8h",algorithm:JWT_ALGORITHM}),cookieOptions).json({ok:true,user});
  } catch(e) {
    try { await c.query("ROLLBACK"); } catch {}
    console.error("Login processing failed", e.message);
    if (!res.headersSent) res.status(500).json({error:"Sign-in could not be completed. Please try again."});
  } finally { c.release(); }
});
async function requireAuth(req,res,next){try{const token=jwt.verify(req.cookies.bd_session,jwtSecret,{algorithms:[JWT_ALGORITHM]});const r=await pool.query("SELECT id,full_name,username,role,active,session_version FROM staff WHERE id=$1",[token.id]);if(!r.rowCount||!r.rows[0].active||Number(token.sv)!==Number(r.rows[0].session_version))return res.status(401).json({error:"Your session has expired. Please sign in again."});const u=r.rows[0];req.user={id:u.id,fullName:u.full_name,username:u.username,role:u.role};next()}catch{return res.status(401).json({error:"Please sign in."})}}
function requireAdmin(req,res,next){if(!["Managing Director","Director of Administration and Finance"].includes(req.user?.role))return res.status(403).json({error:"Not permitted."});next()}
app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.user}));
app.post("/api/logout",async(req,res)=>{try{const token=jwt.verify(req.cookies.bd_session,jwtSecret,{algorithms:[JWT_ALGORITHM]});await pool.query("UPDATE staff SET session_version=session_version+1 WHERE id=$1",[token.id]);await pool.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_out')",[token.id])}catch{}res.clearCookie("bd_session",{...cookieOptions,maxAge:undefined}).json({ok:true})});
app.get("/api/staff",requireAuth,requireAdmin,async(req,res)=>{const u=req.user;const r=await pool.query("SELECT id,full_name,username,role,active FROM staff ORDER BY active DESC,full_name");res.json({staff:r.rows.map(x=>({id:x.id,fullName:x.full_name,username:x.username,role:x.role,active:x.active}))})});
app.post("/api/staff",requireAuth,requireAdmin,async(req,res)=>{const actor=req.user;const fullName=String(req.body?.fullName||"").trim(),username=String(req.body?.username||"").trim(),password=String(req.body?.password||""),role=String(req.body?.role||"");if(fullName.length<2||fullName.length>120||username.length<3||username.length>80||password.length<12||password.length>200||!roles.includes(role))return res.status(400).json({error:"Enter a valid name, username, password (at least 12 characters) and position."});if(["Managing Director","Director of Administration and Finance"].includes(role)&&actor.role!=="Managing Director")return res.status(403).json({error:"Only the Managing Director can assign this position."});try{const exists=await pool.query("SELECT 1 FROM staff WHERE LOWER(username)=LOWER($1)",[username]);if(exists.rowCount)return res.status(409).json({error:"That username is already in use."});const hash=await hashPassword(password);const r=await pool.query("INSERT INTO staff(full_name,username,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id",[fullName,username,hash,role]);await pool.query("INSERT INTO audit_log(actor_id,action,details) VALUES($1,'staff_created',$2)",[actor.id,JSON.stringify({staffId:r.rows[0].id,role})]);res.status(201).json({ok:true,id:r.rows[0].id})}catch(e){if(e.code==="23505")return res.status(409).json({error:"That username is already in use."});res.status(500).json({error:"Could not create the staff account."})}});
app.patch("/api/staff/:id",requireAuth,requireAdmin,async(req,res)=>{const actor=req.user;const id=Number(req.params.id),role=req.body?.role,active=req.body?.active;if(!Number.isSafeInteger(id)||id<1||(role!==undefined&&!roles.includes(role))||(active!==undefined&&typeof active!=="boolean")||(role===undefined&&active===undefined))return res.status(400).json({error:"Invalid staff update."});const found=await pool.query("SELECT id,role,active FROM staff WHERE id=$1",[id]);if(!found.rowCount)return res.status(404).json({error:"Staff account not found."});const target=found.rows[0];if(["Managing Director","Director of Administration and Finance"].includes(target.role)&&actor.role!=="Managing Director")return res.status(403).json({error:"Only the Managing Director can change these accounts."});if(String(actor.id)===String(id)&&(active===false||(role&&role!==actor.role)))return res.status(400).json({error:"You cannot deactivate your own account or change your own position."});if(role&&["Managing Director","Director of Administration and Finance"].includes(role)&&actor.role!=="Managing Director")return res.status(403).json({error:"Only the Managing Director can assign this position."});const nextRole=role||target.role,nextActive=typeof active==="boolean"?active:target.active;if(target.role==="Managing Director"&&target.active&&(!nextActive||nextRole!=="Managing Director")){const others=await pool.query("SELECT COUNT(*)::int AS n FROM staff WHERE role='Managing Director' AND active=TRUE AND id<>$1",[id]);if(others.rows[0].n===0)return res.status(400).json({error:"At least one active Managing Director account must remain."})}await pool.query("UPDATE staff SET role=$1,active=$2,session_version=session_version+1 WHERE id=$3",[nextRole,nextActive,id]);await pool.query("INSERT INTO audit_log(actor_id,action,details) VALUES($1,'staff_updated',$2)",[actor.id,JSON.stringify({staffId:id,role:nextRole,active:nextActive})]);res.json({ok:true})});
app.post("/api/staff/:id/password",requireAuth,requireAdmin,async(req,res)=>{const actor=req.user;const id=Number(req.params.id),password=String(req.body?.password||"");if(!Number.isSafeInteger(id)||id<1||password.length<12||password.length>200)return res.status(400).json({error:"Enter a password of at least 12 characters."});const found=await pool.query("SELECT id FROM staff WHERE id=$1",[id]);if(!found.rowCount)return res.status(404).json({error:"Staff account not found."});const hash=await hashPassword(password);await pool.query("UPDATE staff SET password_hash=$1,session_version=session_version+1 WHERE id=$2",[hash,id]);await pool.query("INSERT INTO audit_log(actor_id,action,details) VALUES($1,'staff_password_reset',$2)",[actor.id,JSON.stringify({staffId:id})]);res.json({ok:true})});
app.use((req,res)=>res.status(404).json({error:"Not found."}));
app.use((err,req,res,next)=>{console.error("Request failed",err.message);if(res.headersSent)return next(err);res.status(500).json({error:"An unexpected server error occurred."})});
init().then(()=>app.listen(port,"0.0.0.0",()=>console.log("Blessed Dairies listening on "+port))).catch(e=>{console.error("Startup failed",e.message);process.exit(1)});

import express from "express";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import crypto from "node:crypto";

const app = express();
const port = Number(process.env.PORT || 8080);
const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, connectionTimeoutMillis: 10000 });
const jwtSecret = process.env.JWT_SECRET || crypto.createHash("sha256").update("blessed-dairies-session-v1:" + process.env.DATABASE_URL).digest("hex");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "32kb" }));
app.use(cookieParser());
app.use("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));

const roles = ["Managing Director","Director of Administration and Finance","Production Manager","Milk Grader","Quality Control Manager","Production Supervisor","Packing Supervisor","Stock Manager","Sales and Marketing Manager","Secretary","Dispatch Products Manager"];
async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS staff (
    id BIGSERIAL PRIMARY KEY, full_name VARCHAR(120) NOT NULL,
    username VARCHAR(80) UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role VARCHAR(80) NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY, actor_id BIGINT, action VARCHAR(80) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}
const cookieOptions = { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 8 * 60 * 60 * 1000 };
function auth(req,res,next) {
  try { req.user = jwt.verify(req.cookies.bd_session, jwtSecret); next(); }
  catch { res.status(401).json({ error: "Please sign in." }); }
}
function page() {
return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BLESSED DAIRIES LTD Management System</title><style>
:root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:#17352a;background:#f4f6ef}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 8% 8%,#e5efdf 0,transparent 32%),#f4f6ef}.wrap{width:min(1180px,100%);margin:0 auto;padding:34px 26px}.brand{display:flex;align-items:center;gap:12px;color:#245b3f;font-size:12px;font-weight:850;letter-spacing:2px}.brandmark{width:42px;height:42px;display:grid;place-items:center;border-radius:14px;background:#e4efdf;color:#245b3f;font-size:17px;font-weight:900}.login{max-width:970px;min-height:590px;margin:5vh auto;display:grid;grid-template-columns:1.02fr .98fr;padding:0;overflow:hidden;border:1px solid #e3e9de;border-radius:28px;background:#fff;box-shadow:0 28px 80px #173b2518}.login-art{position:relative;display:flex;flex-direction:column;justify-content:space-between;padding:42px;background:linear-gradient(145deg,#173e2d,#286044 58%,#4c8057);color:#fff;overflow:hidden}.login-art:before,.login-art:after{content:"";position:absolute;border:1px solid #ffffff20;border-radius:50%;width:380px;height:380px;right:-155px;top:90px}.login-art:after{width:260px;height:260px;right:-95px;top:150px}.art-copy{position:relative;z-index:1;margin-top:55px}.art-copy h2{font-size:clamp(32px,4vw,48px);line-height:1.08;letter-spacing:-1.8px;margin:0 0 18px;max-width:390px}.art-copy p{color:#d7e8d9;font-size:15px;line-height:1.8;max-width:350px}.art-bottom{position:relative;z-index:1;color:#d4e4d7;font-size:12px}.art-pill{display:inline-flex;align-items:center;gap:8px;padding:9px 13px;border:1px solid #ffffff35;background:#ffffff12;border-radius:30px;font-size:11px;font-weight:750;letter-spacing:1px}.art-dot{width:8px;height:8px;border-radius:50%;background:#c9e5a9;box-shadow:0 0 0 5px #c9e5a920}.login-panel{padding:54px 52px;display:flex;flex-direction:column;justify-content:center}.login-panel .brand{margin-bottom:38px}.login-panel h1{font-size:30px;letter-spacing:-1px;margin:0 0 9px;color:#17352a}.intro{color:#78877b;font-size:14px;line-height:1.65;margin:0 0 27px}label{display:block;color:#304c3c;font-size:12px;font-weight:750;margin:17px 0}input,select{width:100%;padding:15px 16px;border:1px solid #dce5dc;border-radius:12px;margin-top:8px;font:inherit;font-size:14px;color:#17352a;background:#fbfcf9;outline:none}input:focus,select:focus{border-color:#5a956d;box-shadow:0 0 0 4px #5a956d18}button{background:#286044;color:white;border:0;border-radius:12px;padding:15px 18px;font-weight:800;font-size:14px;cursor:pointer;transition:transform .15s,background .15s,box-shadow .15s}button:hover{background:#1d5037;box-shadow:0 8px 18px #245b3f25;transform:translateY(-1px)}button:disabled{opacity:.6;cursor:wait;transform:none}.error{color:#a52c2c;font-size:13px;min-height:20px;margin:8px 0 12px}.muted{font-size:12px;color:#89958b;line-height:1.6}.wide{width:100%;margin-top:5px}.hidden{display:none!important}.dashboard-head{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:8px 2px 28px}.dashboard-head h1{font-size:30px;letter-spacing:-1px;margin:12px 0 4px}.dashboard-head p{margin:0;color:#7a897e;font-size:14px}.user-chip{display:flex;align-items:center;gap:12px;background:#fff;border:1px solid #e2e9df;border-radius:16px;padding:10px 14px}.user-avatar{width:38px;height:38px;border-radius:12px;background:#e6f0e2;color:#286044;display:grid;place-items:center;font-weight:900}.user-info b{display:block;font-size:12px}.user-info span{font-size:11px;color:#829084}.signout{padding:11px 15px;font-size:12px}.dashboard-card{background:#fff;border:1px solid #e2e9df;border-radius:24px;padding:28px;box-shadow:0 12px 34px #1e3e2910}.section-eyebrow{font-size:10px;letter-spacing:1.7px;font-weight:850;color:#568064}.dashboard-card h2{font-size:22px;letter-spacing:-.5px;margin:8px 0}.section-desc{color:#7a897e;font-size:13px;margin:0 0 23px}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.tile{background:linear-gradient(145deg,#fff,#fbfcf8);padding:19px;border:1px solid #e6ece3;border-radius:17px;min-height:135px;transition:transform .18s,border-color .18s,box-shadow .18s}.tile:hover{transform:translateY(-3px);border-color:#c8dbc8;box-shadow:0 12px 22px #1e3e2910}.tile-icon{width:36px;height:36px;border-radius:11px;background:#eaf2e6;color:#286044;display:grid;place-items:center;font-size:17px;margin-bottom:14px}.tile b{display:block;margin-bottom:6px;font-size:14px;color:#244333}.tile .muted{font-size:11px;color:#829084}.tag{color:#63856b;font-size:9px;font-weight:850;letter-spacing:1px}.staff{margin-top:18px}.staff table{width:100%;border-collapse:collapse}.staff td,.staff th{text-align:left;padding:13px;border-bottom:1px solid #edf1eb;font-size:13px}.staff th{font-size:11px;color:#728276;text-transform:uppercase;letter-spacing:.7px}.staff h2{font-size:20px}@media(max-width:760px){.wrap{padding:16px}.login{grid-template-columns:1fr;margin:2vh auto;border-radius:22px}.login-art{min-height:245px;padding:25px}.art-copy{margin-top:28px}.art-copy h2{font-size:32px}.art-copy p{font-size:13px;margin-bottom:8px}.art-bottom{font-size:10px}.login-panel{padding:30px 25px}.login-panel .brand{margin-bottom:27px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-head{align-items:flex-start;flex-direction:column}.dashboard-head h1{font-size:25px}.user-chip{width:100%;justify-content:space-between}}@media(max-width:420px){.grid{grid-template-columns:1fr}.dashboard-card{padding:20px}.login-art{min-height:220px}}

/* Hide the hosting notice injected by the platform proxy. */
body{padding-bottom:0!important}
div[style*="z-index:2147483647"]{display:none!important}
/* Navigation and strict footer cleanup */
footer,.footer,[class*="footer"],#footer{display:none!important}
.app-shell{display:grid;grid-template-columns:252px minmax(0,1fr);gap:22px;align-items:start}
.sidebar{position:sticky;top:18px;background:#fff;border:1px solid #e2e9df;border-radius:22px;padding:18px;box-shadow:0 12px 30px #1e3e290d}
.sidebar-brand{display:flex;align-items:center;gap:10px;padding:5px 5px 18px;border-bottom:1px solid #edf1eb;margin-bottom:14px;color:#245b3f;font-size:11px;font-weight:850;letter-spacing:1px}
.nav-caption{font-size:9px;font-weight:850;letter-spacing:1.5px;color:#8a998d;padding:10px 10px 8px}
.nav-list{display:grid;gap:5px}
.nav-item{display:flex;align-items:center;gap:11px;width:100%;text-align:left;background:transparent;color:#53675a;border-radius:11px;padding:11px 12px;font-size:12px;font-weight:700;box-shadow:none}
.nav-item:hover{background:#f0f5ed;color:#245b3f;box-shadow:none;transform:none}
.nav-item.active{background:#eaf2e6;color:#245b3f;box-shadow:inset 3px 0 #3f8053}
.nav-symbol{width:24px;height:24px;display:grid;place-items:center;background:#f0f4ee;border-radius:8px;font-size:13px}
.nav-item.active .nav-symbol{background:#dcebd8}
.content-area{min-width:0}
.module-view{background:#fff;border:1px solid #e2e9df;border-radius:24px;padding:30px;min-height:320px;box-shadow:0 12px 34px #1e3e2910}
.module-view h2{font-size:25px;margin:9px 0}.module-view p{color:#7a897e;font-size:14px;line-height:1.65}
.module-status{display:inline-flex;padding:7px 10px;border-radius:20px;background:#f2f4e9;color:#65734d;font-size:10px;font-weight:850;letter-spacing:1px}
.mobile-nav-title{display:none}
@media(max-width:850px){.app-shell{grid-template-columns:1fr;gap:14px}.sidebar{position:relative;top:auto;padding:12px}.sidebar-brand{display:none}.nav-caption{padding:5px 7px}.nav-list{display:flex;overflow-x:auto;padding-bottom:3px;scrollbar-width:thin}.nav-item{width:auto;white-space:nowrap;flex:0 0 auto;padding:9px 11px}.nav-item.active{box-shadow:inset 0 -3px #3f8053}.nav-symbol{display:none}.mobile-nav-title{display:block;font-size:10px;color:#849287;font-weight:800;letter-spacing:1px;padding:2px 7px 8px}.module-view{padding:22px}.dashboard-head{padding-bottom:18px}}
</style></head><body><main class="wrap"><section id="login" class="card login"><div class="login-art"><div class="brand" style="color:#fff"><span class="brandmark" style="background:#ffffff18;color:#fff;box-shadow:inset 0 0 0 1px #ffffff30">BD</span><span>BLESSED DAIRIES LTD</span></div><div class="art-copy"><div class="art-pill"><span class="art-dot"></span> OPERATIONS · PEOPLE · GROWTH</div><h2>Better systems.<br>Stronger dairy.</h2><p>A central workspace for managing dairy operations, teams and business performance.</p></div><div class="art-bottom">A smarter way to manage every part of the dairy business.</div></div><div class="login-panel"><div class="brand"><span class="brandmark">BD</span><span>MANAGEMENT PORTAL</span></div><h1 id="heading">Welcome back</h1><p id="intro" class="intro">Sign in securely to continue to your management workspace.</p><form id="form"><div id="namebox" class="hidden"><label>Full name<input id="fullname" autocomplete="name" placeholder="Enter your full name"></label></div><label>Username<input id="username" required minlength="3" maxlength="80" autocomplete="username" placeholder="Your username"></label><label>Password<input id="password" type="password" required minlength="4" autocomplete="current-password" placeholder="Enter your password"></label><div id="rolebox" class="hidden"><label>Position<select id="role">\${roles.map(r=>"<option>"+r+"</option>").join("")}</select></label></div><div id="error" class="error" role="alert"></div><button id="submit" class="wide">Checking account setup…</button></form><p class="muted" style="margin-top:19px">Secure access for authorised BLESSED DAIRIES LTD personnel.</p></div></section>
<section id="dashboard" class="hidden"><div class="dashboard-head"><div><div class="brand"><span class="brandmark">BD</span><span>BLESSED DAIRIES LTD</span></div><h1>Management workspace</h1><p id="welcome"></p></div><div class="user-chip"><div class="user-avatar">BD</div><div class="user-info"><b>Signed in</b><span>Authorised staff access</span></div><button id="logout" class="signout">Sign out</button></div></div><div class="app-shell"><aside class="sidebar"><div class="sidebar-brand"><span class="brandmark">BD</span><span>DAIRY MANAGEMENT</span></div><div class="mobile-nav-title">MENU · SELECT A DEPARTMENT</div><div class="nav-caption">WORKSPACE</div><div class="nav-list" id="navlist"></div></aside><div class="content-area"><div id="view" class="dashboard-card"></div><section id="staff" class="dashboard-card staff hidden"><h2>Staff & access</h2><p class="section-desc">Staff account directory.</p><div id="stafflist"></div></section></div></div></section></section></section></main>
<script>
/* Remove the BasicDeploy proxy notice if it is inserted before or after this app's HTML. */
(()=>{const clean=()=>document.querySelectorAll('div[style*="z-index:2147483647"]').forEach(el=>{if((el.textContent||"").includes("This app is user-hosted on")&&el.querySelector('a[href*="basicdeploy.com"]'))el.remove()});const observer=new MutationObserver(clean);observer.observe(document.documentElement,{childList:true,subtree:true});clean();document.addEventListener("DOMContentLoaded",clean)})();
const $=id=>document.getElementById(id);let setup=false,setupReady=false;const modules=[["Farmers","Registration, deliveries and farmer accounts"],["MCCs & Transporters","Collection centres, vehicles and routes"],["Milk Reception","Measurement, grading and quality checks"],["Production","Processing plans, batches and yields"],["Packing","Packaging operations and finished goods"],["Raw Materials & Inventory","Suppliers, stores and stock control"],["Storage","Warehouses, transfers and expiry"],["Dispatch","Orders, loading and delivery records"],["Sales & Marketing","Customers, pricing and sales performance"],["Customers","Accounts, invoices and statements"],["Finance","Cashbook, ledgers, payables and receivables"],["Reports & Audit","Management reports and accountability"]];
const symbols=["♧","⌖","◉","⚙","▣","▤","▥","➜","↗","♙","＄","▦"];
function renderView(index){
  const view=$("view");
  if(index==="overview"){
    view.innerHTML='<span class="section-eyebrow">YOUR BUSINESS AT A GLANCE</span><h2>Departments & operations</h2><p class="section-desc">Choose a department from the menu to open its workspace.</p><div class="grid" id="modules"></div>';
    $("modules").innerHTML=modules.map((m,i)=>'<article class="tile" data-open="'+i+'" role="button" tabindex="0"><div class="tile-icon">'+symbols[i]+'</div><span class="tag">DEPARTMENT 0'+(i+1)+'</span><b>'+m[0]+'</b><span class="muted">'+m[1]+'</span></article>').join("");
    view.querySelectorAll("[data-open]").forEach(el=>{const go=()=>selectView(el.dataset.open);el.addEventListener("click",go);el.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();go()}})});
  }else if(index==="staff"){
    $("staff").classList.remove("hidden");
    view.innerHTML='<span class="section-eyebrow">PEOPLE & PERMISSIONS</span><h2>Staff & access</h2><p class="section-desc">Authorised staff accounts and assigned roles.</p>';
    loadStaff();
  }else{
    const m=modules[Number(index)];
    if(!m)return;
    view.innerHTML='<span class="section-eyebrow">DEPARTMENT WORKSPACE</span><h2>'+m[0]+'</h2><p>'+m[1]+'.</p><div class="module-view"><span class="module-status">FOUNDATION STAGE</span><h2>'+m[0]+'</h2><p>This department is listed in the system navigation. Its working screens, records and reports will be implemented and tested in its development stage.</p></div>';
  }
}
function selectView(index){
  $("staff").classList.add("hidden");
  document.querySelectorAll(".nav-item").forEach(el=>el.classList.toggle("active",el.dataset.view===String(index)));
  renderView(index);
}
function buildNavigation(user){
  const items=[["overview","⌂","Overview"],...modules.map((m,i)=>[String(i),symbols[i],m[0]])];
  if(["Managing Director","Director of Administration and Finance"].includes(user.role))items.push(["staff","♙","Staff & Access"]);
  $("navlist").innerHTML=items.map(x=>'<button type="button" class="nav-item" data-view="'+x[0]+'"><span class="nav-symbol">'+x[1]+'</span><span>'+x[2]+'</span></button>').join("");
  $("navlist").querySelectorAll(".nav-item").forEach(el=>el.addEventListener("click",()=>selectView(el.dataset.view)));
  selectView("overview");
}
async function call(path,opts={}){const r=await fetch("/api"+path,{credentials:"same-origin",headers:{"Content-Type":"application/json"},...opts});const d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d}
async function refresh(){try{const d=await call("/me");show(d.user)}catch{await checkSetup()}}
function show(u){$("login").classList.add("hidden");$("dashboard").classList.remove("hidden");$("welcome").textContent="Signed in as "+u.fullName+" · "+u.role;buildNavigation(u)}
async function checkSetup(){try{const d=await call("/setup-status");setup=!d.hasAdmin;$("heading").textContent=setup?"Create your administrator account":"Welcome back";$("intro").textContent=setup?"Set up secure administrator access to your management workspace.":"Sign in securely to continue to your management workspace.";$("namebox").classList.toggle("hidden",!setup);$("rolebox").classList.add("hidden");$("submit").textContent=setup?"Create administrator":"Sign in"}catch(e){$("error").textContent="Cannot connect to the server. Please try again.";$("submit").textContent="Try again"}finally{setupReady=true;$("submit").disabled=false}}
$("form").onsubmit=async e=>{e.preventDefault();if(!setupReady){$("error").textContent="Please wait while account setup is checked.";return;}if($("submit").disabled)return;$("error").textContent="";$("submit").disabled=true;try{const body={username:$("username").value,password:$("password").value};if(setup){body.fullName=$("fullname").value;body.role="Managing Director";const d=await call("/setup",{method:"POST",body:JSON.stringify(body)});show(d.user)}else{const d=await call("/login",{method:"POST",body:JSON.stringify(body)});show(d.user)}}catch(e){$("error").textContent=e.message}finally{$("submit").disabled=false}};
$("logout").onclick=async()=>{await call("/logout",{method:"POST"}).catch(()=>{});$("dashboard").classList.add("hidden");$("login").classList.remove("hidden");await checkSetup()};
async function loadStaff(){try{const d=await call("/staff");$("stafflist").innerHTML="<table><tr><th>Name</th><th>Username</th><th>Role</th></tr>"+d.staff.map(s=>"<tr><td>"+s.fullName+"</td><td>"+s.username+"</td><td>"+s.role+"</td></tr>").join("")+"</table>"}catch{}}
refresh();
</script></body></html>`;
}
app.get("/",(req,res)=>{res.set("Cache-Control","no-store, no-cache, must-revalidate, proxy-revalidate");res.set("Pragma","no-cache");res.set("Expires","0");res.type("html").send(page())});
app.get("/health",async(req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,service:"blessed-dairies",version:"0.0.1"})}catch{res.status(503).json({ok:false})}});
app.get("/api/setup-status",async(req,res)=>{const r=await pool.query("SELECT COUNT(*)::int AS n FROM staff");res.json({hasAdmin:r.rows[0].n>0})});
app.post("/api/setup",async(req,res)=>{const {fullName,username,password}=req.body||{};if(!fullName||!username||!password||String(password).length<4)return res.status(400).json({error:"Enter your name, username and a password of at least 4 characters."});const c=await pool.connect();try{await c.query("BEGIN");const n=await c.query("SELECT COUNT(*)::int AS n FROM staff");if(n.rows[0].n)throw Error("Initial administrator already exists.");const hash=await bcrypt.hash(password,12);const r=await c.query("INSERT INTO staff(full_name,username,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,full_name,username,role",[fullName,username,hash,"Managing Director"]);await c.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'initial_admin_created')",[r.rows[0].id]);await c.query("COMMIT");res.cookie("bd_session",jwt.sign({id:r.rows[0].id,fullName:r.rows[0].full_name,username:r.rows[0].username,role:r.rows[0].role},jwtSecret),cookieOptions).json({ok:true,user:{id:r.rows[0].id,fullName:r.rows[0].full_name,username:r.rows[0].username,role:r.rows[0].role}})}catch(e){await c.query("ROLLBACK");res.status(400).json({error:e.message.includes("duplicate")?"That username is already in use.":e.message})}finally{c.release()}});
app.post("/api/login",async(req,res)=>{const {username,password}=req.body||{};const r=await pool.query("SELECT * FROM staff WHERE username=$1 AND active=TRUE",[username||""]);if(!r.rowCount||!await bcrypt.compare(password||"",r.rows[0].password_hash))return res.status(401).json({error:"Invalid username or password."});const u=r.rows[0];await pool.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_in')",[u.id]);res.cookie("bd_session",jwt.sign({id:u.id,fullName:u.full_name,username:u.username,role:u.role},jwtSecret),cookieOptions).json({ok:true,user:{id:u.id,fullName:u.full_name,username:u.username,role:u.role}})});
app.get("/api/me",(req,res)=>{try{res.json({user:jwt.verify(req.cookies.bd_session,jwtSecret)})}catch{res.status(401).json({error:"Please sign in."})}});
app.post("/api/logout",async(req,res)=>{try{const u=jwt.verify(req.cookies.bd_session,jwtSecret);await pool.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_out')",[u.id])}catch{}res.clearCookie("bd_session",{...cookieOptions,maxAge:undefined}).json({ok:true})});
app.get("/api/staff",async(req,res)=>{let u;try{u=jwt.verify(req.cookies.bd_session,jwtSecret)}catch{return res.status(401).json({error:"Please sign in."})}if(!["Managing Director","Director of Administration and Finance"].includes(u.role))return res.status(403).json({error:"Not permitted."});const r=await pool.query("SELECT full_name,username,role FROM staff WHERE active=TRUE ORDER BY full_name");res.json({staff:r.rows.map(x=>({fullName:x.full_name,username:x.username,role:x.role}))})});
init().then(()=>app.listen(port,"0.0.0.0",()=>console.log("Blessed Dairies listening on "+port))).catch(e=>{console.error("Startup failed",e.message);process.exit(1)});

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
:root{font-family:Inter,system-ui,Arial;color:#172b25;background:#f4f7f5}*{box-sizing:border-box}body{margin:0}.wrap{max-width:1180px;margin:auto;padding:28px}.brand{color:#176b4b;font-size:13px;font-weight:800;letter-spacing:2px}.card{background:white;border:1px solid #e1e9e4;border-radius:18px;padding:26px;box-shadow:0 12px 35px #183d2810}.login{max-width:440px;margin:8vh auto}h1{font-size:30px;margin:8px 0}p{color:#65756d;line-height:1.55}label{display:block;font-size:13px;font-weight:650;margin:15px 0}input,select{width:100%;padding:13px;border:1px solid #d5dfd9;border-radius:9px;margin-top:7px;font:inherit}button{background:#176b4b;color:white;border:0;border-radius:9px;padding:13px 18px;font-weight:700;cursor:pointer}button:disabled{opacity:.6}.error{color:#a52c2c;margin:12px 0}.muted{font-size:12px}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:22px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}.tile{background:white;padding:19px;border:1px solid #e1e9e4;border-radius:14px}.tile b{display:block;margin-bottom:7px}.tag{color:#176b4b;font-size:11px;font-weight:800}.hidden{display:none}.footer{text-align:center;color:#839088;font-size:12px;margin:35px 0}.wide{width:100%}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #edf1ee;font-size:13px}@media(max-width:600px){.wrap{padding:16px}.top{align-items:flex-start;flex-direction:column}}
</style></head><body><main class="wrap"><section id="login" class="card login"><div class="brand">BLESSED DAIRIES LTD</div><h1 id="heading">Management System</h1><p id="intro">Secure access to dairy operations and administration.</p><form id="form"><div id="namebox" class="hidden"><label>Full name<input id="fullname" autocomplete="name"></label></div><label>Username<input id="username" required minlength="3" maxlength="80" autocomplete="username"></label><label>Password<input id="password" type="password" required minlength="4" autocomplete="current-password"></label><div id="rolebox" class="hidden"><label>Position<select id="role">${roles.map(r=>"<option>"+r+"</option>").join("")}</select></label></div><div id="error" class="error"></div><button id="submit" class="wide">Checking account setup…</button></form><p class="muted">Authorised personnel only · Version 0.0.1</p></section>
<section id="dashboard" class="hidden"><div class="top"><div><div class="brand">BLESSED DAIRIES LTD</div><h1>Management System</h1><p id="welcome"></p></div><button id="logout">Sign out</button></div><div class="card"><span class="tag">FOUNDATION ENVIRONMENT</span><h2>Management departments</h2><p>The foundation is active. Each operational module will be developed, tested and approved in stages.</p><div class="grid" id="modules"></div></div><section id="staff" class="card hidden" style="margin-top:18px"><h2>Staff & Access</h2><p>Staff account directory.</p><div id="stafflist"></div></section></section><div class="footer">© <span id="year"></span> BLESSED DAIRIES LTD · EDITEK SOLUTIONS · Version 0.0.1</div></main>
<script>
const $=id=>document.getElementById(id);let setup=false,setupReady=false;const modules=[["Farmers","Registration, deliveries and farmer accounts"],["MCCs & Transporters","Collection centres, vehicles and routes"],["Milk Reception","Measurement, grading and quality checks"],["Production","Processing plans, batches and yields"],["Packing","Packaging operations and finished goods"],["Raw Materials & Inventory","Suppliers, stores and stock control"],["Storage","Warehouses, transfers and expiry"],["Dispatch","Orders, loading and delivery records"],["Sales & Marketing","Customers, pricing and sales performance"],["Customers","Accounts, invoices and statements"],["Finance","Cashbook, ledgers, payables and receivables"],["Reports & Audit","Management reports and accountability"]];
$("year").textContent=new Date().getFullYear();$("modules").innerHTML=modules.map((m,i)=>"<article class=\"tile\"><span class=\"tag\">0"+(i+1)+" · PLANNED</span><b>"+m[0]+"</b><span class=\"muted\">"+m[1]+"</span></article>").join("");
async function call(path,opts={}){const r=await fetch("/api"+path,{credentials:"same-origin",headers:{"Content-Type":"application/json"},...opts});const d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d}
async function refresh(){try{const d=await call("/me");show(d.user)}catch{await checkSetup()}}
function show(u){$("login").classList.add("hidden");$("dashboard").classList.remove("hidden");$("welcome").textContent="Signed in as "+u.fullName+" · "+u.role;$("staff").classList.toggle("hidden",!["Managing Director","Director of Administration and Finance"].includes(u.role));if(!$("staff").classList.contains("hidden"))loadStaff()}
async function checkSetup(){try{const d=await call("/setup-status");setup=!d.hasAdmin;$("heading").textContent=setup?"Initial administrator setup":"Management System";$("intro").textContent=setup?"Create the first administrator account. Keep the password private.":"Sign in to continue.";$("namebox").classList.toggle("hidden",!setup);$("rolebox").classList.add("hidden");$("submit").textContent=setup?"Create administrator":"Sign in"}catch(e){$("error").textContent="Cannot connect to the server. Please try again.";$("submit").textContent="Try again"}finally{setupReady=true;$("submit").disabled=false}}
$("form").onsubmit=async e=>{e.preventDefault();if(!setupReady){$("error").textContent="Please wait while account setup is checked.";return;}if($("submit").disabled)return;$("error").textContent="";$("submit").disabled=true;try{const body={username:$("username").value,password:$("password").value};if(setup){body.fullName=$("fullname").value;body.role="Managing Director";const d=await call("/setup",{method:"POST",body:JSON.stringify(body)});show(d.user)}else{const d=await call("/login",{method:"POST",body:JSON.stringify(body)});show(d.user)}}catch(e){$("error").textContent=e.message}finally{$("submit").disabled=false}};
$("logout").onclick=async()=>{await call("/logout",{method:"POST"}).catch(()=>{});$("dashboard").classList.add("hidden");$("login").classList.remove("hidden");await checkSetup()};
async function loadStaff(){try{const d=await call("/staff");$("stafflist").innerHTML="<table><tr><th>Name</th><th>Username</th><th>Role</th></tr>"+d.staff.map(s=>"<tr><td>"+s.fullName+"</td><td>"+s.username+"</td><td>"+s.role+"</td></tr>").join("")+"</table>"}catch{}}
refresh();
</script></body></html>`;
}
app.get("/",(req,res)=>res.type("html").send(page()));
app.get("/health",async(req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,service:"blessed-dairies",version:"0.0.1"})}catch{res.status(503).json({ok:false})}});
app.get("/api/setup-status",async(req,res)=>{const r=await pool.query("SELECT COUNT(*)::int AS n FROM staff");res.json({hasAdmin:r.rows[0].n>0})});
app.post("/api/setup",async(req,res)=>{const {fullName,username,password}=req.body||{};if(!fullName||!username||!password||String(password).length<4)return res.status(400).json({error:"Enter your name, username and a password of at least 4 characters."});const c=await pool.connect();try{await c.query("BEGIN");const n=await c.query("SELECT COUNT(*)::int AS n FROM staff");if(n.rows[0].n)throw Error("Initial administrator already exists.");const hash=await bcrypt.hash(password,12);const r=await c.query("INSERT INTO staff(full_name,username,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,full_name,username,role",[fullName,username,hash,"Managing Director"]);await c.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'initial_admin_created')",[r.rows[0].id]);await c.query("COMMIT");res.cookie("bd_session",jwt.sign({id:r.rows[0].id,fullName:r.rows[0].full_name,username:r.rows[0].username,role:r.rows[0].role},jwtSecret),cookieOptions).json({ok:true,user:{id:r.rows[0].id,fullName:r.rows[0].full_name,username:r.rows[0].username,role:r.rows[0].role}})}catch(e){await c.query("ROLLBACK");res.status(400).json({error:e.message.includes("duplicate")?"That username is already in use.":e.message})}finally{c.release()}});
app.post("/api/login",async(req,res)=>{const {username,password}=req.body||{};const r=await pool.query("SELECT * FROM staff WHERE username=$1 AND active=TRUE",[username||""]);if(!r.rowCount||!await bcrypt.compare(password||"",r.rows[0].password_hash))return res.status(401).json({error:"Invalid username or password."});const u=r.rows[0];await pool.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_in')",[u.id]);res.cookie("bd_session",jwt.sign({id:u.id,fullName:u.full_name,username:u.username,role:u.role},jwtSecret),cookieOptions).json({ok:true,user:{id:u.id,fullName:u.full_name,username:u.username,role:u.role}})});
app.get("/api/me",(req,res)=>{try{res.json({user:jwt.verify(req.cookies.bd_session,jwtSecret)})}catch{res.status(401).json({error:"Please sign in."})}});
app.post("/api/logout",async(req,res)=>{try{const u=jwt.verify(req.cookies.bd_session,jwtSecret);await pool.query("INSERT INTO audit_log(actor_id,action) VALUES($1,'sign_out')",[u.id])}catch{}res.clearCookie("bd_session",{...cookieOptions,maxAge:undefined}).json({ok:true})});
app.get("/api/staff",async(req,res)=>{let u;try{u=jwt.verify(req.cookies.bd_session,jwtSecret)}catch{return res.status(401).json({error:"Please sign in."})}if(!["Managing Director","Director of Administration and Finance"].includes(u.role))return res.status(403).json({error:"Not permitted."});const r=await pool.query("SELECT full_name,username,role FROM staff WHERE active=TRUE ORDER BY full_name");res.json({staff:r.rows.map(x=>({fullName:x.full_name,username:x.username,role:x.role}))})});
init().then(()=>app.listen(port,"0.0.0.0",()=>console.log("Blessed Dairies listening on "+port))).catch(e=>{console.error("Startup failed",e.message);process.exit(1)});

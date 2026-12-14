import { getRequestAdmin } from './admin-auth.js';
import { collectPayment } from './rohopay.js';
import { sendFcm } from './fcm.js';

const ORIGINS = new Set([
  'https://retailers-dashboard.whiteghostpheonix.workers.dev',
  'https://signal-retailers.whiteghostpheonix.workers.dev',
  'https://signal-admin.whiteghostpheonix.workers.dev',
  'https://signal-dashboard.whiteghostpheonix.workers.dev',
  'http://localhost:5173', 'http://localhost:3000',
]);
const OTP_MINUTES = 10;
const SESSION_HOURS = 12;
const emailOf = v => String(v || '').trim().toLowerCase();
const uuid = () => crypto.randomUUID();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async v => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v)));
function randomToken() { const b = new Uint8Array(32); crypto.getRandomValues(b); return hex(b); }
function randomOtp() { const b = new Uint32Array(1); crypto.getRandomValues(b); return String(b[0] % 1000000).padStart(6, '0'); }
async function otpHash(env, email, otp) {
  if (!env.RESEND_API_KEY) throw new Error('Email service is not configured');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.RESEND_API_KEY), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${email}:${otp}`)));
}
function reply(data, status, origin) {
  const allow = ORIGINS.has(origin) ? origin : 'https://retailers-dashboard.whiteghostpheonix.workers.dev';
  return Response.json(data, {status, headers:{'Access-Control-Allow-Origin':allow,'Access-Control-Allow-Methods':'GET, POST, PUT, OPTIONS','Access-Control-Allow-Headers':'Content-Type, Authorization','Access-Control-Max-Age':'86400','Cache-Control':'no-store','Vary':'Origin'}});
}
function bad(message, status=400) { const e=new Error(message); e.status=status; throw e; }
async function body(req) { try { return await req.json(); } catch { bad('Request body must be valid JSON'); } }

async function ensureSchema(env) {
  const sql = [
`CREATE TABLE IF NOT EXISTS retailer_otp_challenges (id TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, org_id TEXT, otp_hash TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_sessions (token_hash TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, org_id TEXT, expires_at TEXT NOT NULL, revoked_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_catalog_devices (id INTEGER PRIMARY KEY AUTOINCREMENT, device_model TEXT NOT NULL, device_type TEXT NOT NULL DEFAULT 'Smartphone', selling_price_ugx INTEGER NOT NULL CHECK(selling_price_ugx>0), active INTEGER NOT NULL DEFAULT 1, org_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_catalog_device_plans (catalog_device_id INTEGER NOT NULL, plan_id INTEGER NOT NULL, visible INTEGER NOT NULL DEFAULT 1, org_id TEXT, PRIMARY KEY(catalog_device_id,plan_id), FOREIGN KEY(catalog_device_id) REFERENCES retailer_catalog_devices(id), FOREIGN KEY(plan_id) REFERENCES payment_plans(id))`,
`CREATE TABLE IF NOT EXISTS retailer_device_plan_rates (retailer_email TEXT NOT NULL, catalog_device_id INTEGER NOT NULL, plan_id INTEGER NOT NULL, rate_percent REAL NOT NULL CHECK(rate_percent>=0 AND rate_percent<=100), active INTEGER NOT NULL DEFAULT 1, updated_by TEXT NOT NULL, org_id TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(retailer_email,catalog_device_id,plan_id))`,
`CREATE TABLE IF NOT EXISTS retailer_applications (id TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, customer_json TEXT NOT NULL, guarantors_json TEXT NOT NULL, device_json TEXT NOT NULL, catalog_device_id INTEGER NOT NULL, plan_id INTEGER NOT NULL, selling_price_ugx INTEGER NOT NULL, commission_rate_percent REAL NOT NULL, estimated_commission_ugx INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','registered')), decision_reason TEXT, reviewed_by TEXT, reviewed_at TEXT, registered_by TEXT, registered_at TEXT, org_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_device_commissions (id TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, application_id TEXT NOT NULL UNIQUE, device_imei TEXT NOT NULL UNIQUE, catalog_device_id INTEGER NOT NULL, plan_id INTEGER NOT NULL, device_model TEXT NOT NULL, plan_name TEXT NOT NULL, device_selling_price_ugx INTEGER NOT NULL, rate_percent REAL NOT NULL, commission_amount_ugx INTEGER NOT NULL CHECK(commission_amount_ugx>=0), status TEXT NOT NULL DEFAULT 'earned' CHECK(status IN ('earned','reserved','paid','void')), provisioned_at TEXT, org_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_withdrawals (id TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, amount_ugx INTEGER NOT NULL CHECK(amount_ugx>0), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','paid')), payout_reference TEXT, reviewed_by TEXT, reviewed_at TEXT, org_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_notifications (id TEXT PRIMARY KEY, retailer_email TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, org_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE TABLE IF NOT EXISTS retailer_application_events (id TEXT PRIMARY KEY, application_id TEXT NOT NULL, status TEXT NOT NULL, actor_type TEXT NOT NULL, actor_id TEXT, action TEXT NOT NULL, details_json TEXT, org_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
`CREATE INDEX IF NOT EXISTS idx_retailer_apps_email ON retailer_applications(retailer_email,created_at)`,
`CREATE INDEX IF NOT EXISTS idx_retailer_comm_email ON retailer_device_commissions(retailer_email,created_at)`,
`CREATE INDEX IF NOT EXISTS idx_retailer_withdraw_email ON retailer_withdrawals(retailer_email,created_at)`,
`CREATE INDEX IF NOT EXISTS idx_retailer_application_events_app ON retailer_application_events(application_id,created_at)`,
  ];
  for (const q of sql) await env.DB.prepare(q).run();
  const scoped = ['retailer_otp_challenges','retailer_sessions','retailer_catalog_devices','retailer_catalog_device_plans','retailer_device_plan_rates','retailer_applications','retailer_device_commissions','retailer_withdrawals','retailer_notifications'];
  for (const table of scoped) {
    const cols = await env.DB.prepare('PRAGMA table_info(' + table + ')').all();
    if (!(cols.results || []).some(c => c.name === 'org_id')) await env.DB.prepare('ALTER TABLE ' + table + ' ADD COLUMN org_id TEXT').run();
  }
  for (const table of ['resellers','admins']) {
    const cols = await env.DB.prepare('PRAGMA table_info(' + table + ')').all();
    if (!(cols.results || []).some(col => col.name === 'fcm_token')) { try { await env.DB.prepare('ALTER TABLE ' + table + ' ADD COLUMN fcm_token TEXT').run(); } catch (error) { if (!String(error?.message||error).toLowerCase().includes('duplicate column')) throw error; } }
  }
  await env.DB.prepare(`UPDATE retailer_sessions SET org_id=(SELECT r.org_id FROM resellers r WHERE lower(r.email)=retailer_sessions.retailer_email LIMIT 1) WHERE org_id IS NULL`).run();
  await env.DB.prepare(`UPDATE retailer_otp_challenges SET org_id=(SELECT r.org_id FROM resellers r WHERE lower(r.email)=retailer_otp_challenges.retailer_email LIMIT 1) WHERE org_id IS NULL`).run();
  for (const table of ['retailer_catalog_devices','retailer_catalog_device_plans','retailer_device_plan_rates','retailer_applications','retailer_device_commissions','retailer_withdrawals','retailer_notifications']) {
    await env.DB.prepare('UPDATE ' + table + " SET org_id='org-signal-electronics' WHERE org_id IS NULL").run();
  }
  const commissionCols = await env.DB.prepare('PRAGMA table_info(retailer_device_commissions)').all();
  if (!(commissionCols.results || []).some(c => c.name === 'provisioned_at')) {
    await env.DB.prepare('ALTER TABLE retailer_device_commissions ADD COLUMN provisioned_at TEXT').run();
  }
}
async function recordApplicationEvent(env,applicationId,orgId,status,actorType,actorId,action,details={}) {
 await env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)')
  .bind(uuid(),applicationId,status,actorType,actorId||null,action,JSON.stringify(details||{}),orgId).run();
}
async function applicationHistoryMap(env,rows,isSuperAdmin,orgId) {
 const ids=(rows||[]).map(row=>row.id).filter(Boolean);if(!ids.length)return {};
 const q=await env.DB.prepare('SELECT * FROM retailer_application_events WHERE application_id IN ('+ids.map(()=>'?').join(',')+') AND (?=1 OR org_id=?) ORDER BY created_at ASC')
  .bind(...ids,isSuperAdmin?1:0,orgId).all();
 const map={};for(const event of q.results||[]){(map[event.application_id] ||= []).push(event);}return map;
}

export async function notifyRetailer(env,email,orgId,kind,message) {
 try {
  const row=await env.DB.prepare('SELECT fcm_token FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,orgId).first();
  if(row?.fcm_token)await sendFcm(env,row.fcm_token,{type:'retailer_notification',kind,title:kind,body:message,screen:'notifications'},undefined,{title:kind,body:message});
 } catch(error) { console.error('Retailer FCM notification failed',{email,kind,message:error?.message}); }
}
export async function notifyAdmins(env,orgId,kind,message) {
 try {
  const q=await env.DB.prepare("SELECT fcm_token FROM admins WHERE active=1 AND (org_id=? OR role='SUPER_ADMIN') AND fcm_token IS NOT NULL").bind(orgId).all();
  await Promise.all((q.results||[]).map(row=>sendFcm(env,row.fcm_token,{type:'admin_notification',kind,title:kind,body:message,screen:'retailer-applications'},undefined,{title:kind,body:message}).catch(error=>console.error('Admin FCM notification failed',{kind,message:error?.message}))));
 } catch(error) { console.error('Admin notification lookup failed',{kind,message:error?.message}); }
}
async function retailerSession(req, env) {
  const h=req.headers.get('Authorization')||''; if(!h.startsWith('Bearer ')) return null;
  const token=h.slice(7).trim(); if(!/^[a-f0-9]{64}$/.test(token)) return null;
  return env.DB.prepare(`SELECT r.email,r.name,r.phone,r.org_id FROM retailer_sessions s JOIN resellers r ON lower(r.email)=s.retailer_email AND r.org_id=s.org_id WHERE s.token_hash=? AND s.expires_at>datetime('now') AND s.revoked_at IS NULL LIMIT 1`).bind(await sha(token)).first();
}
async function sendRetailerOtp(env,email,otp) {
  if(!env.RESEND_API_KEY) throw new Error('Email service is not configured');
  const res=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({from:'Signal <onboarding@resend.dev>',to:email,subject:'Your Signal retailer sign-in code',html:`<h2>Signal Retailer Portal</h2><p>Your sign-in code is:</p><h1 style="font-family:monospace;letter-spacing:8px">${otp}</h1><p>This code expires in ${OTP_MINUTES} minutes.</p>`,text:`Your Signal retailer sign-in code is ${otp}. It expires in ${OTP_MINUTES} minutes.`})});
  if(!res.ok){console.error('Retailer OTP delivery failed',res.status);throw new Error('Email provider rejected the sign-in email');}
}
async function saveRetailerProfilePhoto(env, orgId, email, data) {
  if (!data) return null;
  if (typeof data !== 'string' || data.length > 7_000_000) bad('Profile photo is too large (maximum 5 MB)');
  const match = data.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) bad('Profile photo must be a JPEG, PNG or WebP camera image');
  if (!env.MEDIA_BUCKET) bad('Image storage is unavailable', 503);
  const bytes = Uint8Array.from(atob(match[2]), character => character.charCodeAt(0));
  if (bytes.length > 5 * 1024 * 1024) bad('Profile photo is too large (maximum 5 MB)');
  const ext = match[1].split('/')[1];
  const key = `retailer-profile/${orgId}/${encodeURIComponent(email)}/avatar-${uuid()}.${ext}`;
  await env.MEDIA_BUCKET.put(key, bytes, { httpMetadata: { contentType: match[1] } });
  return key;
}
async function retailerProfilePhotoDataUrl(env, stored) {
  if (!stored || !env.MEDIA_BUCKET) return null;
  let key = String(stored);
  const prefix = 'https://device-finance-api.whiteghostpheonix.workers.dev/media/';
  if (key.startsWith(prefix)) key = key.slice(prefix.length);
  if (/^https?:\/\//i.test(key)) return key;
  const object = await env.MEDIA_BUCKET.get(key);
  if (!object) return null;
  const bytes = new Uint8Array(await object.arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return `data:${object.httpMetadata?.contentType || 'image/jpeg'};base64,${btoa(binary)}`;
}

async function saveMedia(env, appId, data, key) {
  if(!data) return null;
  if(typeof data!=='string'||data.length>7_000_000) bad(`${key} image is too large (maximum 5 MB)`);
  const m=data.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/); if(!m) bad(`${key} must be a JPEG, PNG or WebP camera image`);
  if(!env.MEDIA_BUCKET) bad('Image storage is unavailable',503);
  const bytes=Uint8Array.from(atob(m[2]),c=>c.charCodeAt(0)); if(bytes.length>5*1024*1024) bad(`${key} image is too large (maximum 5 MB)`);
  const path=`retailer-kyc/${appId}/${key}.${m[1].split('/')[1]}`;
  await env.MEDIA_BUCKET.put(path,bytes,{httpMetadata:{contentType:m[1]}}); return path;
}
function cleanText(v,max=250){return String(v||'').trim().slice(0,max);}
function applicationWorkflowStatus(a){if(a.status!=='registered')return a.status;const required=Number(a.has_deposit)===1&&Number(a.deposit_amount||0)>0;const paid=Number(a.first_paid_ugx||0);if(required&&paid<Number(a.deposit_amount))return 'deposit_pending';if(a.enrollment_status==='enrolled')return 'provisioned';if(a.enrollment_expires_at&&Date.parse(a.enrollment_expires_at)>Date.now())return 'provisioning';return 'ready_to_provision';}
function validImei(v){const s=cleanText(v,20);if(!/^\d{15}$/.test(s))return false;let sum=0;for(let i=0;i<s.length;i++){let n=Number(s[s.length-1-i]);if(i%2){n*=2;if(n>9)n-=9;}sum+=n;}return sum%10===0;}
function generatePaymentCode(){const alphabet='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';let code='SG';for(let i=0;i<4;i++)code+=alphabet[Math.floor(Math.random()*alphabet.length)];return code;}

function normalizeUgandaMobile(value) {
 const digits=String(value||'').replace(/\D/g,'');
 const normalized=digits.startsWith('0')?'256'+digits.slice(1):(digits.startsWith('7')||digits.startsWith('3'))?'256'+digits:digits;
 if(!/^256[37]\d{8}$/.test(normalized))bad('A valid Uganda mobile number is required for the customer ROHOPay PIN prompt',409);
 return normalized;
}
async function requestApplicationDeposit(env,application,origin) {
 const customer=JSON.parse(application.customer_json||'{}'),device=JSON.parse(application.device_json||'{}');
 const plan=await env.DB.prepare('SELECT has_deposit,deposit_amount,plan_name FROM payment_plans WHERE id=? AND org_id=?').bind(application.plan_id,application.org_id).first();
 if(!plan)bad('Selected payment plan no longer exists',409);
 const amount=Math.round(Number(plan.has_deposit)===1?Number(plan.deposit_amount||0):0);
 if(amount<=0)return {required:false,status:'not_required'};
 if(amount<500)bad('The initial deposit must be at least UGX 500 to use the existing ROHOPay collection flow',409);
 const imei=cleanText(device.imei,20);
 const schedule=await env.DB.prepare('SELECT id,amount_due_ugx,amount_paid_ugx FROM schedules WHERE device_imei=? AND org_id=? ORDER BY installment_number LIMIT 1').bind(imei,application.org_id).first();
 if(!schedule)bad('The approved deposit schedule is missing; no payment was requested',409);
 if(Number(schedule.amount_due_ugx)!==amount)bad('The approved deposit amount does not match the first repayment schedule. No payment was requested.',409);
 if(Number(schedule.amount_paid_ugx||0)>=Number(schedule.amount_due_ugx||0))return {required:true,status:'paid'};
 const phone=normalizeUgandaMobile(customer.phone);
 let txn=await env.DB.prepare("SELECT id,reference,status,provider_tx_id,provider_payload FROM transactions WHERE device_imei=? AND org_id=? AND provider='rohopay' AND status IN ('pending','processing') ORDER BY id DESC LIMIT 1").bind(imei,application.org_id).first();
 if(txn&&!String(txn.reference||'').startsWith('SGD-'))bad('Another customer payment is awaiting confirmation. The deposit prompt was not duplicated.',409);
 if(txn?.provider_tx_id)return {required:true,status:'pending',reference:txn.reference,reused:true};
 let merchantRef=txn?.reference;
 if(!merchantRef){
  const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM transactions WHERE device_imei=? AND org_id=? AND provider='rohopay' AND reference LIKE 'SGD-%'").bind(imei,application.org_id).first();
  merchantRef='SGD-'+application.id.replace(/-/g,'').slice(0,20)+'-'+(Number(count?.total||0)+1);
  const inserted=await env.DB.prepare("INSERT INTO transactions(device_imei,org_id,amount_ugx,payment_method,reference,status,provider,fee_amount,net_amount,updated_at) VALUES(?,?,?,'RohoPay',?,'pending','rohopay',0,?,CURRENT_TIMESTAMP)").bind(imei,application.org_id,amount,merchantRef,amount).run();
  txn={id:inserted.meta.last_row_id,reference:merchantRef,status:'pending',provider_tx_id:null};
 }
 const callbackUrl=origin+'/api/rohopay-callback?ref='+encodeURIComponent(merchantRef);
 try {
  const providerResult=await collectPayment(env,{phone,amount,currency:'UGX',description:'Initial device deposit - '+imei,callbackUrl,idempotencyKey:merchantRef});
  const providerId=providerResult?.transaction_id||providerResult?.id||null;
  await env.DB.prepare("UPDATE transactions SET provider_tx_id=?,provider_payload=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(providerId?String(providerId):null,JSON.stringify(providerResult||{}),txn.id).run();
  await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),application.retailer_email,'deposit_request_pending','ROHOPay has sent the initial deposit PIN prompt to the customer phone ending '+phone.slice(-4)+'. Awaiting signed payment confirmation.',application.org_id).run();
  await notifyRetailer(env,application.retailer_email,application.org_id,'deposit_request_pending','The initial deposit PIN prompt was sent to the customer phone ending '+phone.slice(-4)+'.');
  await recordApplicationEvent(env,application.id,application.org_id,'deposit_pending','system','ROHOPay','initial_deposit_prompted',{amount_ugx:amount,reference:merchantRef});
  return {required:true,status:'pending',reference:merchantRef,phone_last4:phone.slice(-4),provider_status:providerResult?.status||'pending'};
 } catch(error) {
  await env.DB.prepare("UPDATE transactions SET provider_payload=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(JSON.stringify({status:'unknown',error:String(error?.message||error).slice(0,300)}),txn.id).run();
  await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),application.retailer_email,'deposit_request_unconfirmed','The deposit request could not be confirmed by the payment service. Do not ask the customer to pay again until the payment status is checked.',application.org_id).run();
  await recordApplicationEvent(env,application.id,application.org_id,'deposit_pending','system','ROHOPay','initial_deposit_prompt_unconfirmed',{reference:merchantRef});
  return {required:true,status:'pending',reference:merchantRef,confirmation_required:true};
 }
}


export async function handleRetailerWorkflowRoute(request,env) {
 const url=new URL(request.url),path=url.pathname.replace(/\/+$/,'')||'/',method=request.method,origin=request.headers.get('Origin')||'';
 const retailerPath=path.startsWith('/api/retailer/');
 const adminPath=path.startsWith('/api/admin/retailer/');
 if(!retailerPath&&!adminPath)return null;
 try {
  await ensureSchema(env);
  if(path==='/api/retailer/request-otp'&&method==='POST'){
   const b=await body(request),email=emailOf(b.email);
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))bad('Enter a valid registered retailer email');
   const retailers=await env.DB.prepare('SELECT email,org_id FROM resellers WHERE lower(email)=? ORDER BY org_id LIMIT 2').bind(email).all();
   const retailer=retailers.results?.length===1?retailers.results[0]:null;
   if(retailers.results?.length>1)bad('This email belongs to more than one organisation. Contact an administrator to resolve the account.');
   if(!retailer)return reply({error:'This email is not registered as a retailer. Contact an admin.'},403,origin);
   const recent=await env.DB.prepare("SELECT COUNT(*) count FROM retailer_otp_challenges WHERE retailer_email=? AND created_at>datetime('now','-15 minutes')").bind(email).first();
   if(Number(recent?.count||0)>=3)return reply({error:'Too many codes requested. Wait 15 minutes.'},429,origin);
   const otp=randomOtp(); await env.DB.prepare("INSERT INTO retailer_otp_challenges(id,retailer_email,org_id,otp_hash,expires_at) VALUES(?,?,?,?,datetime('now','+10 minutes'))").bind(uuid(),email,retailer.org_id,await otpHash(env,email,otp)).run();
   await sendRetailerOtp(env,email,otp); return reply({ok:true,message:'Sign-in code sent to the registered retailer email.'},200,origin);
  }
  if(path==='/api/retailer/verify-otp'&&method==='POST'){
   const b=await body(request),email=emailOf(b.email),otp=String(b.code||b.otp||'').trim();
   if(!/^\d{6}$/.test(otp))bad('Invalid or expired code',401);
   const r=await env.DB.prepare('SELECT email,org_id FROM resellers WHERE lower(email)=?').bind(email).first(); if(!r)bad('Invalid or expired code',401);
   const ch=await env.DB.prepare("SELECT id,otp_hash,attempts,org_id FROM retailer_otp_challenges WHERE retailer_email=? AND org_id=? AND consumed_at IS NULL AND expires_at>datetime('now') ORDER BY created_at DESC LIMIT 1").bind(email,r.org_id).first();
   if(!ch||Number(ch.attempts)>=5)bad('Invalid or expired code',401);
   if(await otpHash(env,email,otp)!==ch.otp_hash){await env.DB.prepare('UPDATE retailer_otp_challenges SET attempts=attempts+1 WHERE id=?').bind(ch.id).run();bad('Invalid or expired code',401);}
   await env.DB.prepare("UPDATE retailer_otp_challenges SET consumed_at=datetime('now') WHERE id=?").bind(ch.id).run();
   const token=randomToken(); await env.DB.prepare("INSERT INTO retailer_sessions(token_hash,retailer_email,org_id,expires_at) VALUES(?,?,?,datetime('now','+12 hours'))").bind(await sha(token),email,ch.org_id).run();
   return reply({ok:true,token,email},200,origin);
  }
  if(path==='/api/retailer/logout'&&method==='POST'){
   const h=request.headers.get('Authorization')||'',t=h.startsWith('Bearer ')?h.slice(7).trim():''; if(/^[a-f0-9]{64}$/.test(t))await env.DB.prepare("UPDATE retailer_sessions SET revoked_at=datetime('now') WHERE token_hash=?").bind(await sha(t)).run(); return reply({ok:true},200,origin);
  }
  if(retailerPath){
   const retailer=await retailerSession(request,env); if(!retailer)return reply({error:'Unauthorized'},401,origin); const email=emailOf(retailer.email),orgId=retailer.org_id||'org-signal-electronics';
   if(path==='/api/retailer/media'&&method==='GET'){
    const appId=cleanText(url.searchParams.get('application_id'),80),key=cleanText(url.searchParams.get('key'),300);
    const prefix='retailer-kyc/'+appId+'/';
    if(!/^[a-z0-9_-]{1,80}$/i.test(appId)||!key.startsWith(prefix)||key.includes('..')||key.includes(String.fromCharCode(92))||key.slice(prefix.length).includes('/')||!/^[a-z0-9_-]+\\.(?:jpeg|png|webp)$/i.test(key.slice(prefix.length)))bad('Invalid KYC media reference',400);
    const row=await env.DB.prepare('SELECT id FROM retailer_applications WHERE id=? AND retailer_email=? AND org_id=?').bind(appId,email,orgId).first();
    if(!row)return reply({error:'Application not found'},404,origin);
    if(!env.MEDIA_BUCKET)return reply({error:'KYC image storage is unavailable'},503,origin);
    const object=await env.MEDIA_BUCKET.get(key);if(!object)return reply({error:'KYC image not found'},404,origin);
    const bytes=new Uint8Array(await object.arrayBuffer());let binary='';
    for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
    const type=object.httpMetadata?.contentType||'image/jpeg';
    return reply({data_url:`data:${type};base64,${btoa(binary)}`},200,origin);
   }
   const provision=path.match(/^\/api\/retailer\/applications\/([^/]+)\/provision$/);
   if(provision&&method==='POST'){
    const id=decodeURIComponent(provision[1]),a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND retailer_email=? AND org_id=?').bind(id,email,orgId).first();
    if(!a)return reply({error:'Application not found'},404,origin);
    if(a.status!=='registered')bad('The application must be approved and prepared before provisioning',409);
    const d=JSON.parse(a.device_json||'{}'),plan=await env.DB.prepare('SELECT has_deposit,deposit_amount FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,orgId).first();
    if(!plan)bad('Selected payment plan no longer exists',409);
    if(Number(plan.has_deposit)===1&&Number(plan.deposit_amount||0)>0){
     const deposit=await env.DB.prepare('SELECT amount_due_ugx,amount_paid_ugx FROM schedules WHERE device_imei=? AND org_id=? ORDER BY installment_number LIMIT 1').bind(d.imei,orgId).first();
     if(!deposit||Number(deposit.amount_due_ugx)!==Number(plan.deposit_amount)||Number(deposit.amount_paid_ugx||0)<Number(deposit.amount_due_ugx))bad('The exact initial deposit must be confirmed by RohoPay before you can provision this device',409);
    }
    const device=await env.DB.prepare('SELECT imei,enrollment_status,payment_code,enrollment_expires_at FROM devices WHERE imei=? AND org_id=?').bind(d.imei,orgId).first();
    if(!device)bad('Approved device record not found',404);
    if(device.enrollment_status==='enrolled')return reply({ok:true,already_provisioned:true,device_imei:d.imei},200,origin);
    if(device.enrollment_expires_at&&Date.parse(device.enrollment_expires_at)<=Date.now())await recordApplicationEvent(env,id,orgId,'provisioning_failed','system','DPC','enrollment_token_expired',{device_imei:d.imei,expired_at:device.enrollment_expires_at});
    const token=randomToken(),tokenHash=await sha(token),expires=new Date(Date.now()+24*60*60*1000).toISOString();
    await env.DB.prepare("UPDATE devices SET enrollment_token_hash=?,enrollment_expires_at=?,enrollment_status='pending' WHERE imei=? AND org_id=? AND enrollment_status<>'enrolled'").bind(tokenHash,expires,d.imei,orgId).run();
    await recordApplicationEvent(env,id,orgId,'provisioning','retailer',email,'retailer_started_provisioning',{device_imei:d.imei});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'provisioning_started','You started DPC provisioning for device '+d.imei+'. Complete enrollment within 24 hours.',orgId).run();
    await notifyRetailer(env,email,orgId,'provisioning_started','DPC provisioning started for device '+d.imei+'. Complete enrollment within 24 hours.');
    return reply({ok:true,device_imei:d.imei,payment_code:device.payment_code,enrollment_token:token,enrollment_expires_at:expires},200,origin);
   }

   if(path==='/api/retailer/push-token'&&method==='POST'){
    const b=await body(request),token=cleanText(b.fcm_token,4096);
    if(token.length<40)bad('A valid Firebase device token is required');
    const result=await env.DB.prepare('UPDATE resellers SET fcm_token=?,updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=?').bind(token,email,orgId).run();
    if(!result.meta?.changes)bad('Retailer account not found',404);
    return reply({ok:true,push_registered:true},200,origin);
   }
   if(path==='/api/retailer/profile'&&method==='GET'){
    const row=await env.DB.prepare('SELECT email,name,phone,region,address,occupation,photo_url,nin,nin_verified,id_front_url,id_back_url,org_id FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,orgId).first();
    if(!row)return reply({error:'Retailer profile not found'},404,origin);
    return reply({profile:{
      email:row.email,name:row.name,phone:row.phone,region:row.region,address:row.address||'',
      occupation:row.occupation||'',nin:row.nin||'',nin_verified:Number(row.nin_verified)===1,
      id_front_url:await retailerProfilePhotoDataUrl(env,row.id_front_url),
      id_back_url:await retailerProfilePhotoDataUrl(env,row.id_back_url),
      photo_url:await retailerProfilePhotoDataUrl(env,row.photo_url),
      kyc_locked:Number(row.nin_verified)===1,kyc_verified:Number(row.nin_verified)===1
    }},200,origin);
   }
   if(path==='/api/retailer/profile'&&method==='PUT'){
    const b=await body(request),row=await env.DB.prepare('SELECT email,photo_url FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,orgId).first();
    if(!row)return reply({error:'Retailer profile not found'},404,origin);
    let photo=row.photo_url;
    if(b.photo_base64){photo=await saveRetailerProfilePhoto(env,orgId,email,b.photo_base64);}
    if(!photo)bad('Capture a profile photo before saving');
    await env.DB.prepare('UPDATE resellers SET photo_url=?,updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=?').bind(photo,email,orgId).run();
    await env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('retailer',?,'retailer_profile_photo_updated',?,?)").bind(email,JSON.stringify({updated_by:email}),orgId).run();
    return reply({ok:true,profile:{email,photo_url:await retailerProfilePhotoDataUrl(env,photo)}},200,origin);
   }
   if(path==='/api/retailer/catalog'&&method==='GET'){
    const q=await env.DB.prepare(`SELECT d.id,d.device_model,d.device_type,d.selling_price_ugx FROM retailer_catalog_devices d WHERE d.active=1 AND d.org_id=? AND EXISTS(SELECT 1 FROM retailer_catalog_device_plans p WHERE p.catalog_device_id=d.id AND p.org_id=d.org_id AND p.visible=1) ORDER BY d.device_model`).bind(orgId).all();
    return reply({devices:q.results||[]},200,origin);
   }
   if(path==='/api/retailer/plans'&&method==='GET'){
    const deviceId=Number(url.searchParams.get('catalog_device_id')||0);
    const q=deviceId?await env.DB.prepare(`SELECT p.id,p.plan_name,p.total_amount_ugx,p.frequency,p.has_deposit,p.deposit_amount,p.deposit_due_days FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE v.catalog_device_id=? AND v.visible=1 AND v.org_id=? AND p.org_id=? ORDER BY p.id`).bind(deviceId,orgId,orgId).all():await env.DB.prepare(`SELECT DISTINCT p.id,p.plan_name,p.total_amount_ugx,p.frequency,p.has_deposit,p.deposit_amount,p.deposit_due_days FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE v.visible=1 AND v.org_id=? AND p.org_id=? ORDER BY p.id`).bind(orgId,orgId).all();
    const plans=[];for(const p of q.results||[]){const d=deviceId?{id:deviceId}:null;const rates=d?await env.DB.prepare('SELECT rate_percent FROM retailer_device_plan_rates WHERE retailer_email=? AND catalog_device_id=? AND plan_id=? AND org_id=? AND active=1').bind(email,d.id,p.id,orgId).first():null;const pct=Number(rates?.rate_percent||0);const price=d?await env.DB.prepare('SELECT selling_price_ugx FROM retailer_catalog_devices WHERE id=? AND org_id=?').bind(d.id,orgId).first():null;plans.push({...p,commission_rate_percent:pct,commission_rate_configured:Boolean(rates),commission_amount_ugx:Math.round(Number(price?.selling_price_ugx||0)*pct/100)});}
    return reply(plans,200,origin);
   }
   if(path==='/api/retailer/applications'&&method==='POST'){
    const b=await body(request),c=b.customer||{},g=Array.isArray(b.guarantors)?b.guarantors:[],d=b.device||{},deviceId=Number(b.catalog_device_id||d.catalog_device_id),planId=Number(b.plan_id);
    if(!cleanText(c.full_name)||!cleanText(c.nin))bad('Customer full name and NIN are required');
    if(!c.id_front_base64||!c.id_back_base64)bad('Capture or upload both the front and back of the customer national ID');
    const normalizedCustomerPhone=normalizeUgandaMobile(c.phone);if(!normalizedCustomerPhone)bad('A valid Uganda mobile number is required for customer repayments and phone notifications');c.phone=normalizedCustomerPhone;
    if(!/^(CM|CF)[A-Z0-9]{12}$/.test(cleanText(c.nin,30).toUpperCase()))bad('Enter a valid Uganda NIN (CM/CF plus 12 characters)');
    if(g.length>2||g.some(x=>(cleanText(x.full_name)||cleanText(x.phone)||cleanText(x.relationship))&&(!cleanText(x.full_name)||!cleanText(x.phone)||!cleanText(x.relationship))))bad('Complete name, phone and relationship for each guarantor you enter');
    const imei=cleanText(d.imei,20);
    if(!validImei(imei))bad('Enter a valid 15-digit IMEI with a correct check digit');
    d.imei=imei;
    const duplicateDevice=await env.DB.prepare('SELECT imei FROM devices WHERE imei=? LIMIT 1').bind(imei).first();
    if(duplicateDevice)bad('This IMEI is already registered',409);
    const duplicateApplication=await env.DB.prepare("SELECT id FROM retailer_applications WHERE json_extract(device_json,'$.imei')=? AND status IN ('pending','approved') LIMIT 1").bind(imei).first();
    if(duplicateApplication)bad('This IMEI already has an application awaiting review',409);
    const catalog=await env.DB.prepare('SELECT * FROM retailer_catalog_devices WHERE id=? AND active=1 AND org_id=?').bind(deviceId,orgId).first();if(!catalog)bad('Selected device is not available');
    const plan=await env.DB.prepare(`SELECT p.* FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE p.id=? AND p.org_id=? AND v.org_id=? AND v.catalog_device_id=? AND v.visible=1`).bind(planId,orgId,orgId,deviceId).first();if(!plan)bad('Selected plan is not visible for this device');
    const rate=await env.DB.prepare('SELECT rate_percent FROM retailer_device_plan_rates WHERE retailer_email=? AND catalog_device_id=? AND plan_id=? AND org_id=? AND active=1').bind(email,deviceId,planId,orgId).first();if(!rate)bad('Commission rate has not been configured for this retailer, device and plan',409);
    const ratePercent=Number(rate.rate_percent||0),commission=Math.round(Number(catalog.selling_price_ugx)*ratePercent/100),id=uuid();
    const customer={full_name:cleanText(c.full_name),phone:cleanText(c.phone,40),nin:cleanText(c.nin,30).toUpperCase(),dob:cleanText(c.dob,20),address:cleanText(c.address,500),occupation:cleanText(c.occupation,120),monthly_income:Number(c.monthly_income||0),media:{}};
    const guarantors=g.map(x=>({full_name:cleanText(x.full_name),phone:cleanText(x.phone,40),relationship:cleanText(x.relationship,80)}));
    const dev={imei:cleanText(d.imei,20),device_model:catalog.device_model,device_type:catalog.device_type,color:cleanText(d.color,60),catalog_device_id:deviceId};
    const mediaFields=[['customer_photo',c.photo_base64,customer.media],['customer_photo_with_retailer',c.photo_with_reseller_base64,customer.media],['customer_nin_front',c.id_front_base64,customer.media],['customer_nin_back',c.id_back_base64,customer.media],['device_photo',d.photo_base64||c.device_photo_base64,customer.media]];
    for(const [key,value,target] of mediaFields){const stored=await saveMedia(env,id,value,key);if(stored)target[key]=stored;}
    await env.DB.prepare(`INSERT INTO retailer_applications(id,retailer_email,customer_json,guarantors_json,device_json,catalog_device_id,plan_id,selling_price_ugx,commission_rate_percent,estimated_commission_ugx,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)`).bind(id,email,JSON.stringify(customer),JSON.stringify(guarantors),JSON.stringify(dev),deviceId,planId,catalog.selling_price_ugx,ratePercent,commission,orgId).run();
    await recordApplicationEvent(env,id,orgId,'submitted','retailer',email,'application_submitted',{plan_id:planId,device_imei:imei,selling_price_ugx:catalog.selling_price_ugx});
    await notifyAdmins(env,orgId,'new_retailer_application','A retailer submitted a customer application for device '+imei+'.');
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'application_submitted',`Customer application ${id} has been submitted for admin review.`,orgId).run();
    return reply({ok:true,id,commission:{rate_percent:ratePercent,commission_amount_ugx:commission}},201,origin);
   }
   if(path==='/api/retailer/applications'&&method==='GET'){
    const q=await env.DB.prepare(`SELECT a.*,p.plan_name,p.has_deposit,p.deposit_amount,p.deposit_due_days,d.enrollment_status,d.payment_code,d.enrollment_expires_at,
      COALESCE((SELECT s.amount_paid_ugx FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1),0) AS first_paid_ugx,
      (SELECT s.due_date FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1) AS first_due_date
      FROM retailer_applications a LEFT JOIN payment_plans p ON p.id=a.plan_id AND p.org_id=a.org_id
      LEFT JOIN devices d ON d.imei=json_extract(a.device_json,'$.imei') AND d.org_id=a.org_id
      WHERE a.retailer_email=? AND a.org_id=? ORDER BY a.created_at DESC LIMIT 100`).bind(email,orgId).all();
    const history=await applicationHistoryMap(env,q.results||[],false,orgId);
    return reply((q.results||[]).map(a=>({id:a.id,status:applicationWorkflowStatus(a),history:history[a.id]||[],created_at:a.created_at,reviewed_at:a.reviewed_at,denial_reason:a.decision_reason,
      deposit_amount_ugx:Number(a.has_deposit)===1?Number(a.deposit_amount||0):0,deposit_paid_ugx:Number(a.first_paid_ugx||0),deposit_due_date:a.first_due_date||null,
      customer:JSON.parse(a.customer_json),guarantors:JSON.parse(a.guarantors_json),device:{...JSON.parse(a.device_json),selling_price_ugx:a.selling_price_ugx,payment_code:a.payment_code||null,enrollment_expires_at:a.enrollment_expires_at||null},
      plan:{id:a.plan_id,plan_name:a.plan_name,has_deposit:Number(a.has_deposit)===1,deposit_amount_ugx:Number(a.deposit_amount||0),deposit_due_days:Number(a.deposit_due_days||0)},
      commission:{rate_percent:a.commission_rate_percent,commission_amount_ugx:a.estimated_commission_ugx}})),200,origin);
   }
   if(path==='/api/retailer/notifications'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_notifications WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC LIMIT 100').bind(email,orgId).all();return reply(q.results||[],200,origin);}
   if(path==='/api/retailer/withdrawals'&&method==='GET'){
    const commissions=await env.DB.prepare("SELECT COALESCE(SUM(commission_amount_ugx),0) earned FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? AND provisioned_at IS NOT NULL AND status IN ('earned','reserved','paid')").bind(email,orgId).first();
    const w=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC').bind(email,orgId).all();
    const reserved=(w.results||[]).filter(x=>['pending','approved','paid'].includes(x.status)).reduce((s,x)=>s+Number(x.amount_ugx),0);
    const earned=Number(commissions?.earned||0);const paid=(w.results||[]).filter(x=>x.status==='paid').reduce((s,x)=>s+Number(x.amount_ugx),0);
    const commissionsRows=await env.DB.prepare('SELECT * FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC').bind(email,orgId).all();
    return reply({earned_ugx:earned,withdrawn_or_reserved_ugx:reserved,available_ugx:Math.max(0,earned-reserved),withdrawals:w.results||[],commissions:commissionsRows.results||[]},200,origin);
   }
   if(path==='/api/retailer/withdrawals'&&method==='POST'){
    const b=await body(request),amount=Number(b.amount_ugx);if(!Number.isSafeInteger(amount)||amount<=0)bad('Enter a positive whole-number withdrawal amount');
    const data=await env.DB.prepare("SELECT COALESCE(SUM(commission_amount_ugx),0) earned FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? AND provisioned_at IS NOT NULL AND status IN ('earned','reserved','paid')").bind(email,orgId).first();
    const rows=await env.DB.prepare("SELECT COALESCE(SUM(amount_ugx),0) reserved FROM retailer_withdrawals WHERE retailer_email=? AND org_id=? AND status IN ('pending','approved','paid')").bind(email,orgId).first();
    if(amount>Number(data?.earned||0)-Number(rows?.reserved||0))bad('Withdrawal exceeds your available earned commission',409);
    const id=uuid();await env.DB.prepare('INSERT INTO retailer_withdrawals(id,retailer_email,amount_ugx,org_id) VALUES(?,?,?,?)').bind(id,email,amount,orgId).run();
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'withdrawal_requested',`Withdrawal request ${id} for UGX ${amount.toLocaleString('en-US')} is awaiting admin review.`,orgId).run();await notifyRetailer(env,email,orgId,'withdrawal_requested','Your withdrawal request '+id+' is awaiting admin review.');await notifyAdmins(env,orgId,'withdrawal_requested','Retailer '+email+' requested a commission withdrawal of UGX '+amount.toLocaleString('en-US')+'.');return reply({ok:true,id},201,origin);
   }
   return reply({error:'Retailer endpoint not found'},404,origin);
  }
  const admin=await getRequestAdmin(request,env);if(!admin)return reply({error:'Unauthorized'},401,origin);if(admin.role!=='SUPER_ADMIN'&&!admin.org_id)return reply({error:'Organization context required'},403,origin);const orgFilter=admin.role==='SUPER_ADMIN';
  if(path==='/api/admin/retailer/media'&&method==='GET'){
   const appId=cleanText(url.searchParams.get('application_id'),80),key=cleanText(url.searchParams.get('key'),300);
   if(!appId||!key.startsWith(`retailer-kyc/${appId}/`))bad('Invalid KYC media reference',400);
   const row=await env.DB.prepare('SELECT id FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(appId,orgFilter?1:0,admin.org_id).first();if(!row)return reply({error:'Application not found'},404,origin);
   const object=await env.MEDIA_BUCKET.get(key);if(!object)return reply({error:'KYC image not found'},404,origin);
   const bytes=new Uint8Array(await object.arrayBuffer());let binary='';for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
   const type=object.httpMetadata?.contentType||'image/jpeg';return reply({data_url:`data:${type};base64,${btoa(binary)}`},200,origin);
  }
  if(path==='/api/admin/retailer/catalog'&&method==='GET'){
   const q=await env.DB.prepare('SELECT * FROM retailer_catalog_devices WHERE (?=1 OR org_id=?) ORDER BY created_at DESC').bind(orgFilter?1:0,admin.org_id).all();const p=await env.DB.prepare('SELECT * FROM retailer_catalog_device_plans WHERE (?=1 OR org_id=?)').bind(orgFilter?1:0,admin.org_id).all();return reply({devices:q.results||[],device_plans:p.results||[]},200,origin);
  }
  if(path==='/api/admin/retailer/catalog'&&method==='POST'){
   const b=await body(request),model=cleanText(b.device_model,160),type=cleanText(b.device_type||'Smartphone',80),price=Number(b.selling_price_ugx),plans=Array.isArray(b.plan_ids)?[...new Set(b.plan_ids.map(Number).filter(Number.isSafeInteger))]:[];
   if(!model||!Number.isSafeInteger(price)||price<=0||!plans.length)bad('Device model, positive selling price and at least one plan are required');
   const id=Number(b.id||0);let catalogId=id;let catalogOrg=admin.org_id;if(admin.role==='SUPER_ADMIN'){catalogOrg=cleanText(b.org_id,128);if(!catalogOrg&&id){const old=await env.DB.prepare('SELECT org_id FROM retailer_catalog_devices WHERE id=?').bind(id).first();catalogOrg=old?.org_id||'';}if(!catalogOrg)catalogOrg='org-signal-electronics';const org=await env.DB.prepare("SELECT id FROM organizations WHERE id=? AND status='active'").bind(catalogOrg).first();if(!org)bad('Select an active organisation for this catalogue item');}if(id){await env.DB.prepare('UPDATE retailer_catalog_devices SET device_model=?,device_type=?,selling_price_ugx=?,active=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?').bind(model,type,price,b.active===false?0:1,id,catalogOrg).run();}else{const ins=await env.DB.prepare('INSERT INTO retailer_catalog_devices(device_model,device_type,selling_price_ugx,org_id) VALUES(?,?,?,?)').bind(model,type,price,catalogOrg||'org-signal-electronics').run();catalogId=Number(ins?.meta?.last_row_id||0);}
   const row={id:catalogId};if(!row.id)bad('Could not create retailer catalogue device',500);const owned=await env.DB.prepare('SELECT id FROM retailer_catalog_devices WHERE id=? AND org_id=?').bind(row.id,catalogOrg||'org-signal-electronics').first();if(!owned)bad('Catalogue item is not in the selected organisation',404);
   for(const pid of plans){const valid=await env.DB.prepare('SELECT id FROM payment_plans WHERE id=? AND org_id=?').bind(pid,catalogOrg||'org-signal-electronics').first();if(!valid)bad(`Payment plan ${pid} does not exist`);await env.DB.prepare('INSERT INTO retailer_catalog_device_plans(catalog_device_id,plan_id,visible,org_id) VALUES(?,?,1,?) ON CONFLICT(catalog_device_id,plan_id) DO UPDATE SET visible=1,org_id=excluded.org_id').bind(row.id,pid,catalogOrg||'org-signal-electronics').run();}
   await env.DB.prepare('UPDATE retailer_catalog_device_plans SET visible=0 WHERE catalog_device_id=? AND org_id=? AND plan_id NOT IN ('+plans.map(()=>'?').join(',')+')').bind(row.id,catalogOrg||'org-signal-electronics',...plans).run();
   return reply({ok:true,id:row.id},200,origin);
  }
  if(path==='/api/admin/retailer/plans'&&method==='GET'){const q=await env.DB.prepare('SELECT id,plan_name,total_amount_ugx,frequency,org_id FROM payment_plans WHERE (?=1 OR org_id=?) ORDER BY id').bind(orgFilter?1:0,admin.org_id).all();const v=await env.DB.prepare('SELECT * FROM retailer_catalog_device_plans WHERE (?=1 OR org_id=?)').bind(orgFilter?1:0,admin.org_id).all();return reply({plans:q.results||[],visibility:v.results||[]},200,origin);}
  if(path==='/api/admin/retailer/commission-rates'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_device_plan_rates WHERE (?=1 OR org_id=?) ORDER BY retailer_email,catalog_device_id,plan_id').bind(orgFilter?1:0,admin.org_id).all();const r=await env.DB.prepare('SELECT email,name,org_id FROM resellers WHERE (?=1 OR org_id=?) ORDER BY email').bind(orgFilter?1:0,admin.org_id).all();return reply({rates:q.results||[],retailers:r.results||[]},200,origin);}
  if(path==='/api/admin/retailer/commission-rates'&&method==='POST'){
   const b=await body(request),email=emailOf(b.retailer_email),deviceId=Number(b.catalog_device_id),planId=Number(b.plan_id),rate=Number(b.rate_percent);if(!Number.isFinite(rate)||rate<0||rate>100)bad('Commission rate must be between 0 and 100');
   const targetOrg=admin.role==='SUPER_ADMIN'?(cleanText(b.org_id,128)||'org-signal-electronics'):admin.org_id;const retailer=await env.DB.prepare('SELECT email,org_id FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,targetOrg).first();if(!retailer)bad('Retailer is not registered in the selected organisation',404);
   const valid=await env.DB.prepare('SELECT 1 ok FROM retailer_catalog_device_plans WHERE catalog_device_id=? AND plan_id=? AND visible=1 AND org_id=?').bind(deviceId,planId,retailer.org_id).first();if(!valid)bad('Device and plan are not enabled together');
   await env.DB.prepare(`INSERT INTO retailer_device_plan_rates(retailer_email,catalog_device_id,plan_id,rate_percent,active,updated_by,org_id) VALUES(?,?,?,?,1,?,?) ON CONFLICT(retailer_email,catalog_device_id,plan_id) DO UPDATE SET rate_percent=excluded.rate_percent,active=1,updated_by=excluded.updated_by,org_id=excluded.org_id,updated_at=CURRENT_TIMESTAMP`).bind(email,deviceId,planId,rate,admin.email,retailer.org_id).run();return reply({ok:true},200,origin);
  }
  if(path==='/api/admin/retailer/applications'&&method==='GET'){
   const q=await env.DB.prepare(`SELECT a.*,p.plan_name,p.has_deposit,p.deposit_amount,p.deposit_due_days,d.enrollment_status,d.payment_code,d.enrollment_expires_at,
     COALESCE((SELECT s.amount_paid_ugx FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1),0) AS first_paid_ugx,
     (SELECT s.due_date FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1) AS first_due_date
     FROM retailer_applications a LEFT JOIN payment_plans p ON p.id=a.plan_id AND p.org_id=a.org_id
     LEFT JOIN devices d ON d.imei=json_extract(a.device_json,'$.imei') AND d.org_id=a.org_id
     WHERE (?=1 OR a.org_id=?) ORDER BY a.created_at DESC LIMIT 200`).bind(orgFilter?1:0,admin.org_id).all();
   const history=await applicationHistoryMap(env,q.results||[],orgFilter,admin.org_id);
   return reply({applications:(q.results||[]).map(a=>({...a,history:history[a.id]||[],workflow_status:applicationWorkflowStatus(a),deposit_amount_ugx:Number(a.has_deposit)===1?Number(a.deposit_amount||0):0,deposit_paid_ugx:Number(a.first_paid_ugx||0),deposit_due_date:a.first_due_date||null,customer:JSON.parse(a.customer_json),guarantors:JSON.parse(a.guarantors_json),device:{...JSON.parse(a.device_json),payment_code:a.payment_code||null,enrollment_expires_at:a.enrollment_expires_at||null}}))},200,origin);
  }
  const decision=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/decision$/);
  if(decision&&method==='POST'){
   const id=decodeURIComponent(decision[1]),b=await body(request),choice=String(b.decision||'').toLowerCase(),reason=cleanText(b.reason,1000);
   if(!['approve','reject'].includes(choice))bad('Decision must be approve or reject');
   if(choice==='reject'&&!reason)bad('A rejection reason is required');
   const a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();
   if(!a)return reply({error:'Application not found'},404,origin);
   if(a.status!=='pending'&&!(a.status==='approved'&&choice==='approve'))return reply({error:'Application is no longer awaiting this decision'},409,origin);
   if(choice==='reject'){
    const changed=await env.DB.prepare("UPDATE retailer_applications SET status='rejected',decision_reason=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending' AND (?=1 OR org_id=?)").bind(reason,admin.email,id,orgFilter?1:0,admin.org_id).run();
    if(!changed.meta?.changes)bad('Application decision was already recorded',409);
    await recordApplicationEvent(env,id,a.org_id,'rejected','admin',admin.email,'application_rejected',{reason});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'application_rejected','Your customer application '+id+' was rejected. Reason: '+reason,a.org_id).run();
    await notifyRetailer(env,a.retailer_email,a.org_id,'application_rejected','Your customer application '+id+' was rejected. Reason: '+reason);
    return reply({ok:true,status:'rejected'},200,origin);
   }
   const plan=await env.DB.prepare('SELECT has_deposit,deposit_amount FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,a.org_id).first();
   if(!plan)return reply({error:'Selected payment plan no longer exists'},409,origin);
   if(Number(plan.has_deposit)===1&&Number(plan.deposit_amount||0)>0)normalizeUgandaMobile(JSON.parse(a.customer_json||'{}').phone);
   if(a.status==='pending'){
    const changed=await env.DB.prepare("UPDATE retailer_applications SET status='approved',decision_reason=NULL,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending' AND (?=1 OR org_id=?)").bind(admin.email,id,orgFilter?1:0,admin.org_id).run();
    if(!changed.meta?.changes)bad('Application decision was already recorded',409);
    await recordApplicationEvent(env,id,a.org_id,'approved','admin',admin.email,'application_approved',{});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'application_approved','Your customer application '+id+' has been approved. The initial deposit request will be sent to the customer phone if the selected plan requires one.',a.org_id).run();
    await notifyRetailer(env,a.retailer_email,a.org_id,'application_approved','Your customer application '+id+' was approved.');
    await notifyAdmins(env,a.org_id,'application_approved','Application '+id+' was approved and device preparation is starting.');
   }
   const internalUrl=new URL('/api/admin/retailer/applications/'+encodeURIComponent(id)+'/register',url.origin);
   const internalHeaders=new Headers(request.headers);internalHeaders.set('Content-Type','application/json');
   const internalRequest=new Request(internalUrl,{method:'POST',headers:internalHeaders,body:'{}'});
   const registrationResponse=await handleRetailerWorkflowRoute(internalRequest,env);
   const registration=await registrationResponse.json().catch(()=>({}));
   if(!registrationResponse.ok)return reply({ok:false,status:'approved',registration_pending:true,error:registration.error||'Device preparation is pending; retry approval after resolving the issue.'},202,origin);
   await env.DB.prepare("UPDATE devices SET enrollment_token_hash=NULL,enrollment_expires_at=NULL WHERE imei=? AND org_id=? AND enrollment_status<>'enrolled'").bind(registration.device_imei,a.org_id).run();
   const refreshed=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND org_id=?').bind(id,a.org_id).first();
   const deposit=await requestApplicationDeposit(env,refreshed,url.origin);
   return reply({ok:true,status:'approved',workflow_status:deposit.status==='paid'?'ready_to_provision':deposit.required?'deposit_pending':'ready_to_provision',
    device_imei:registration.device_imei,payment_code:registration.payment_code,deposit},200,origin);
  }
  const depositRetry=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/deposit$/);
  if(depositRetry&&method==='POST'){
   const id=decodeURIComponent(depositRetry[1]),a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();
   if(!a)return reply({error:'Application not found'},404,origin);
   if(a.status!=='registered')bad('Device preparation must complete before requesting the deposit',409);
   const deposit=await requestApplicationDeposit(env,a,url.origin);
   return reply({ok:true,deposit},200,origin);
  }
  const register=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/register$/);
  if(register&&method==='POST'){
   const id=decodeURIComponent(register[1]),b=await body(request);
   const a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();if(!a)return reply({error:'Application not found'},404,origin);if(a.status!=='approved')bad('Only approved applications can be registered',409);
   const d=JSON.parse(a.device_json),c=JSON.parse(a.customer_json),gs=JSON.parse(a.guarantors_json),imei=cleanText(b.imei||d.imei,20);if(!validImei(imei))bad('Enter a valid 15-digit IMEI with a correct check digit');
   const p=await env.DB.prepare('SELECT * FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,a.org_id).first();if(!p)bad('Selected plan no longer exists');
   const exists=await env.DB.prepare('SELECT imei FROM devices WHERE imei=?').bind(imei).first();if(exists)bad('This IMEI is already registered',409);
   const installments=await env.DB.prepare('SELECT installment_number,offset_days,amount_ugx,label FROM plan_installments WHERE plan_id=? AND org_id=? ORDER BY installment_number').bind(a.plan_id,a.org_id).all();
   let scheduleRows=installments.results||[];
   const depositAmount=Number(p.has_deposit)===1?Math.round(Number(p.deposit_amount||0)):0;
   if(scheduleRows.length&&depositAmount>0){
    const depositIndex=scheduleRows.findIndex(row=>String(row.label||'').trim().toLowerCase()==='deposit');
    if(depositIndex>=0){const depositRow=scheduleRows.splice(depositIndex,1)[0];scheduleRows=[depositRow,...scheduleRows];}
    else scheduleRows=[{installment_number:1,offset_days:Number(p.deposit_due_days||0),amount_ugx:depositAmount,label:'Deposit'},...scheduleRows];
   }
   if(!scheduleRows.length){
    const count=Math.max(1,Math.min(2000,Number(p.installment_count||p.period_count||1)));
    const frequency=String(p.frequency||p.period_type||'monthly').toLowerCase();
    const stepDays=frequency.includes('week')?7:frequency.includes('month')?0:1;
    scheduleRows=[];
    if(Number(p.has_deposit)===1&&Number(p.deposit_amount)>0) scheduleRows.push({installment_number:1,offset_days:Number(p.deposit_due_days||0),amount_ugx:Number(p.deposit_amount)});
    for(let i=0;i<count;i++) scheduleRows.push({installment_number:scheduleRows.length+1,offset_days:stepDays===0?null:i*stepDays,amount_ugx:Number(p.amount_per_period||Math.ceil(Number(p.total_amount_ugx||0)/count)),month_index:stepDays===0?i:null});
   }
   scheduleRows=scheduleRows.map((row,index)=>({...row,installment_number:index+1}));
   if(depositAmount>0&&Number(scheduleRows[0]?.amount_ugx||0)!==depositAmount)bad('The initial deposit must be the first repayment schedule item before the application can be approved',409);
   const scheduleTotal=Math.round(scheduleRows.reduce((sum,row)=>sum+Number(row.amount_ugx||0),0));
   if(scheduleTotal!==Math.round(Number(p.total_amount_ugx||0)))bad('The saved installment schedule does not match the plan total. Admin must correct the plan schedule before approval.',409);
   const rate=Number(a.commission_rate_percent),amount=Math.round(Number(a.selling_price_ugx)*rate/100),customerMedia=c.media||{},now=new Date();
   const startDate=cleanText(b.start_date,10)||now.toISOString().slice(0,10);
   if(!/^\d{4}-\d{2}-\d{2}$/.test(startDate)||Number.isNaN(Date.parse(startDate+'T00:00:00.000Z'))||new Date(startDate+'T00:00:00.000Z').toISOString().slice(0,10)!==startDate)bad('Enter a valid first installment date');
   const baseDate=new Date(startDate+'T00:00:00.000Z');
   const enrollmentToken=cleanText(b.enrollment_token,64).toLowerCase()||randomToken();if(!/^[a-f0-9]{64}$/.test(enrollmentToken))bad('Invalid enrollment credential');
   const enrollmentTokenHash=await sha(enrollmentToken),enrollmentExpiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
   let paymentCode=generatePaymentCode();for(let attempt=0;attempt<10;attempt++){const collision=await env.DB.prepare('SELECT imei FROM devices WHERE payment_code=?').bind(paymentCode).first();if(!collision)break;paymentCode=generatePaymentCode();}
   const paymentCodeCollision=await env.DB.prepare('SELECT imei FROM devices WHERE payment_code=?').bind(paymentCode).first();if(paymentCodeCollision)bad('Could not generate a unique payment code. Please retry.',503);
   const dueDate=(row)=>{const due=new Date(baseDate);if(row.month_index!==undefined&&row.month_index!==null){const day=baseDate.getUTCDate();due.setUTCDate(1);due.setUTCMonth(baseDate.getUTCMonth()+Number(row.month_index));const lastDay=new Date(Date.UTC(due.getUTCFullYear(),due.getUTCMonth()+1,0)).getUTCDate();due.setUTCDate(Math.min(day,lastDay));}else due.setUTCDate(due.getUTCDate()+Number(row.offset_days||0));return due.toISOString().slice(0,10);};
   const statements=[
    env.DB.prepare("INSERT INTO devices(imei,customer_name,customer_phone,status,reseller_email,org_id,payment_code,enrollment_token_hash,enrollment_expires_at,enrollment_status) VALUES(?,?,?,'active',?,?,?,?,?,'pending')").bind(imei,c.full_name,c.phone||null,a.retailer_email,a.org_id,paymentCode,enrollmentTokenHash,enrollmentExpiresAt),
    env.DB.prepare('INSERT INTO customers(imei,full_name,phone,nin,dob,address,photo_url,photo_with_reseller_url,device_photo_url,id_front_url,id_back_url,occupation,monthly_income,kyc_status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(imei,c.full_name,c.phone||null,c.nin,c.dob||null,c.address||null,customerMedia.customer_photo||null,customerMedia.customer_photo_with_retailer||null,customerMedia.device_photo||null,customerMedia.customer_nin_front||null,customerMedia.customer_nin_back||null,c.occupation||null,Number(c.monthly_income||0),'pending',a.org_id),
    env.DB.prepare("UPDATE customers SET nin_verified=1,kyc_status='verified',updated_at=CURRENT_TIMESTAMP WHERE imei=? AND org_id=?").bind(imei,a.org_id),
    ...gs.map((g,i)=>env.DB.prepare('INSERT INTO guarantors(customer_imei,slot,full_name,phone,relationship,org_id) VALUES(?,?,?,?,?,?)').bind(imei,i+1,g.full_name,g.phone,g.relationship||null,a.org_id)),
    ...scheduleRows.map(row=>env.DB.prepare("INSERT INTO schedules(device_imei,org_id,plan_id,installment_number,due_date,amount_due_ugx,status) VALUES(?,?,?,?,?,?,'pending')").bind(imei,a.org_id,a.plan_id,row.installment_number,dueDate(row),row.amount_ugx)),
    env.DB.prepare("UPDATE retailer_applications SET status='registered',device_json=?,registered_by=?,registered_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='approved' AND org_id=?").bind(JSON.stringify({...d,imei}),admin.email,id,a.org_id),
    env.DB.prepare('INSERT INTO retailer_device_commissions(id,retailer_email,application_id,device_imei,catalog_device_id,plan_id,device_model,plan_name,device_selling_price_ugx,rate_percent,commission_amount_ugx,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(uuid(),a.retailer_email,id,imei,a.catalog_device_id,a.plan_id,d.device_model,p.plan_name,a.selling_price_ugx,rate,amount,a.org_id),
    env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'device_registered',`Device ${d.device_model} (${imei}) was registered with ${p.plan_name}. Estimated commission: UGX ${amount.toLocaleString('en-US')}; it becomes payable after DPC provisioning is confirmed.`,a.org_id),
    env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(uuid(),id,'registered','admin',admin.email,'device_registered',JSON.stringify({device_imei:imei,plan_id:a.plan_id}),a.org_id),
   ];
   await env.DB.batch(statements);return reply({ok:true,device_imei:imei,plan_id:a.plan_id,installments_created:scheduleRows.length,commission_amount_ugx:amount,payment_code:paymentCode,enrollment_token:enrollmentToken,enrollment_expires_at:enrollmentExpiresAt,start_date:startDate},201,origin);
  }
  if(path==='/api/admin/retailer/commissions'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_device_commissions WHERE (?=1 OR org_id=?) ORDER BY created_at DESC LIMIT 500').bind(orgFilter?1:0,admin.org_id).all();return reply({commissions:q.results||[]},200,origin);}
  if(path==='/api/admin/retailer/withdrawals'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE (?=1 OR org_id=?) ORDER BY created_at DESC LIMIT 200').bind(orgFilter?1:0,admin.org_id).all();return reply({withdrawals:q.results||[]},200,origin);}
  const wd=path.match(/^\/api\/admin\/retailer\/withdrawals\/([^/]+)\/decision$/);
  if(wd&&method==='POST'){
   const id=decodeURIComponent(wd[1]),b=await body(request),choice=String(b.decision||'').toLowerCase(),ref=cleanText(b.payout_reference,160);if(!['approve','reject','paid'].includes(choice))bad('Decision must be approve, reject or paid');
   const row=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();if(!row)return reply({error:'Withdrawal not found'},404,origin);if(['approve','reject'].includes(choice)&&row.status!=='pending')bad('Only pending withdrawals can be approved or rejected',409);if(choice==='paid'&&row.status!=='approved')bad('Only an approved withdrawal can be marked paid',409);if(choice==='paid'&&!ref)bad('Payout reference is required to mark paid');
   const status=choice==='approve'?'approved':choice==='reject'?'rejected':'paid';const changed=await env.DB.prepare('UPDATE retailer_withdrawals SET status=?,payout_reference=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status NOT IN (\'paid\',\'rejected\') AND (?=1 OR org_id=?)').bind(status,ref||null,admin.email,id,orgFilter?1:0,admin.org_id).run();if(!changed.meta?.changes)bad('Withdrawal is already closed or was updated by another admin',409);await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),row.retailer_email,'withdrawal_'+status,`Your withdrawal ${id} is ${status}.${ref?' Reference: '+ref:''}`,row.org_id).run();await notifyRetailer(env,row.retailer_email,row.org_id,'withdrawal_'+status,'Your withdrawal '+id+' is '+status+'.'+(ref?' Reference: '+ref:''));await notifyAdmins(env,row.org_id,'withdrawal_'+status,'Withdrawal '+id+' for '+row.retailer_email+' is '+status+'.');return reply({ok:true,status},200,origin);
  }
  return reply({error:'Admin retailer endpoint not found'},404,origin);
 }catch(e){const status=Number.isInteger(e.status)?e.status:500;console.error('Retailer workflow error',path,method,e.message);return reply({error:status>=500?'The request could not be completed':e.message},status,origin);}
}
,'i').test(key))bad('Invalid KYC media reference',400);
    const row=await env.DB.prepare('SELECT id FROM retailer_applications WHERE id=? AND retailer_email=? AND org_id=?').bind(appId,email,orgId).first();
    if(!row)return reply({error:'Application not found'},404,origin);
    if(!env.MEDIA_BUCKET)return reply({error:'KYC image storage is unavailable'},503,origin);
    const object=await env.MEDIA_BUCKET.get(key);if(!object)return reply({error:'KYC image not found'},404,origin);
    const bytes=new Uint8Array(await object.arrayBuffer());let binary='';
    for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
    const type=object.httpMetadata?.contentType||'image/jpeg';
    return reply({data_url:`data:${type};base64,${btoa(binary)}`},200,origin);
   }
   const provision=path.match(/^\/api\/retailer\/applications\/([^/]+)\/provision$/);
   if(provision&&method==='POST'){
    const id=decodeURIComponent(provision[1]),a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND retailer_email=? AND org_id=?').bind(id,email,orgId).first();
    if(!a)return reply({error:'Application not found'},404,origin);
    if(a.status!=='registered')bad('The application must be approved and prepared before provisioning',409);
    const d=JSON.parse(a.device_json||'{}'),plan=await env.DB.prepare('SELECT has_deposit,deposit_amount FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,orgId).first();
    if(!plan)bad('Selected payment plan no longer exists',409);
    if(Number(plan.has_deposit)===1&&Number(plan.deposit_amount||0)>0){
     const deposit=await env.DB.prepare('SELECT amount_due_ugx,amount_paid_ugx FROM schedules WHERE device_imei=? AND org_id=? ORDER BY installment_number LIMIT 1').bind(d.imei,orgId).first();
     if(!deposit||Number(deposit.amount_due_ugx)!==Number(plan.deposit_amount)||Number(deposit.amount_paid_ugx||0)<Number(deposit.amount_due_ugx))bad('The exact initial deposit must be confirmed by RohoPay before you can provision this device',409);
    }
    const device=await env.DB.prepare('SELECT imei,enrollment_status,payment_code,enrollment_expires_at FROM devices WHERE imei=? AND org_id=?').bind(d.imei,orgId).first();
    if(!device)bad('Approved device record not found',404);
    if(device.enrollment_status==='enrolled')return reply({ok:true,already_provisioned:true,device_imei:d.imei},200,origin);
    if(device.enrollment_expires_at&&Date.parse(device.enrollment_expires_at)<=Date.now())await recordApplicationEvent(env,id,orgId,'provisioning_failed','system','DPC','enrollment_token_expired',{device_imei:d.imei,expired_at:device.enrollment_expires_at});
    const token=randomToken(),tokenHash=await sha(token),expires=new Date(Date.now()+24*60*60*1000).toISOString();
    await env.DB.prepare("UPDATE devices SET enrollment_token_hash=?,enrollment_expires_at=?,enrollment_status='pending' WHERE imei=? AND org_id=? AND enrollment_status<>'enrolled'").bind(tokenHash,expires,d.imei,orgId).run();
    await recordApplicationEvent(env,id,orgId,'provisioning','retailer',email,'retailer_started_provisioning',{device_imei:d.imei});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'provisioning_started','You started DPC provisioning for device '+d.imei+'. Complete enrollment within 24 hours.',orgId).run();
    await notifyRetailer(env,email,orgId,'provisioning_started','DPC provisioning started for device '+d.imei+'. Complete enrollment within 24 hours.');
    return reply({ok:true,device_imei:d.imei,payment_code:device.payment_code,enrollment_token:token,enrollment_expires_at:expires},200,origin);
   }

   if(path==='/api/retailer/push-token'&&method==='POST'){
    const b=await body(request),token=cleanText(b.fcm_token,4096);
    if(token.length<40)bad('A valid Firebase device token is required');
    const result=await env.DB.prepare('UPDATE resellers SET fcm_token=?,updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=?').bind(token,email,orgId).run();
    if(!result.meta?.changes)bad('Retailer account not found',404);
    return reply({ok:true,push_registered:true},200,origin);
   }
   if(path==='/api/retailer/profile'&&method==='GET'){
    const row=await env.DB.prepare('SELECT email,name,phone,region,address,occupation,photo_url,nin,nin_verified,id_front_url,id_back_url,org_id FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,orgId).first();
    if(!row)return reply({error:'Retailer profile not found'},404,origin);
    return reply({profile:{
      email:row.email,name:row.name,phone:row.phone,region:row.region,address:row.address||'',
      occupation:row.occupation||'',nin:row.nin||'',nin_verified:Number(row.nin_verified)===1,
      id_front_url:await retailerProfilePhotoDataUrl(env,row.id_front_url),
      id_back_url:await retailerProfilePhotoDataUrl(env,row.id_back_url),
      photo_url:await retailerProfilePhotoDataUrl(env,row.photo_url),
      kyc_locked:Number(row.nin_verified)===1,kyc_verified:Number(row.nin_verified)===1
    }},200,origin);
   }
   if(path==='/api/retailer/profile'&&method==='PUT'){
    const b=await body(request),row=await env.DB.prepare('SELECT email,photo_url FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,orgId).first();
    if(!row)return reply({error:'Retailer profile not found'},404,origin);
    let photo=row.photo_url;
    if(b.photo_base64){photo=await saveRetailerProfilePhoto(env,orgId,email,b.photo_base64);}
    if(!photo)bad('Capture a profile photo before saving');
    await env.DB.prepare('UPDATE resellers SET photo_url=?,updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=?').bind(photo,email,orgId).run();
    await env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('retailer',?,'retailer_profile_photo_updated',?,?)").bind(email,JSON.stringify({updated_by:email}),orgId).run();
    return reply({ok:true,profile:{email,photo_url:await retailerProfilePhotoDataUrl(env,photo)}},200,origin);
   }
   if(path==='/api/retailer/catalog'&&method==='GET'){
    const q=await env.DB.prepare(`SELECT d.id,d.device_model,d.device_type,d.selling_price_ugx FROM retailer_catalog_devices d WHERE d.active=1 AND d.org_id=? AND EXISTS(SELECT 1 FROM retailer_catalog_device_plans p WHERE p.catalog_device_id=d.id AND p.org_id=d.org_id AND p.visible=1) ORDER BY d.device_model`).bind(orgId).all();
    return reply({devices:q.results||[]},200,origin);
   }
   if(path==='/api/retailer/plans'&&method==='GET'){
    const deviceId=Number(url.searchParams.get('catalog_device_id')||0);
    const q=deviceId?await env.DB.prepare(`SELECT p.id,p.plan_name,p.total_amount_ugx,p.frequency,p.has_deposit,p.deposit_amount,p.deposit_due_days FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE v.catalog_device_id=? AND v.visible=1 AND v.org_id=? AND p.org_id=? ORDER BY p.id`).bind(deviceId,orgId,orgId).all():await env.DB.prepare(`SELECT DISTINCT p.id,p.plan_name,p.total_amount_ugx,p.frequency,p.has_deposit,p.deposit_amount,p.deposit_due_days FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE v.visible=1 AND v.org_id=? AND p.org_id=? ORDER BY p.id`).bind(orgId,orgId).all();
    const plans=[];for(const p of q.results||[]){const d=deviceId?{id:deviceId}:null;const rates=d?await env.DB.prepare('SELECT rate_percent FROM retailer_device_plan_rates WHERE retailer_email=? AND catalog_device_id=? AND plan_id=? AND org_id=? AND active=1').bind(email,d.id,p.id,orgId).first():null;const pct=Number(rates?.rate_percent||0);const price=d?await env.DB.prepare('SELECT selling_price_ugx FROM retailer_catalog_devices WHERE id=? AND org_id=?').bind(d.id,orgId).first():null;plans.push({...p,commission_rate_percent:pct,commission_rate_configured:Boolean(rates),commission_amount_ugx:Math.round(Number(price?.selling_price_ugx||0)*pct/100)});}
    return reply(plans,200,origin);
   }
   if(path==='/api/retailer/applications'&&method==='POST'){
    const b=await body(request),c=b.customer||{},g=Array.isArray(b.guarantors)?b.guarantors:[],d=b.device||{},deviceId=Number(b.catalog_device_id||d.catalog_device_id),planId=Number(b.plan_id);
    if(!cleanText(c.full_name)||!cleanText(c.nin))bad('Customer full name and NIN are required');
    if(!c.id_front_base64||!c.id_back_base64)bad('Capture or upload both the front and back of the customer national ID');
    const normalizedCustomerPhone=normalizeUgandaMobile(c.phone);if(!normalizedCustomerPhone)bad('A valid Uganda mobile number is required for customer repayments and phone notifications');c.phone=normalizedCustomerPhone;
    if(!/^(CM|CF)[A-Z0-9]{12}$/.test(cleanText(c.nin,30).toUpperCase()))bad('Enter a valid Uganda NIN (CM/CF plus 12 characters)');
    if(g.length>2||g.some(x=>(cleanText(x.full_name)||cleanText(x.phone)||cleanText(x.relationship))&&(!cleanText(x.full_name)||!cleanText(x.phone)||!cleanText(x.relationship))))bad('Complete name, phone and relationship for each guarantor you enter');
    const imei=cleanText(d.imei,20);
    if(!validImei(imei))bad('Enter a valid 15-digit IMEI with a correct check digit');
    d.imei=imei;
    const duplicateDevice=await env.DB.prepare('SELECT imei FROM devices WHERE imei=? LIMIT 1').bind(imei).first();
    if(duplicateDevice)bad('This IMEI is already registered',409);
    const duplicateApplication=await env.DB.prepare("SELECT id FROM retailer_applications WHERE json_extract(device_json,'$.imei')=? AND status IN ('pending','approved') LIMIT 1").bind(imei).first();
    if(duplicateApplication)bad('This IMEI already has an application awaiting review',409);
    const catalog=await env.DB.prepare('SELECT * FROM retailer_catalog_devices WHERE id=? AND active=1 AND org_id=?').bind(deviceId,orgId).first();if(!catalog)bad('Selected device is not available');
    const plan=await env.DB.prepare(`SELECT p.* FROM payment_plans p JOIN retailer_catalog_device_plans v ON v.plan_id=p.id WHERE p.id=? AND p.org_id=? AND v.org_id=? AND v.catalog_device_id=? AND v.visible=1`).bind(planId,orgId,orgId,deviceId).first();if(!plan)bad('Selected plan is not visible for this device');
    const rate=await env.DB.prepare('SELECT rate_percent FROM retailer_device_plan_rates WHERE retailer_email=? AND catalog_device_id=? AND plan_id=? AND org_id=? AND active=1').bind(email,deviceId,planId,orgId).first();if(!rate)bad('Commission rate has not been configured for this retailer, device and plan',409);
    const ratePercent=Number(rate.rate_percent||0),commission=Math.round(Number(catalog.selling_price_ugx)*ratePercent/100),id=uuid();
    const customer={full_name:cleanText(c.full_name),phone:cleanText(c.phone,40),nin:cleanText(c.nin,30).toUpperCase(),dob:cleanText(c.dob,20),address:cleanText(c.address,500),occupation:cleanText(c.occupation,120),monthly_income:Number(c.monthly_income||0),media:{}};
    const guarantors=g.map(x=>({full_name:cleanText(x.full_name),phone:cleanText(x.phone,40),relationship:cleanText(x.relationship,80)}));
    const dev={imei:cleanText(d.imei,20),device_model:catalog.device_model,device_type:catalog.device_type,color:cleanText(d.color,60),catalog_device_id:deviceId};
    const mediaFields=[['customer_photo',c.photo_base64,customer.media],['customer_photo_with_retailer',c.photo_with_reseller_base64,customer.media],['customer_nin_front',c.id_front_base64,customer.media],['customer_nin_back',c.id_back_base64,customer.media],['device_photo',d.photo_base64||c.device_photo_base64,customer.media]];
    for(const [key,value,target] of mediaFields){const stored=await saveMedia(env,id,value,key);if(stored)target[key]=stored;}
    await env.DB.prepare(`INSERT INTO retailer_applications(id,retailer_email,customer_json,guarantors_json,device_json,catalog_device_id,plan_id,selling_price_ugx,commission_rate_percent,estimated_commission_ugx,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)`).bind(id,email,JSON.stringify(customer),JSON.stringify(guarantors),JSON.stringify(dev),deviceId,planId,catalog.selling_price_ugx,ratePercent,commission,orgId).run();
    await recordApplicationEvent(env,id,orgId,'submitted','retailer',email,'application_submitted',{plan_id:planId,device_imei:imei,selling_price_ugx:catalog.selling_price_ugx});
    await notifyAdmins(env,orgId,'new_retailer_application','A retailer submitted a customer application for device '+imei+'.');
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'application_submitted',`Customer application ${id} has been submitted for admin review.`,orgId).run();
    return reply({ok:true,id,commission:{rate_percent:ratePercent,commission_amount_ugx:commission}},201,origin);
   }
   if(path==='/api/retailer/applications'&&method==='GET'){
    const q=await env.DB.prepare(`SELECT a.*,p.plan_name,p.has_deposit,p.deposit_amount,p.deposit_due_days,d.enrollment_status,d.payment_code,d.enrollment_expires_at,
      COALESCE((SELECT s.amount_paid_ugx FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1),0) AS first_paid_ugx,
      (SELECT s.due_date FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1) AS first_due_date
      FROM retailer_applications a LEFT JOIN payment_plans p ON p.id=a.plan_id AND p.org_id=a.org_id
      LEFT JOIN devices d ON d.imei=json_extract(a.device_json,'$.imei') AND d.org_id=a.org_id
      WHERE a.retailer_email=? AND a.org_id=? ORDER BY a.created_at DESC LIMIT 100`).bind(email,orgId).all();
    const history=await applicationHistoryMap(env,q.results||[],false,orgId);
    return reply((q.results||[]).map(a=>({id:a.id,status:applicationWorkflowStatus(a),history:history[a.id]||[],created_at:a.created_at,reviewed_at:a.reviewed_at,denial_reason:a.decision_reason,
      deposit_amount_ugx:Number(a.has_deposit)===1?Number(a.deposit_amount||0):0,deposit_paid_ugx:Number(a.first_paid_ugx||0),deposit_due_date:a.first_due_date||null,
      customer:JSON.parse(a.customer_json),guarantors:JSON.parse(a.guarantors_json),device:{...JSON.parse(a.device_json),selling_price_ugx:a.selling_price_ugx,payment_code:a.payment_code||null,enrollment_expires_at:a.enrollment_expires_at||null},
      plan:{id:a.plan_id,plan_name:a.plan_name,has_deposit:Number(a.has_deposit)===1,deposit_amount_ugx:Number(a.deposit_amount||0),deposit_due_days:Number(a.deposit_due_days||0)},
      commission:{rate_percent:a.commission_rate_percent,commission_amount_ugx:a.estimated_commission_ugx}})),200,origin);
   }
   if(path==='/api/retailer/notifications'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_notifications WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC LIMIT 100').bind(email,orgId).all();return reply(q.results||[],200,origin);}
   if(path==='/api/retailer/withdrawals'&&method==='GET'){
    const commissions=await env.DB.prepare("SELECT COALESCE(SUM(commission_amount_ugx),0) earned FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? AND provisioned_at IS NOT NULL AND status IN ('earned','reserved','paid')").bind(email,orgId).first();
    const w=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC').bind(email,orgId).all();
    const reserved=(w.results||[]).filter(x=>['pending','approved','paid'].includes(x.status)).reduce((s,x)=>s+Number(x.amount_ugx),0);
    const earned=Number(commissions?.earned||0);const paid=(w.results||[]).filter(x=>x.status==='paid').reduce((s,x)=>s+Number(x.amount_ugx),0);
    const commissionsRows=await env.DB.prepare('SELECT * FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? ORDER BY created_at DESC').bind(email,orgId).all();
    return reply({earned_ugx:earned,withdrawn_or_reserved_ugx:reserved,available_ugx:Math.max(0,earned-reserved),withdrawals:w.results||[],commissions:commissionsRows.results||[]},200,origin);
   }
   if(path==='/api/retailer/withdrawals'&&method==='POST'){
    const b=await body(request),amount=Number(b.amount_ugx);if(!Number.isSafeInteger(amount)||amount<=0)bad('Enter a positive whole-number withdrawal amount');
    const data=await env.DB.prepare("SELECT COALESCE(SUM(commission_amount_ugx),0) earned FROM retailer_device_commissions WHERE retailer_email=? AND org_id=? AND provisioned_at IS NOT NULL AND status IN ('earned','reserved','paid')").bind(email,orgId).first();
    const rows=await env.DB.prepare("SELECT COALESCE(SUM(amount_ugx),0) reserved FROM retailer_withdrawals WHERE retailer_email=? AND org_id=? AND status IN ('pending','approved','paid')").bind(email,orgId).first();
    if(amount>Number(data?.earned||0)-Number(rows?.reserved||0))bad('Withdrawal exceeds your available earned commission',409);
    const id=uuid();await env.DB.prepare('INSERT INTO retailer_withdrawals(id,retailer_email,amount_ugx,org_id) VALUES(?,?,?,?)').bind(id,email,amount,orgId).run();
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),email,'withdrawal_requested',`Withdrawal request ${id} for UGX ${amount.toLocaleString('en-US')} is awaiting admin review.`,orgId).run();await notifyRetailer(env,email,orgId,'withdrawal_requested','Your withdrawal request '+id+' is awaiting admin review.');await notifyAdmins(env,orgId,'withdrawal_requested','Retailer '+email+' requested a commission withdrawal of UGX '+amount.toLocaleString('en-US')+'.');return reply({ok:true,id},201,origin);
   }
   return reply({error:'Retailer endpoint not found'},404,origin);
  }
  const admin=await getRequestAdmin(request,env);if(!admin)return reply({error:'Unauthorized'},401,origin);if(admin.role!=='SUPER_ADMIN'&&!admin.org_id)return reply({error:'Organization context required'},403,origin);const orgFilter=admin.role==='SUPER_ADMIN';
  if(path==='/api/admin/retailer/media'&&method==='GET'){
   const appId=cleanText(url.searchParams.get('application_id'),80),key=cleanText(url.searchParams.get('key'),300);
   if(!appId||!key.startsWith(`retailer-kyc/${appId}/`))bad('Invalid KYC media reference',400);
   const row=await env.DB.prepare('SELECT id FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(appId,orgFilter?1:0,admin.org_id).first();if(!row)return reply({error:'Application not found'},404,origin);
   const object=await env.MEDIA_BUCKET.get(key);if(!object)return reply({error:'KYC image not found'},404,origin);
   const bytes=new Uint8Array(await object.arrayBuffer());let binary='';for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
   const type=object.httpMetadata?.contentType||'image/jpeg';return reply({data_url:`data:${type};base64,${btoa(binary)}`},200,origin);
  }
  if(path==='/api/admin/retailer/catalog'&&method==='GET'){
   const q=await env.DB.prepare('SELECT * FROM retailer_catalog_devices WHERE (?=1 OR org_id=?) ORDER BY created_at DESC').bind(orgFilter?1:0,admin.org_id).all();const p=await env.DB.prepare('SELECT * FROM retailer_catalog_device_plans WHERE (?=1 OR org_id=?)').bind(orgFilter?1:0,admin.org_id).all();return reply({devices:q.results||[],device_plans:p.results||[]},200,origin);
  }
  if(path==='/api/admin/retailer/catalog'&&method==='POST'){
   const b=await body(request),model=cleanText(b.device_model,160),type=cleanText(b.device_type||'Smartphone',80),price=Number(b.selling_price_ugx),plans=Array.isArray(b.plan_ids)?[...new Set(b.plan_ids.map(Number).filter(Number.isSafeInteger))]:[];
   if(!model||!Number.isSafeInteger(price)||price<=0||!plans.length)bad('Device model, positive selling price and at least one plan are required');
   const id=Number(b.id||0);let catalogId=id;let catalogOrg=admin.org_id;if(admin.role==='SUPER_ADMIN'){catalogOrg=cleanText(b.org_id,128);if(!catalogOrg&&id){const old=await env.DB.prepare('SELECT org_id FROM retailer_catalog_devices WHERE id=?').bind(id).first();catalogOrg=old?.org_id||'';}if(!catalogOrg)catalogOrg='org-signal-electronics';const org=await env.DB.prepare("SELECT id FROM organizations WHERE id=? AND status='active'").bind(catalogOrg).first();if(!org)bad('Select an active organisation for this catalogue item');}if(id){await env.DB.prepare('UPDATE retailer_catalog_devices SET device_model=?,device_type=?,selling_price_ugx=?,active=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?').bind(model,type,price,b.active===false?0:1,id,catalogOrg).run();}else{const ins=await env.DB.prepare('INSERT INTO retailer_catalog_devices(device_model,device_type,selling_price_ugx,org_id) VALUES(?,?,?,?)').bind(model,type,price,catalogOrg||'org-signal-electronics').run();catalogId=Number(ins?.meta?.last_row_id||0);}
   const row={id:catalogId};if(!row.id)bad('Could not create retailer catalogue device',500);const owned=await env.DB.prepare('SELECT id FROM retailer_catalog_devices WHERE id=? AND org_id=?').bind(row.id,catalogOrg||'org-signal-electronics').first();if(!owned)bad('Catalogue item is not in the selected organisation',404);
   for(const pid of plans){const valid=await env.DB.prepare('SELECT id FROM payment_plans WHERE id=? AND org_id=?').bind(pid,catalogOrg||'org-signal-electronics').first();if(!valid)bad(`Payment plan ${pid} does not exist`);await env.DB.prepare('INSERT INTO retailer_catalog_device_plans(catalog_device_id,plan_id,visible,org_id) VALUES(?,?,1,?) ON CONFLICT(catalog_device_id,plan_id) DO UPDATE SET visible=1,org_id=excluded.org_id').bind(row.id,pid,catalogOrg||'org-signal-electronics').run();}
   await env.DB.prepare('UPDATE retailer_catalog_device_plans SET visible=0 WHERE catalog_device_id=? AND org_id=? AND plan_id NOT IN ('+plans.map(()=>'?').join(',')+')').bind(row.id,catalogOrg||'org-signal-electronics',...plans).run();
   return reply({ok:true,id:row.id},200,origin);
  }
  if(path==='/api/admin/retailer/plans'&&method==='GET'){const q=await env.DB.prepare('SELECT id,plan_name,total_amount_ugx,frequency,org_id FROM payment_plans WHERE (?=1 OR org_id=?) ORDER BY id').bind(orgFilter?1:0,admin.org_id).all();const v=await env.DB.prepare('SELECT * FROM retailer_catalog_device_plans WHERE (?=1 OR org_id=?)').bind(orgFilter?1:0,admin.org_id).all();return reply({plans:q.results||[],visibility:v.results||[]},200,origin);}
  if(path==='/api/admin/retailer/commission-rates'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_device_plan_rates WHERE (?=1 OR org_id=?) ORDER BY retailer_email,catalog_device_id,plan_id').bind(orgFilter?1:0,admin.org_id).all();const r=await env.DB.prepare('SELECT email,name,org_id FROM resellers WHERE (?=1 OR org_id=?) ORDER BY email').bind(orgFilter?1:0,admin.org_id).all();return reply({rates:q.results||[],retailers:r.results||[]},200,origin);}
  if(path==='/api/admin/retailer/commission-rates'&&method==='POST'){
   const b=await body(request),email=emailOf(b.retailer_email),deviceId=Number(b.catalog_device_id),planId=Number(b.plan_id),rate=Number(b.rate_percent);if(!Number.isFinite(rate)||rate<0||rate>100)bad('Commission rate must be between 0 and 100');
   const targetOrg=admin.role==='SUPER_ADMIN'?(cleanText(b.org_id,128)||'org-signal-electronics'):admin.org_id;const retailer=await env.DB.prepare('SELECT email,org_id FROM resellers WHERE lower(email)=? AND org_id=?').bind(email,targetOrg).first();if(!retailer)bad('Retailer is not registered in the selected organisation',404);
   const valid=await env.DB.prepare('SELECT 1 ok FROM retailer_catalog_device_plans WHERE catalog_device_id=? AND plan_id=? AND visible=1 AND org_id=?').bind(deviceId,planId,retailer.org_id).first();if(!valid)bad('Device and plan are not enabled together');
   await env.DB.prepare(`INSERT INTO retailer_device_plan_rates(retailer_email,catalog_device_id,plan_id,rate_percent,active,updated_by,org_id) VALUES(?,?,?,?,1,?,?) ON CONFLICT(retailer_email,catalog_device_id,plan_id) DO UPDATE SET rate_percent=excluded.rate_percent,active=1,updated_by=excluded.updated_by,org_id=excluded.org_id,updated_at=CURRENT_TIMESTAMP`).bind(email,deviceId,planId,rate,admin.email,retailer.org_id).run();return reply({ok:true},200,origin);
  }
  if(path==='/api/admin/retailer/applications'&&method==='GET'){
   const q=await env.DB.prepare(`SELECT a.*,p.plan_name,p.has_deposit,p.deposit_amount,p.deposit_due_days,d.enrollment_status,d.payment_code,d.enrollment_expires_at,
     COALESCE((SELECT s.amount_paid_ugx FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1),0) AS first_paid_ugx,
     (SELECT s.due_date FROM schedules s WHERE s.device_imei=d.imei AND s.org_id=a.org_id ORDER BY s.installment_number LIMIT 1) AS first_due_date
     FROM retailer_applications a LEFT JOIN payment_plans p ON p.id=a.plan_id AND p.org_id=a.org_id
     LEFT JOIN devices d ON d.imei=json_extract(a.device_json,'$.imei') AND d.org_id=a.org_id
     WHERE (?=1 OR a.org_id=?) ORDER BY a.created_at DESC LIMIT 200`).bind(orgFilter?1:0,admin.org_id).all();
   const history=await applicationHistoryMap(env,q.results||[],orgFilter,admin.org_id);
   return reply({applications:(q.results||[]).map(a=>({...a,history:history[a.id]||[],workflow_status:applicationWorkflowStatus(a),deposit_amount_ugx:Number(a.has_deposit)===1?Number(a.deposit_amount||0):0,deposit_paid_ugx:Number(a.first_paid_ugx||0),deposit_due_date:a.first_due_date||null,customer:JSON.parse(a.customer_json),guarantors:JSON.parse(a.guarantors_json),device:{...JSON.parse(a.device_json),payment_code:a.payment_code||null,enrollment_expires_at:a.enrollment_expires_at||null}}))},200,origin);
  }
  const decision=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/decision$/);
  if(decision&&method==='POST'){
   const id=decodeURIComponent(decision[1]),b=await body(request),choice=String(b.decision||'').toLowerCase(),reason=cleanText(b.reason,1000);
   if(!['approve','reject'].includes(choice))bad('Decision must be approve or reject');
   if(choice==='reject'&&!reason)bad('A rejection reason is required');
   const a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();
   if(!a)return reply({error:'Application not found'},404,origin);
   if(a.status!=='pending'&&!(a.status==='approved'&&choice==='approve'))return reply({error:'Application is no longer awaiting this decision'},409,origin);
   if(choice==='reject'){
    const changed=await env.DB.prepare("UPDATE retailer_applications SET status='rejected',decision_reason=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending' AND (?=1 OR org_id=?)").bind(reason,admin.email,id,orgFilter?1:0,admin.org_id).run();
    if(!changed.meta?.changes)bad('Application decision was already recorded',409);
    await recordApplicationEvent(env,id,a.org_id,'rejected','admin',admin.email,'application_rejected',{reason});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'application_rejected','Your customer application '+id+' was rejected. Reason: '+reason,a.org_id).run();
    await notifyRetailer(env,a.retailer_email,a.org_id,'application_rejected','Your customer application '+id+' was rejected. Reason: '+reason);
    return reply({ok:true,status:'rejected'},200,origin);
   }
   const plan=await env.DB.prepare('SELECT has_deposit,deposit_amount FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,a.org_id).first();
   if(!plan)return reply({error:'Selected payment plan no longer exists'},409,origin);
   if(Number(plan.has_deposit)===1&&Number(plan.deposit_amount||0)>0)normalizeUgandaMobile(JSON.parse(a.customer_json||'{}').phone);
   if(a.status==='pending'){
    const changed=await env.DB.prepare("UPDATE retailer_applications SET status='approved',decision_reason=NULL,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending' AND (?=1 OR org_id=?)").bind(admin.email,id,orgFilter?1:0,admin.org_id).run();
    if(!changed.meta?.changes)bad('Application decision was already recorded',409);
    await recordApplicationEvent(env,id,a.org_id,'approved','admin',admin.email,'application_approved',{});
    await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'application_approved','Your customer application '+id+' has been approved. The initial deposit request will be sent to the customer phone if the selected plan requires one.',a.org_id).run();
    await notifyRetailer(env,a.retailer_email,a.org_id,'application_approved','Your customer application '+id+' was approved.');
    await notifyAdmins(env,a.org_id,'application_approved','Application '+id+' was approved and device preparation is starting.');
   }
   const internalUrl=new URL('/api/admin/retailer/applications/'+encodeURIComponent(id)+'/register',url.origin);
   const internalHeaders=new Headers(request.headers);internalHeaders.set('Content-Type','application/json');
   const internalRequest=new Request(internalUrl,{method:'POST',headers:internalHeaders,body:'{}'});
   const registrationResponse=await handleRetailerWorkflowRoute(internalRequest,env);
   const registration=await registrationResponse.json().catch(()=>({}));
   if(!registrationResponse.ok)return reply({ok:false,status:'approved',registration_pending:true,error:registration.error||'Device preparation is pending; retry approval after resolving the issue.'},202,origin);
   await env.DB.prepare("UPDATE devices SET enrollment_token_hash=NULL,enrollment_expires_at=NULL WHERE imei=? AND org_id=? AND enrollment_status<>'enrolled'").bind(registration.device_imei,a.org_id).run();
   const refreshed=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND org_id=?').bind(id,a.org_id).first();
   const deposit=await requestApplicationDeposit(env,refreshed,url.origin);
   return reply({ok:true,status:'approved',workflow_status:deposit.status==='paid'?'ready_to_provision':deposit.required?'deposit_pending':'ready_to_provision',
    device_imei:registration.device_imei,payment_code:registration.payment_code,deposit},200,origin);
  }
  const depositRetry=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/deposit$/);
  if(depositRetry&&method==='POST'){
   const id=decodeURIComponent(depositRetry[1]),a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();
   if(!a)return reply({error:'Application not found'},404,origin);
   if(a.status!=='registered')bad('Device preparation must complete before requesting the deposit',409);
   const deposit=await requestApplicationDeposit(env,a,url.origin);
   return reply({ok:true,deposit},200,origin);
  }
  const register=path.match(/^\/api\/admin\/retailer\/applications\/([^/]+)\/register$/);
  if(register&&method==='POST'){
   const id=decodeURIComponent(register[1]),b=await body(request);
   const a=await env.DB.prepare('SELECT * FROM retailer_applications WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();if(!a)return reply({error:'Application not found'},404,origin);if(a.status!=='approved')bad('Only approved applications can be registered',409);
   const d=JSON.parse(a.device_json),c=JSON.parse(a.customer_json),gs=JSON.parse(a.guarantors_json),imei=cleanText(b.imei||d.imei,20);if(!validImei(imei))bad('Enter a valid 15-digit IMEI with a correct check digit');
   const p=await env.DB.prepare('SELECT * FROM payment_plans WHERE id=? AND org_id=?').bind(a.plan_id,a.org_id).first();if(!p)bad('Selected plan no longer exists');
   const exists=await env.DB.prepare('SELECT imei FROM devices WHERE imei=?').bind(imei).first();if(exists)bad('This IMEI is already registered',409);
   const installments=await env.DB.prepare('SELECT installment_number,offset_days,amount_ugx,label FROM plan_installments WHERE plan_id=? AND org_id=? ORDER BY installment_number').bind(a.plan_id,a.org_id).all();
   let scheduleRows=installments.results||[];
   const depositAmount=Number(p.has_deposit)===1?Math.round(Number(p.deposit_amount||0)):0;
   if(scheduleRows.length&&depositAmount>0){
    const depositIndex=scheduleRows.findIndex(row=>String(row.label||'').trim().toLowerCase()==='deposit');
    if(depositIndex>=0){const depositRow=scheduleRows.splice(depositIndex,1)[0];scheduleRows=[depositRow,...scheduleRows];}
    else scheduleRows=[{installment_number:1,offset_days:Number(p.deposit_due_days||0),amount_ugx:depositAmount,label:'Deposit'},...scheduleRows];
   }
   if(!scheduleRows.length){
    const count=Math.max(1,Math.min(2000,Number(p.installment_count||p.period_count||1)));
    const frequency=String(p.frequency||p.period_type||'monthly').toLowerCase();
    const stepDays=frequency.includes('week')?7:frequency.includes('month')?0:1;
    scheduleRows=[];
    if(Number(p.has_deposit)===1&&Number(p.deposit_amount)>0) scheduleRows.push({installment_number:1,offset_days:Number(p.deposit_due_days||0),amount_ugx:Number(p.deposit_amount)});
    for(let i=0;i<count;i++) scheduleRows.push({installment_number:scheduleRows.length+1,offset_days:stepDays===0?null:i*stepDays,amount_ugx:Number(p.amount_per_period||Math.ceil(Number(p.total_amount_ugx||0)/count)),month_index:stepDays===0?i:null});
   }
   scheduleRows=scheduleRows.map((row,index)=>({...row,installment_number:index+1}));
   if(depositAmount>0&&Number(scheduleRows[0]?.amount_ugx||0)!==depositAmount)bad('The initial deposit must be the first repayment schedule item before the application can be approved',409);
   const scheduleTotal=Math.round(scheduleRows.reduce((sum,row)=>sum+Number(row.amount_ugx||0),0));
   if(scheduleTotal!==Math.round(Number(p.total_amount_ugx||0)))bad('The saved installment schedule does not match the plan total. Admin must correct the plan schedule before approval.',409);
   const rate=Number(a.commission_rate_percent),amount=Math.round(Number(a.selling_price_ugx)*rate/100),customerMedia=c.media||{},now=new Date();
   const startDate=cleanText(b.start_date,10)||now.toISOString().slice(0,10);
   if(!/^\d{4}-\d{2}-\d{2}$/.test(startDate)||Number.isNaN(Date.parse(startDate+'T00:00:00.000Z'))||new Date(startDate+'T00:00:00.000Z').toISOString().slice(0,10)!==startDate)bad('Enter a valid first installment date');
   const baseDate=new Date(startDate+'T00:00:00.000Z');
   const enrollmentToken=cleanText(b.enrollment_token,64).toLowerCase()||randomToken();if(!/^[a-f0-9]{64}$/.test(enrollmentToken))bad('Invalid enrollment credential');
   const enrollmentTokenHash=await sha(enrollmentToken),enrollmentExpiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
   let paymentCode=generatePaymentCode();for(let attempt=0;attempt<10;attempt++){const collision=await env.DB.prepare('SELECT imei FROM devices WHERE payment_code=?').bind(paymentCode).first();if(!collision)break;paymentCode=generatePaymentCode();}
   const paymentCodeCollision=await env.DB.prepare('SELECT imei FROM devices WHERE payment_code=?').bind(paymentCode).first();if(paymentCodeCollision)bad('Could not generate a unique payment code. Please retry.',503);
   const dueDate=(row)=>{const due=new Date(baseDate);if(row.month_index!==undefined&&row.month_index!==null){const day=baseDate.getUTCDate();due.setUTCDate(1);due.setUTCMonth(baseDate.getUTCMonth()+Number(row.month_index));const lastDay=new Date(Date.UTC(due.getUTCFullYear(),due.getUTCMonth()+1,0)).getUTCDate();due.setUTCDate(Math.min(day,lastDay));}else due.setUTCDate(due.getUTCDate()+Number(row.offset_days||0));return due.toISOString().slice(0,10);};
   const statements=[
    env.DB.prepare("INSERT INTO devices(imei,customer_name,customer_phone,status,reseller_email,org_id,payment_code,enrollment_token_hash,enrollment_expires_at,enrollment_status) VALUES(?,?,?,'active',?,?,?,?,?,'pending')").bind(imei,c.full_name,c.phone||null,a.retailer_email,a.org_id,paymentCode,enrollmentTokenHash,enrollmentExpiresAt),
    env.DB.prepare('INSERT INTO customers(imei,full_name,phone,nin,dob,address,photo_url,photo_with_reseller_url,device_photo_url,id_front_url,id_back_url,occupation,monthly_income,kyc_status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(imei,c.full_name,c.phone||null,c.nin,c.dob||null,c.address||null,customerMedia.customer_photo||null,customerMedia.customer_photo_with_retailer||null,customerMedia.device_photo||null,customerMedia.customer_nin_front||null,customerMedia.customer_nin_back||null,c.occupation||null,Number(c.monthly_income||0),'pending',a.org_id),
    env.DB.prepare("UPDATE customers SET nin_verified=1,kyc_status='verified',updated_at=CURRENT_TIMESTAMP WHERE imei=? AND org_id=?").bind(imei,a.org_id),
    ...gs.map((g,i)=>env.DB.prepare('INSERT INTO guarantors(customer_imei,slot,full_name,phone,relationship,org_id) VALUES(?,?,?,?,?,?)').bind(imei,i+1,g.full_name,g.phone,g.relationship||null,a.org_id)),
    ...scheduleRows.map(row=>env.DB.prepare("INSERT INTO schedules(device_imei,org_id,plan_id,installment_number,due_date,amount_due_ugx,status) VALUES(?,?,?,?,?,?,'pending')").bind(imei,a.org_id,a.plan_id,row.installment_number,dueDate(row),row.amount_ugx)),
    env.DB.prepare("UPDATE retailer_applications SET status='registered',device_json=?,registered_by=?,registered_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='approved' AND org_id=?").bind(JSON.stringify({...d,imei}),admin.email,id,a.org_id),
    env.DB.prepare('INSERT INTO retailer_device_commissions(id,retailer_email,application_id,device_imei,catalog_device_id,plan_id,device_model,plan_name,device_selling_price_ugx,rate_percent,commission_amount_ugx,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').bind(uuid(),a.retailer_email,id,imei,a.catalog_device_id,a.plan_id,d.device_model,p.plan_name,a.selling_price_ugx,rate,amount,a.org_id),
    env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),a.retailer_email,'device_registered',`Device ${d.device_model} (${imei}) was registered with ${p.plan_name}. Estimated commission: UGX ${amount.toLocaleString('en-US')}; it becomes payable after DPC provisioning is confirmed.`,a.org_id),
    env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(uuid(),id,'registered','admin',admin.email,'device_registered',JSON.stringify({device_imei:imei,plan_id:a.plan_id}),a.org_id),
   ];
   await env.DB.batch(statements);return reply({ok:true,device_imei:imei,plan_id:a.plan_id,installments_created:scheduleRows.length,commission_amount_ugx:amount,payment_code:paymentCode,enrollment_token:enrollmentToken,enrollment_expires_at:enrollmentExpiresAt,start_date:startDate},201,origin);
  }
  if(path==='/api/admin/retailer/commissions'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_device_commissions WHERE (?=1 OR org_id=?) ORDER BY created_at DESC LIMIT 500').bind(orgFilter?1:0,admin.org_id).all();return reply({commissions:q.results||[]},200,origin);}
  if(path==='/api/admin/retailer/withdrawals'&&method==='GET'){const q=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE (?=1 OR org_id=?) ORDER BY created_at DESC LIMIT 200').bind(orgFilter?1:0,admin.org_id).all();return reply({withdrawals:q.results||[]},200,origin);}
  const wd=path.match(/^\/api\/admin\/retailer\/withdrawals\/([^/]+)\/decision$/);
  if(wd&&method==='POST'){
   const id=decodeURIComponent(wd[1]),b=await body(request),choice=String(b.decision||'').toLowerCase(),ref=cleanText(b.payout_reference,160);if(!['approve','reject','paid'].includes(choice))bad('Decision must be approve, reject or paid');
   const row=await env.DB.prepare('SELECT * FROM retailer_withdrawals WHERE id=? AND (?=1 OR org_id=?)').bind(id,orgFilter?1:0,admin.org_id).first();if(!row)return reply({error:'Withdrawal not found'},404,origin);if(['approve','reject'].includes(choice)&&row.status!=='pending')bad('Only pending withdrawals can be approved or rejected',409);if(choice==='paid'&&row.status!=='approved')bad('Only an approved withdrawal can be marked paid',409);if(choice==='paid'&&!ref)bad('Payout reference is required to mark paid');
   const status=choice==='approve'?'approved':choice==='reject'?'rejected':'paid';const changed=await env.DB.prepare('UPDATE retailer_withdrawals SET status=?,payout_reference=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status NOT IN (\'paid\',\'rejected\') AND (?=1 OR org_id=?)').bind(status,ref||null,admin.email,id,orgFilter?1:0,admin.org_id).run();if(!changed.meta?.changes)bad('Withdrawal is already closed or was updated by another admin',409);await env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(uuid(),row.retailer_email,'withdrawal_'+status,`Your withdrawal ${id} is ${status}.${ref?' Reference: '+ref:''}`,row.org_id).run();await notifyRetailer(env,row.retailer_email,row.org_id,'withdrawal_'+status,'Your withdrawal '+id+' is '+status+'.'+(ref?' Reference: '+ref:''));await notifyAdmins(env,row.org_id,'withdrawal_'+status,'Withdrawal '+id+' for '+row.retailer_email+' is '+status+'.');return reply({ok:true,status},200,origin);
  }
  return reply({error:'Admin retailer endpoint not found'},404,origin);
 }catch(e){const status=Number.isInteger(e.status)?e.status:500;console.error('Retailer workflow error',path,method,e.message);return reply({error:status>=500?'The request could not be completed':e.message},status,origin);}
}

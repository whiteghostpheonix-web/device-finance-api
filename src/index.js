import { collectPayment, verifyRohoWebhook } from './rohopay.js';
import { isValidDeviceIdentifier } from './device-identifier.js';
import { sendFcm } from './fcm.js';
import { handleAdminRequest } from './admin.js';
import { ensureAdminTables, getRequestAdmin, handleAdminRoute, isAdminProtectedPath } from './admin-auth.js';
import { handleAdminWorkflowRoute } from './admin-workflows.js';
import { handleRetailerWorkflowRoute, notifyRetailer, notifyAdmins } from './retailer-workflows.js';
import { handleAdminPlansRoute } from './admin-plans.js';
import { handleAdminCrudRoute } from './admin-crud.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, CF-Access-Client-Id, CF-Access-Client-Secret',
};

async function hydrateResellerPhoto(env, row) {
  if (!row?.photo_url || !env.MEDIA_BUCKET) return row;
  let key = String(row.photo_url);
  const prefix = 'https://device-finance-api.whiteghostpheonix.workers.dev/media/';
  if (key.startsWith(prefix)) key = key.slice(prefix.length);
  if (/^https?:\/\//i.test(key)) return row;
  const object = await env.MEDIA_BUCKET.get(key);
  if (!object) return { ...row, photo_url: null };
  const bytes = new Uint8Array(await object.arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return { ...row, photo_url: `data:${object.httpMetadata?.contentType || 'image/jpeg'};base64,${btoa(binary)}` };
}

function json(data, status = 200) {
  return Response.json(data, { status, headers: corsHeaders });
}

async function sendDeviceNotification(env,imei,title,message,data={}) {
  try {
    const row=await env.DB.prepare('SELECT fcm_token FROM devices WHERE imei=?').bind(imei).first();
    if(row?.fcm_token)await sendFcm(env,row.fcm_token,{type:'customer_notification',title,body:message,device_imei:imei,...data},undefined,{title,body:message});
  } catch(error) { console.error('Customer device notification failed',{imei,title,message:error?.message}); }
}

async function ensureNotificationTokenColumns(env) {
  for (const table of ['admins','resellers']) {
    const cols=await env.DB.prepare('PRAGMA table_info('+table+')').all();
    if(!(cols.results||[]).some(col=>col.name==='fcm_token')){try{await env.DB.prepare('ALTER TABLE '+table+' ADD COLUMN fcm_token TEXT').run();}catch(error){if(!String(error?.message||error).toLowerCase().includes('duplicate column'))throw error;}}
  }
}

async function ensureRepaymentChangeRequestsTable(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS repayment_change_requests (id TEXT PRIMARY KEY, device_imei TEXT NOT NULL, org_id TEXT NOT NULL, requested_by TEXT NOT NULL, reason TEXT NOT NULL, requested_frequency TEXT NOT NULL, requested_installment_count INTEGER NOT NULL, requested_first_due_date TEXT NOT NULL, outstanding_balance_ugx INTEGER NOT NULL, schedule_snapshot_json TEXT NOT NULL, approved_schedule_json TEXT, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','applying','approved','rejected')), decision_reason TEXT, reviewed_by TEXT, reviewed_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_repayment_change_device ON repayment_change_requests(device_imei,status,created_at)').run();
}
function addMonthsUtc(dateString, months) {
  const date=new Date(dateString+'T00:00:00.000Z'),day=date.getUTCDate();
  date.setUTCDate(1);date.setUTCMonth(date.getUTCMonth()+months);
  const last=new Date(Date.UTC(date.getUTCFullYear(),date.getUTCMonth()+1,0)).getUTCDate();
  date.setUTCDate(Math.min(day,last));return date.toISOString().slice(0,10);
}
function repaymentDueDate(firstDate,frequency,index) {
  if(frequency==='monthly')return addMonthsUtc(firstDate,index);
  const date=new Date(firstDate+'T00:00:00.000Z');
  date.setUTCDate(date.getUTCDate()+index*(frequency==='weekly'?7:1));
  return date.toISOString().slice(0,10);
}

async function ensureRetailerApplicationEvents(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS retailer_application_events (id TEXT PRIMARY KEY, application_id TEXT NOT NULL, status TEXT NOT NULL, actor_type TEXT NOT NULL, actor_id TEXT, action TEXT NOT NULL, details_json TEXT, org_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)').run();
}

// deno-lint-ignore no-unused-vars -- retained for legacy reseller-auth route compatibility.
function getResellerEmail(request) {
  return request.headers.get('cf-access-authenticated-user-email') || null;
}

async function sha256Hex(value) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function makeSecret(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return [...data].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bearerToken(request) {
  const value = request.headers.get('authorization') || '';
  const match = value.match(/^Bearer\s+([A-Za-z0-9_-]{32,160})$/i);
  return match ? match[1] : null;
}

async function authenticateDpc(request, env, imei) {
  const token = bearerToken(request);
  if (!token || !imei) return null;
  const hash = await sha256Hex(token);
  return await env.DB.prepare(
    `SELECT imei, status, payment_code, org_id, allowed_apps, security_config FROM devices
     WHERE imei = ? AND dpc_token_hash = ? AND enrollment_status = 'enrolled'`
  ).bind(imei, hash).first();
}

async function authenticateDpcByToken(request, env) {
  const token = bearerToken(request);
  if (!token) return null;
  const hash = await sha256Hex(token);
  return await env.DB.prepare(
    `SELECT imei, status, payment_code, org_id, allowed_apps, security_config FROM devices
     WHERE dpc_token_hash = ? AND enrollment_status = 'enrolled' LIMIT 1`
  ).bind(hash).first();
}

async function getPaymentSession(env, token) {
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const hash = await sha256Hex(token);
  return await env.DB.prepare(
    `SELECT device_imei, expires_at FROM dpc_sessions WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP LIMIT 1`
  ).bind(hash).first();
}

// deno-lint-ignore no-unused-vars -- retained for existing KYC validation integrations.
function validateUgandaNIN(nin) {
  if (!nin || typeof nin !== 'string') return { valid: false, reason: 'NIN is required' };
  const trimmed = nin.trim().toUpperCase();
  if (!/^(CM|CF)[A-Z0-9]{12}$/.test(trimmed)) {
    return { valid: false, reason: 'Invalid Uganda NIN format. Expected CM/CF + 12 characters' };
  }
  return { valid: true, normalized: trimmed };
}

function decodeBase64ToArrayBuffer(b64) {
  const clean = b64.includes(',') ? b64.split(',')[1] : b64;
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

// deno-lint-ignore no-unused-vars -- retained for existing KYC media-upload integrations.
async function saveImageToR2(env, path, base64Data, contentType) {
  const buffer = decodeBase64ToArrayBuffer(base64Data);
  await env.MEDIA_BUCKET.put(path, buffer, {
    httpMetadata: { contentType: contentType || 'image/jpeg' },
  });
  return 'https://device-finance-api.whiteghostpheonix.workers.dev/media/' + path;
}

async function logAudit(env, entity, entity_id, action, details) {
  try {
    let orgId = null;
    if (entity === 'device') {
      const row = await env.DB.prepare('SELECT org_id FROM devices WHERE imei = ?').bind(String(entity_id)).first();
      orgId = row?.org_id || null;
    } else if (entity === 'command') {
      const row = await env.DB.prepare('SELECT org_id FROM commands WHERE id = ?').bind(entity_id).first();
      orgId = row?.org_id || null;
    } else if (entity === 'payment') {
      const row = await env.DB.prepare('SELECT org_id FROM transactions WHERE id = ?').bind(entity_id).first();
      orgId = row?.org_id || null;
    }
    await env.DB.prepare(
      `INSERT INTO audit_log (entity, entity_id, action, details, org_id) VALUES (?, ?, ?, ?, ?)`
    ).bind(entity, String(entity_id), action,
      typeof details === 'string' ? details : JSON.stringify(details),
      orgId || 'org-signal-electronics').run();
  } catch (_) { /* Ignore malformed optional JSON and retain safe defaults. */ }
}

// Generate a short payment code for a device (6 chars: SG + 4 alphanumeric)
function generatePaymentCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'SG';
  for (let i = 0; i < 4; i++) {
    code += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return code;
}

// Find a device by payment code, IMEI, or phone number
async function findDeviceForPayment(env, { code, phone, amount }) {
  // Try payment code first
  if (code) {
    const byCode = await env.DB.prepare(
      `SELECT imei, customer_phone FROM devices WHERE payment_code = ?`
    ).bind(code.toUpperCase()).first();
    if (byCode) return { device: byCode, method: 'code' };
  }

  // Try phone number (last 9 digits to be flexible)
  if (phone) {
    const digits = phone.replace(/\D/g, '');
    const last9 = digits.slice(-9);
    if (last9.length >= 9) {
      const byPhone = await env.DB.prepare(
        `SELECT imei, customer_phone FROM devices WHERE REPLACE(REPLACE(customer_phone, '+', ''), ' ', '') LIKE ?`
      ).bind('%' + last9).first();
      if (byPhone) return { device: byPhone, method: 'phone' };
    }
  }

  // Try to find by amount + most recent unpaid schedule
  if (amount) {
    // Find a device with an overdue schedule close to this amount
    const byAmount = await env.DB.prepare(
      `SELECT s.device_imei as imei, d.customer_phone FROM schedules s
       JOIN devices d ON s.device_imei = d.imei
       WHERE s.status IN ('pending','overdue')
         AND ABS(s.amount_due_ugx - COALESCE(s.amount_paid_ugx, 0) - ?) < 100
       ORDER BY s.due_date ASC LIMIT 1`
    ).bind(amount).first();
    if (byAmount) return { device: byAmount, method: 'amount' };
  }

  return { device: null, method: null };
}

async function queueCommand(env, imei, command, reason) {
  const device = await env.DB.prepare('SELECT org_id FROM devices WHERE imei = ?').bind(imei).first();
  const orgId = device?.org_id || 'org-signal-electronics';
  const last = await env.DB.prepare(
    `SELECT id, command, status FROM commands WHERE device_imei = ? AND org_id = ? ORDER BY id DESC LIMIT 1`
  ).bind(imei, orgId).first();
  const existing = (last && last.command === command
    && (last.status === 'queued' || last.status === 'sent')) ? last : null;
  if (existing) return { id: existing.id, deduplicated: true };

  const payload = JSON.stringify({ action: command, reason, ts: Date.now() });
  const result = await env.DB.prepare(
    `INSERT INTO commands (device_imei, org_id, command, reason, status, payload) VALUES (?, ?, ?, ?, 'queued', ?)`
  ).bind(imei, orgId, command, reason, payload).run();
  await logAudit(env, 'command', result.meta.last_row_id, 'queued', { imei, command, reason });
  try { await dispatchPendingCommands(env, 5); } catch (_) { /* Keep the command queued for the next dispatch pass. */ }
  return { id: result.meta.last_row_id, deduplicated: false };
}

async function dispatchPendingCommands(env, limit = 50) {
  const rows = await env.DB.prepare(
    `SELECT c.*, d.fcm_token FROM commands c
     JOIN devices d ON c.device_imei = d.imei
     WHERE c.status = 'queued' ORDER BY c.created_at ASC LIMIT ?`
  ).bind(limit).all();
  const results = { attempted: 0, sent: 0, failed: 0, skipped_no_token: 0 };
  for (const cmd of rows.results) {
    results.attempted++;
    if (!cmd.fcm_token) {
      results.skipped_no_token++;
      await env.DB.prepare(`UPDATE commands SET attempts = attempts + 1, error_message = 'no_fcm_token' WHERE id = ?`).bind(cmd.id).run();
      continue;
    }
    try {
      const payload = JSON.parse(cmd.payload || '{}');
      await sendFcm(env, cmd.fcm_token, payload);
      await env.DB.prepare(
        `UPDATE commands SET status = 'sent', sent_at = CURRENT_TIMESTAMP, attempts = attempts + 1, error_message = NULL WHERE id = ?`
      ).bind(cmd.id).run();
      await logAudit(env, 'command', cmd.id, 'sent', { imei: cmd.device_imei });
      results.sent++;
    } catch (err) {
      await env.DB.prepare(
        `UPDATE commands SET attempts = attempts + 1, error_message = ? WHERE id = ?`
      ).bind(String(err.message || err).slice(0, 500), cmd.id).run();
      await logAudit(env, 'command', cmd.id, 'send_failed', { error: String(err.message || err) });
      results.failed++;
    }
  }
  return results;
}

async function detectOverdue(env) {
  const overdue = await env.DB.prepare(`
    SELECT s.id, s.device_imei FROM schedules s
    WHERE s.status = 'pending'
      AND date(s.due_date, '+' || COALESCE((SELECT grace_period_days FROM payment_plans p WHERE p.id = s.plan_id), 3) || ' days') < date('now')
  `).all();
  const results = { marked_overdue: 0, devices_locked: 0, commands_queued: 0, commands_deduplicated: 0 };
  const touched = new Set();
  for (const row of overdue.results) {
    await env.DB.prepare(`UPDATE schedules SET status = 'overdue' WHERE id = ?`).bind(row.id).run();
    results.marked_overdue++;
    touched.add(row.device_imei);
  }
  for (const imei of touched) {
    const device = await env.DB.prepare(`SELECT status FROM devices WHERE imei = ?`).bind(imei).first();
    if (device && device.status !== 'locked') {
      await env.DB.prepare(`UPDATE devices SET status = 'locked' WHERE imei = ?`).bind(imei).run();
      results.devices_locked++;
      try {
        const applicationLink=await env.DB.prepare('SELECT application_id,retailer_email,org_id FROM retailer_device_commissions WHERE device_imei=?').bind(imei).first();
        if(applicationLink){
          await ensureRetailerApplicationEvents(env);
          await env.DB.batch([
            env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.application_id,'overdue_locked','system','scheduler','device_locked_overdue',JSON.stringify({device_imei:imei}),applicationLink.org_id),
            env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.retailer_email,'device_overdue_locked','Device '+imei+' has overdue instalments and has been locked. Contact the customer and follow the approved repayment process.',applicationLink.org_id),
          ]);
          await notifyRetailer(env,applicationLink.retailer_email,applicationLink.org_id,'device_overdue_locked','Device '+imei+' has overdue instalments and is now locked.');
          await notifyAdmins(env,applicationLink.org_id,'device_overdue_locked','Device '+imei+' was locked because instalments are overdue.');
        }
      } catch (workflowEventError) {
        console.error('Retailer overdue event could not be recorded', { imei, message: workflowEventError?.message });
      }
    }
    await sendDeviceNotification(env,imei,'Device locked for overdue instalments','Your device is locked because instalments are overdue. Contact your retailer or admin to agree the next payment step.',{status:'overdue_locked'});
    const cmd = await queueCommand(env, imei, 'LOCK', 'overdue');
    if (cmd.deduplicated) results.commands_deduplicated++; else results.commands_queued++;
  }
  return results;
}

// ═════════════════════════════════════════════
// Payment processing (shared by webhook + sandbox)
// ═════════════════════════════════════════════
// deno-lint-ignore no-unused-vars -- retained for the legacy webhook processor; ROHOPay uses the current idempotent handler.
async function processIncomingPayment(env, {
  provider, provider_tx_id, amount_ugx, _currency, phone,
  reference, payment_code, fee_amount, raw_payload,
}) {
  // 1. Check idempotency
  if (provider_tx_id) {
    const existing = await env.DB.prepare(
      `SELECT id FROM webhook_events WHERE provider = ? AND event_id = ?`
    ).bind(provider, provider_tx_id).first();
    if (existing) {
      return { success: true, duplicate: true, message: 'Already processed' };
    }
  }

  // 2. Record the webhook event
  const eventResult = await env.DB.prepare(
    `INSERT INTO webhook_events (provider, event_id, event_type, payload) VALUES (?, ?, ?, ?)`
  ).bind(provider, provider_tx_id || 'unknown_' + Date.now(), 'charge.completed', JSON.stringify(raw_payload)).run();
  const webhookEventId = eventResult.meta.last_row_id;

  // 3. Match to a device
  const { device, method } = await findDeviceForPayment(env, {
    code: payment_code || reference,
    phone,
    amount: amount_ugx,
  });

  if (!device) {
    await logAudit(env, 'payment', webhookEventId, 'unmatched', { provider, amount_ugx, phone, reference });
    return { success: false, message: 'No matching device found', webhook_event_id: webhookEventId };
  }

  const imei = device.imei;

  // 4. Get ALL unpaid schedules (to support multi-installment payments)
  const unpaid = await env.DB.prepare(
    `SELECT * FROM schedules WHERE device_imei = ? AND status IN ('pending','overdue')
     ORDER BY installment_number ASC`
  ).bind(imei).all();

  if (!unpaid.results?.length) {
    await logAudit(env, 'payment', webhookEventId, 'no_schedule', { imei, amount_ugx });
    return { success: false, message: 'Device has no unpaid schedule', imei };
  }

  // 5. Apply the payment across schedules (oldest first)
  let remaining = Number(amount_ugx);
  const paidSchedules = [];
  let firstScheduleId = null;

  for (const s of unpaid.results) {
    if (remaining <= 0) break;
    const owed = s.amount_due_ugx - (s.amount_paid_ugx || 0);
    const applied = Math.min(remaining, owed);
    const newPaid = (s.amount_paid_ugx || 0) + applied;
    const newStatus = newPaid >= s.amount_due_ugx ? 'paid' : s.status;

    await env.DB.prepare(
      `UPDATE schedules SET amount_paid_ugx = ?, status = ? WHERE id = ?`
    ).bind(newPaid, newStatus, s.id).run();

    if (newStatus === 'paid') paidSchedules.push(s.id);
    if (!firstScheduleId) firstScheduleId = s.id;

    remaining -= applied;
  }

  // 6. Record a single transaction for the whole payment (attached to first schedule)
  const txResult = await env.DB.prepare(
    `INSERT INTO transactions (schedule_id, amount_ugx, payment_method, reference, provider, provider_tx_id, provider_payload, fee_amount, net_amount)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    firstScheduleId, amount_ugx, provider, reference || provider_tx_id,
    provider, provider_tx_id, JSON.stringify(raw_payload),
    fee_amount || 0, Number(amount_ugx) - (fee_amount || 0)
  ).run();

  // 7. Record the match
  await env.DB.prepare(
    `INSERT INTO payment_matches (webhook_event_id, device_imei, schedule_id, match_method, amount_ugx, status)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(webhookEventId, imei, firstScheduleId, method, amount_ugx, 'paid').run();

  await logAudit(env, 'payment', txResult.meta.last_row_id, 'recorded', {
    imei, amount_ugx, provider, provider_tx_id, schedule_ids_paid: paidSchedules, method,
    schedules_cleared: paidSchedules.length,
  });

  const newStatus = paidSchedules.length > 0 ? 'paid' : 'pending';

  // 8. Check if overdue is cleared → unlock
  const overdueLeft = await env.DB.prepare(
    `SELECT COUNT(*) as cnt FROM schedules WHERE device_imei = ? AND status = 'overdue'`
  ).bind(imei).first();

  let unlocked = false;
  if (overdueLeft.cnt === 0) {
    await env.DB.prepare(`UPDATE devices SET status = 'active' WHERE imei = ?`).bind(imei).run();
    await queueCommand(env, imei, 'UNLOCK', 'payment_received');
    unlocked = true;
    await logAudit(env, 'device', imei, 'auto_unlocked', { reason: 'payment_cleared', tx_id: txResult.meta.last_row_id });
  }

  return {
    success: true,
    imei,
    schedule_id: firstScheduleId,
    schedule_status: newStatus,
    device_unlocked: unlocked,
    overdue_remaining: overdueLeft.cnt,
    match_method: method,
    transaction_id: txResult.meta.last_row_id,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // Browser-admin command alias: protected by the Signal OTP session token,
    // so the public dashboard never needs a Cloudflare Access service secret.
    const rawPath = url.pathname;
    const path = rawPath.startsWith('/api/admin/commands/')
      ? rawPath.replace('/api/admin/commands/', '/api/commands/')
      : rawPath;
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });

    let requestAdmin = null;
    try {
      // Signal admin email OTP authentication (Resend + D1-backed sessions).
      if (path.startsWith('/api/admin/')) {
        await ensureAdminTables(env);
        const adminResponse = await handleAdminRoute(request, env);
        if (adminResponse) return adminResponse;
      }

      // Protect existing admin data APIs with the Signal admin session token.
      if (isAdminProtectedPath(path, request.method)) {
        await ensureAdminTables(env);
        requestAdmin = await getRequestAdmin(request, env);
        if (!requestAdmin) return json({ error: 'Unauthorized' }, 401);
      }

      if (path === '/api/admin/push-token' && request.method === 'POST') {
        await ensureNotificationTokenColumns(env);
        const body=await request.json().catch(()=>null);
        const token=String(body?.fcm_token||'').trim();
        if(token.length<40||token.length>4096)return json({error:'A valid Firebase device token is required'},400);
        const result=requestAdmin.role==='SUPER_ADMIN'
          ? await env.DB.prepare('UPDATE admins SET fcm_token=? WHERE lower(email)=lower(?)').bind(token,requestAdmin.email).run()
          : await env.DB.prepare('UPDATE admins SET fcm_token=? WHERE lower(email)=lower(?) AND org_id=?').bind(token,requestAdmin.email,requestAdmin.org_id).run();
        if(!result.meta?.changes)return json({error:'Admin account not found'},404);
        return json({ok:true,push_registered:true});
      }

      if (path === '/api/admin/notifications' && request.method === 'GET') {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_notifications (id TEXT PRIMARY KEY, admin_email TEXT NOT NULL, org_id TEXT, kind TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
        const rows = await env.DB.prepare("SELECT id,kind,message,created_at FROM admin_notifications WHERE lower(admin_email)=lower(?) ORDER BY created_at DESC LIMIT 100").bind(requestAdmin.email).all();
        return json(rows.results || []);
      }



      if (path === '/api/device/schedule-history' && request.method === 'GET') {
        const device=await authenticateDpcByToken(request,env);
        if(!device)return json({error:'Device authentication failed'},401);
        const [schedules,requests,plan,transactions]=await Promise.all([
          env.DB.prepare('SELECT * FROM schedules WHERE device_imei=? AND org_id=? ORDER BY installment_number,id').bind(device.imei,device.org_id).all(),
          (async()=>{await ensureRepaymentChangeRequestsTable(env);return env.DB.prepare('SELECT * FROM repayment_change_requests WHERE device_imei=? AND org_id=? ORDER BY created_at DESC LIMIT 50').bind(device.imei,device.org_id).all();})(),
          env.DB.prepare('SELECT p.plan_name,p.frequency,p.installment_count,p.total_amount_ugx,p.deposit_amount,p.has_deposit FROM payment_plans p JOIN schedules s ON s.plan_id=p.id WHERE s.device_imei=? AND s.org_id=? ORDER BY s.installment_number,s.id LIMIT 1').bind(device.imei,device.org_id).first(),
          env.DB.prepare('SELECT amount_ugx,reference,status,provider,paid_at,updated_at FROM transactions WHERE device_imei=? AND org_id=? ORDER BY COALESCE(updated_at,paid_at) DESC LIMIT 20').bind(device.imei,device.org_id).all()
        ]);
        const scheduleRows=schedules.results||[];
        const balanceUgx=scheduleRows.filter(row=>['pending','overdue'].includes(row.status)).reduce((sum,row)=>sum+Math.max(0,Math.round(Number(row.amount_due_ugx||0)-Number(row.amount_paid_ugx||0))),0);
        const paidUgx=scheduleRows.reduce((sum,row)=>sum+Math.max(0,Math.round(Number(row.amount_paid_ugx||0))),0);
        return json({schedules:scheduleRows,transactions:transactions.results||[],repayment_change_requests:requests.results||[],plan:plan||null,summary:{balance_ugx:balanceUgx,paid_ugx:paidUgx,total_amount_ugx:Number(plan?.total_amount_ugx||0)}});
      }
      if (path === '/api/device/repayment-change-requests' && request.method === 'GET') {
        await ensureRepaymentChangeRequestsTable(env);
        const device=await authenticateDpcByToken(request,env);
        if(!device)return json({error:'Device authentication failed'},401);
        const rows=await env.DB.prepare('SELECT id,requested_frequency,requested_installment_count,requested_first_due_date,outstanding_balance_ugx,reason,status,decision_reason,reviewed_at,created_at,updated_at,schedule_snapshot_json,approved_schedule_json FROM repayment_change_requests WHERE device_imei=? AND org_id=? ORDER BY created_at DESC LIMIT 20').bind(device.imei,device.org_id).all();
        return json({requests:rows.results||[]});
      }
      if (path === '/api/device/repayment-change-requests' && request.method === 'POST') {
        await ensureRepaymentChangeRequestsTable(env);
        const body=await request.json().catch(()=>null);
        if(!body||typeof body!=='object')return json({error:'A valid repayment-change request is required'},400);
        const requestedImei=String(body.imei||'').trim();
        const device=requestedImei?await authenticateDpc(request,env,requestedImei):await authenticateDpcByToken(request,env);
        if(!device)return json({error:'Device authentication failed'},401);
        const frequency=String(body.frequency||'').toLowerCase();
        const count=Number(body.installment_count);
        const firstDate=String(body.first_due_date||'').trim();
        const reason=String(body.reason||'').trim().slice(0,1000);
        if(!['daily','weekly','monthly'].includes(frequency))return json({error:'Choose daily, weekly or monthly repayment frequency'},400);
        if(!Number.isInteger(count)||count<1||count>120)return json({error:'Installment count must be between 1 and 120'},400);
        if(!/^\d{4}-\d{2}-\d{2}$/.test(firstDate)||Number.isNaN(Date.parse(firstDate+'T00:00:00Z'))||new Date(firstDate+'T00:00:00Z').toISOString().slice(0,10)!==firstDate||firstDate<new Date().toISOString().slice(0,10))return json({error:'Choose a valid future first due date'},400);
        if(reason.length<10)return json({error:'Explain why the repayment schedule needs to change (at least 10 characters)'},400);
        const pendingPayment=await env.DB.prepare("SELECT id FROM transactions WHERE device_imei=? AND org_id=? AND status IN ('pending','processing') LIMIT 1").bind(device.imei,device.org_id).first();
        if(pendingPayment)return json({error:'A payment is awaiting provider confirmation. Wait for that result before requesting a schedule change.'},409);
        const existing=await env.DB.prepare("SELECT id FROM repayment_change_requests WHERE device_imei=? AND org_id=? AND status IN ('pending','applying') LIMIT 1").bind(device.imei,device.org_id).first();
        if(existing)return json({error:'A repayment-change request is already awaiting admin review'},409);
        const schedules=await env.DB.prepare("SELECT id,plan_id,installment_number,due_date,amount_due_ugx,amount_paid_ugx,status FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue') AND amount_due_ugx>amount_paid_ugx ORDER BY installment_number").bind(device.imei,device.org_id).all();
        const current=schedules.results||[];
        const outstanding=current.reduce((sum,row)=>sum+Math.max(0,Math.round(Number(row.amount_due_ugx||0)-Number(row.amount_paid_ugx||0))),0);
        if(outstanding<=0)return json({error:'There is no outstanding balance to reschedule'},409);
        if(count>outstanding)return json({error:'Installment count is too high for the remaining balance'},400);
        const id=crypto.randomUUID(),snapshot=JSON.stringify(current);
        await env.DB.prepare("INSERT INTO repayment_change_requests(id,device_imei,org_id,requested_by,reason,requested_frequency,requested_installment_count,requested_first_due_date,outstanding_balance_ugx,schedule_snapshot_json,status) VALUES(?,?,?,?,?,?,?,?,?,?,'pending')").bind(id,device.imei,device.org_id,device.imei,reason,frequency,count,firstDate,outstanding,snapshot).run();
        try {
          const link=await env.DB.prepare('SELECT application_id,retailer_email,org_id FROM retailer_device_commissions WHERE device_imei=? AND org_id=?').bind(device.imei,device.org_id).first();
          if(link){
            await ensureRetailerApplicationEvents(env);
            await env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),link.application_id,'schedule_change_requested','customer',device.imei,'repayment_change_requested',JSON.stringify({request_id:id,outstanding_balance_ugx:outstanding}),device.org_id).run();
            await notifyRetailer(env,link.retailer_email,device.org_id,'schedule_change_requested','Customer requested a repayment schedule change for device '+device.imei+'.');
          }
          await notifyAdmins(env,device.org_id,'schedule_change_requested','Customer requested a repayment schedule change for device '+device.imei+'.');
        } catch(error) { console.error('Repayment-change notification failed',{id,message:error?.message}); }
        await env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('repayment_change_request',?,'requested',?,?)").bind(id,JSON.stringify({device_imei:device.imei,frequency,count,first_due_date:firstDate,outstanding_balance_ugx:outstanding}),device.org_id).run();
        return json({ok:true,request_id:id,status:'pending',outstanding_balance_ugx:outstanding},201);
      }
      if (path === '/api/admin/payments' && request.method === 'GET') {
        if (!requestAdmin) return json({ error: 'Unauthorized' }, 401);
        const statusFilter = String(url.searchParams.get('status') || '').trim().toLowerCase();
        const allowedStatuses = new Set(['pending','processing','completed','failed','cancelled','rejected']);
        if (statusFilter && !allowedStatuses.has(statusFilter)) return json({ error: 'Invalid payment status filter' }, 400);
        const orgFilter = requestAdmin.role === 'SUPER_ADMIN' ? null : requestAdmin.org_id;
        const [payments, totals, outstanding] = await Promise.all([
          env.DB.prepare(`SELECT t.id,t.device_imei,t.amount_ugx,t.payment_method,t.reference,t.paid_at,t.status,t.provider,t.provider_tx_id,t.updated_at,
            d.customer_name,d.customer_phone,d.reseller_email,c.full_name AS kyc_customer_name,
            rc.retailer_email AS commission_retailer
            FROM transactions t
            LEFT JOIN devices d ON d.imei=t.device_imei AND d.org_id=t.org_id
            LEFT JOIN (SELECT imei,org_id,MAX(id) AS max_id FROM customers GROUP BY imei,org_id) latest ON latest.imei=t.device_imei AND latest.org_id=t.org_id
            LEFT JOIN customers c ON c.id=latest.max_id
            LEFT JOIN retailer_device_commissions rc ON rc.device_imei=t.device_imei AND rc.org_id=t.org_id
            WHERE (? IS NULL OR t.org_id=?) AND (?='' OR LOWER(t.status)=?)
            ORDER BY COALESCE(t.updated_at,t.paid_at) DESC,t.id DESC LIMIT 500`).bind(orgFilter,orgFilter,statusFilter,statusFilter).all(),
          env.DB.prepare(`SELECT
            COALESCE(SUM(CASE WHEN status='completed' THEN amount_ugx ELSE 0 END),0) AS collected_ugx,
            SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS completed_count,
            COALESCE(SUM(CASE WHEN status IN ('pending','processing') THEN amount_ugx ELSE 0 END),0) AS pending_ugx,
            SUM(CASE WHEN status IN ('pending','processing') THEN 1 ELSE 0 END) AS pending_count,
            COALESCE(SUM(CASE WHEN status IN ('failed','cancelled','rejected') THEN amount_ugx ELSE 0 END),0) AS failed_ugx,
            SUM(CASE WHEN status IN ('failed','cancelled','rejected') THEN 1 ELSE 0 END) AS failed_count
            FROM transactions WHERE (? IS NULL OR org_id=?)`).bind(orgFilter,orgFilter).first(),
          env.DB.prepare(`SELECT
            COALESCE(SUM(CASE WHEN amount_due_ugx>COALESCE(amount_paid_ugx,0) THEN amount_due_ugx-COALESCE(amount_paid_ugx,0) ELSE 0 END),0) AS outstanding_ugx,
            SUM(CASE WHEN status='overdue' AND amount_due_ugx>COALESCE(amount_paid_ugx,0) THEN 1 ELSE 0 END) AS overdue_installments
            FROM schedules WHERE (? IS NULL OR org_id=?) AND status IN ('pending','overdue')`).bind(orgFilter,orgFilter).first()
        ]);
        return json({
          summary: { ...(totals || {}), outstanding_ugx: Number(outstanding?.outstanding_ugx || 0), overdue_installments: Number(outstanding?.overdue_installments || 0) },
          payments: (payments.results || []).map(row => ({ ...row, customer_name: row.customer_name || row.kyc_customer_name || null }))
        });
      }
      if (path === '/api/admin/repayment-change-requests' && request.method === 'GET') {
        await ensureRepaymentChangeRequestsTable(env);
        const rows=await env.DB.prepare(`SELECT r.*,d.customer_name,d.customer_phone,c.full_name AS kyc_customer_name,rc.retailer_email
          FROM repayment_change_requests r
          LEFT JOIN devices d ON d.imei=r.device_imei AND d.org_id=r.org_id
          LEFT JOIN (SELECT imei,org_id,MAX(id) AS max_id FROM customers GROUP BY imei,org_id) latest ON latest.imei=r.device_imei AND latest.org_id=r.org_id
          LEFT JOIN customers c ON c.id=latest.max_id
          LEFT JOIN retailer_device_commissions rc ON rc.device_imei=r.device_imei AND rc.org_id=r.org_id
          WHERE (?=1 OR r.org_id=?) ORDER BY r.created_at DESC LIMIT 200`).bind(requestAdmin?.role==='SUPER_ADMIN'?1:0,requestAdmin?.org_id||null).all();
        return json({requests:rows.results||[]});
      }
      const repaymentDecision=path.match(/^\/api\/admin\/repayment-change-requests\/([^/]+)\/decision$/);
      if(repaymentDecision&&request.method==='POST'){
        await ensureRepaymentChangeRequestsTable(env);
        if(!requestAdmin)return json({error:'Unauthorized'},401);
        const id=decodeURIComponent(repaymentDecision[1]),body=await request.json().catch(()=>null);
        const choice=String(body?.decision||'').toLowerCase(),reason=String(body?.reason||'').trim().slice(0,1000);
        if(!['approve','reject'].includes(choice))return json({error:'Decision must be approve or reject'},400);
        if(choice==='reject'&&reason.length<5)return json({error:'A rejection reason is required'},400);
        const row=await env.DB.prepare('SELECT * FROM repayment_change_requests WHERE id=? AND (?=1 OR org_id=?)').bind(id,requestAdmin.role==='SUPER_ADMIN'?1:0,requestAdmin.org_id).first();
        if(!row)return json({error:'Repayment-change request not found'},404);
        if(row.status!=='pending')return json({error:'This repayment-change request is no longer pending'},409);
        if(choice==='reject'){
          const changed=await env.DB.prepare("UPDATE repayment_change_requests SET status='rejected',decision_reason=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(reason,requestAdmin.email,id).run();
          if(!changed.meta?.changes)return json({error:'Request was already reviewed'},409);
          await env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('repayment_change_request',?,'rejected',?,?)").bind(id,JSON.stringify({reason,reviewed_by:requestAdmin.email}),row.org_id).run();
          const link=await env.DB.prepare('SELECT application_id,retailer_email FROM retailer_device_commissions WHERE device_imei=? AND org_id=?').bind(row.device_imei,row.org_id).first();
          if(link){await ensureRetailerApplicationEvents(env);await env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),link.application_id,'schedule_change_rejected','admin',requestAdmin.email,'repayment_change_rejected',JSON.stringify({request_id:id,reason}),row.org_id).run();await notifyRetailer(env,link.retailer_email,row.org_id,'schedule_change_rejected','The customer repayment-change request was rejected. Reason: '+reason);}
          await notifyAdmins(env,row.org_id,'schedule_change_rejected','Repayment-change request '+id+' was rejected.');
          return json({ok:true,status:'rejected'});
        }
        const pendingPayment=await env.DB.prepare("SELECT id FROM transactions WHERE device_imei=? AND org_id=? AND status IN ('pending','processing') LIMIT 1").bind(row.device_imei,row.org_id).first();
        if(pendingPayment)return json({error:'A payment is awaiting provider confirmation. Wait before approving a schedule change.'},409);
        const schedules=await env.DB.prepare("SELECT id,plan_id,installment_number,due_date,amount_due_ugx,amount_paid_ugx,status FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue') AND amount_due_ugx>amount_paid_ugx ORDER BY installment_number").bind(row.device_imei,row.org_id).all();
        const current=schedules.results||[];
        const outstanding=current.reduce((sum,item)=>sum+Math.max(0,Math.round(Number(item.amount_due_ugx||0)-Number(item.amount_paid_ugx||0))),0);
        if(outstanding<=0)return json({error:'The outstanding balance is already paid; no schedule change is needed'},409);
        if(Number(row.requested_installment_count)>outstanding)return json({error:'Requested installment count exceeds the remaining whole-UGX balance'},409);
        const maxRow=await env.DB.prepare('SELECT COALESCE(MAX(installment_number),0) AS max_no FROM schedules WHERE device_imei=? AND org_id=?').bind(row.device_imei,row.org_id).first();
        const firstNo=Number(maxRow?.max_no||0)+1,base=Math.floor(outstanding/Number(row.requested_installment_count)),remainder=outstanding-base*Number(row.requested_installment_count);
        const newSchedule=[];
        for(let i=0;i<Number(row.requested_installment_count);i++)newSchedule.push({installment_number:firstNo+i,due_date:repaymentDueDate(row.requested_first_due_date,row.requested_frequency,i),amount_due_ugx:base+(i<remainder?1:0),amount_paid_ugx:0,status:'pending'});
        const planId=current[0]?.plan_id;
        if(!planId)return json({error:'The original plan reference is missing; schedule was not changed'},409);
        const statements=[
          env.DB.prepare("UPDATE repayment_change_requests SET status='applying' WHERE id=? AND status='pending' AND ROUND(COALESCE((SELECT SUM(CASE WHEN amount_due_ugx>amount_paid_ugx THEN amount_due_ugx-amount_paid_ugx ELSE 0 END) FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue')),0))=? AND (SELECT COUNT(*) FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue') AND amount_due_ugx>amount_paid_ugx)=? AND (SELECT COUNT(*) FROM transactions WHERE device_imei=? AND org_id=? AND status IN ('pending','processing'))=0").bind(id,row.device_imei,row.org_id,outstanding,row.device_imei,row.org_id,current.length,row.device_imei,row.org_id),
          env.DB.prepare("UPDATE schedules SET status='superseded' WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue') AND EXISTS(SELECT 1 FROM repayment_change_requests WHERE id=? AND status='applying')").bind(row.device_imei,row.org_id,id),
          ...newSchedule.map(item=>env.DB.prepare("INSERT INTO schedules(device_imei,plan_id,installment_number,due_date,amount_due_ugx,amount_paid_ugx,status,org_id) SELECT ?,?,?,?,?,0,'pending',? WHERE EXISTS(SELECT 1 FROM repayment_change_requests WHERE id=? AND status='applying')").bind(row.device_imei,planId,item.installment_number,item.due_date,item.amount_due_ugx,row.org_id,id)),
          env.DB.prepare("UPDATE repayment_change_requests SET status='approved',outstanding_balance_ugx=?,approved_schedule_json=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='applying'").bind(outstanding,JSON.stringify(newSchedule),requestAdmin.email,id),
          env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('repayment_change_request',?,'approved',?,?)").bind(id,JSON.stringify({reviewed_by:requestAdmin.email,outstanding_balance_ugx:outstanding,new_schedule:newSchedule}),row.org_id),
        ];
        await env.DB.batch(statements);
        const final=await env.DB.prepare('SELECT status FROM repayment_change_requests WHERE id=?').bind(id).first();
        if(final?.status!=='approved')return json({error:'Schedule changed during review. Refresh the request and try again.'},409);
        try{
          const link=await env.DB.prepare('SELECT application_id,retailer_email FROM retailer_device_commissions WHERE device_imei=? AND org_id=?').bind(row.device_imei,row.org_id).first();
          if(link){await ensureRetailerApplicationEvents(env);await env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),link.application_id,'schedule_updated','admin',requestAdmin.email,'repayment_schedule_updated',JSON.stringify({request_id:id,outstanding_balance_ugx:outstanding,new_schedule:newSchedule}),row.org_id).run();await notifyRetailer(env,link.retailer_email,row.org_id,'schedule_updated','The admin approved the revised repayment schedule. The remaining balance has been redistributed; all prior payments are preserved.');}
          await notifyAdmins(env,row.org_id,'schedule_updated','Repayment schedule updated for device '+row.device_imei+'.');
          const d=await env.DB.prepare('SELECT fcm_token FROM devices WHERE imei=? AND org_id=?').bind(row.device_imei,row.org_id).first();
          if(d?.fcm_token)await sendFcm(env,d.fcm_token,{type:'schedule_updated',title:'Repayment schedule updated',body:'Your remaining balance and future due dates have been updated.',device_imei:row.device_imei},undefined,{title:'Repayment schedule updated',body:'Your remaining balance and future due dates have been updated.'});
        }catch(notificationError){console.error('Schedule update notification failed',{id,message:notificationError?.message});}
        return json({ok:true,status:'approved',outstanding_balance_ugx:outstanding,new_schedule:newSchedule});
      }

      const retailerResponse = await handleRetailerWorkflowRoute(request, env);
      if (retailerResponse) return retailerResponse;
      const workflowResponse = await handleAdminWorkflowRoute(request, env);
      if (workflowResponse) return workflowResponse;
      const adminCrudResponse = await handleAdminCrudRoute(request, env, json);
      if (adminCrudResponse) return adminCrudResponse;

      // ── Admin: register a device and optionally create its payment schedule ──
      if (path === '/api/devices' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== 'object') return json({ error: 'A valid JSON request body is required' }, 400);
        const imei = String(body.imei || '').trim();
        const customerName = String(body.customer_name || '').trim().slice(0, 160) || 'Unknown';
        const customerPhone = String(body.customer_phone || '').trim().slice(0, 40);
        const resellerEmail = String(body.reseller_email || '').trim().toLowerCase();
        const planId = body.pending_plan_id ? Number(body.pending_plan_id) : null;
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        const startDate = String(body.start_date || new Date().toISOString().slice(0, 10));

        // Accept a valid 15-digit IMEI or a supported legacy Android/device ID.
        // Numeric identifiers must be a valid IMEI or a 16-character Android ID.
        if (!isValidDeviceIdentifier(imei)) {
          return json({ error: 'Enter a valid 15-digit IMEI with its check digit, or a supported 16-character Android ID / alphanumeric device ID.' }, 400);
        }
        if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate) || Number.isNaN(Date.parse(startDate + 'T00:00:00Z')) || new Date(startDate + 'T00:00:00.000Z').toISOString().slice(0, 10) !== startDate) {
          return json({ error: 'Enter a valid first installment date' }, 400);
        }
        const duplicate = await env.DB.prepare('SELECT imei FROM devices WHERE imei = ?').bind(imei).first();
        if (duplicate) return json({ error: 'This IMEI / Android ID is already registered' }, 409);

        if (resellerEmail) {
          const reseller = await env.DB.prepare('SELECT email FROM resellers WHERE lower(email) = ? AND org_id = ? LIMIT 1').bind(resellerEmail, orgId).first();
          if (!reseller) return json({ error: 'Selected retailer is not registered. Choose an existing retailer or leave this blank.' }, 400);
        }

        let plan = null;
        if (planId !== null) {
          if (!Number.isInteger(planId) || planId < 1) return json({ error: 'Invalid payment plan selected' }, 400);
          plan = await env.DB.prepare('SELECT * FROM payment_plans WHERE id = ? AND org_id = ?').bind(planId, orgId).first();
          if (!plan) return json({ error: 'Selected payment plan was not found' }, 404);
        }

        let paymentCode = generatePaymentCode();
        for (let attempt = 0; attempt < 10; attempt++) {
          const collision = await env.DB.prepare('SELECT imei FROM devices WHERE payment_code = ?').bind(paymentCode).first();
          if (!collision) break;
          paymentCode = generatePaymentCode();
        }
        const collision = await env.DB.prepare('SELECT imei FROM devices WHERE payment_code = ?').bind(paymentCode).first();
        if (collision) return json({ error: 'Could not generate a unique payment code. Please retry.' }, 503);

        const enrollmentToken = String(body.enrollment_token || makeSecret()).trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(enrollmentToken)) return json({ error: 'Invalid enrollment credential' }, 400);
        const enrollmentTokenHash = await sha256Hex(enrollmentToken);
        const enrollmentExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
        const deviceInsert = env.DB.prepare(`INSERT INTO devices (imei, org_id, customer_name, customer_phone, status, reseller_email, payment_code, enrollment_token_hash, enrollment_expires_at, enrollment_status)
          VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, 'pending')`)
          .bind(imei, orgId, customerName, customerPhone || null, resellerEmail || null, paymentCode, enrollmentTokenHash, enrollmentExpiresAt);

        let installmentsCreated = 0;
        if (plan) {
          const explicit = await env.DB.prepare('SELECT installment_number, offset_days, amount_ugx FROM plan_installments WHERE plan_id = ? AND org_id = ? ORDER BY installment_number').bind(planId, orgId).all();
          let rows = explicit.results || [];
          if (!rows.length) {
            const count = Math.max(1, Math.min(2000, Number(plan.installment_count || plan.period_count || 1)));
            const frequency = String(plan.frequency || plan.period_type || 'monthly').toLowerCase();
            const stepDays = frequency.includes('week') ? 7 : frequency.includes('month') ? 0 : 1;
            rows = [];
            if (Number(plan.has_deposit) === 1 && Number(plan.deposit_amount) > 0) {
              rows.push({ installment_number: 1, offset_days: Number(plan.deposit_due_days || 0), amount_ugx: Number(plan.deposit_amount) });
            }
            for (let i = 0; i < count; i++) {
              const offset = stepDays === 0 ? null : i * stepDays;
              rows.push({ installment_number: rows.length + 1, offset_days: offset, amount_ugx: Number(plan.amount_per_period || Math.ceil(Number(plan.total_amount_ugx || 0) / count)), month_index: stepDays === 0 ? i : null });
            }
          }
          const base = new Date(startDate + 'T00:00:00.000Z');
          const scheduleRows = rows.map((item, index) => {
            const due = new Date(base);
            if (item.month_index !== undefined && item.month_index !== null) {
              const day = base.getUTCDate();
              due.setUTCDate(1);
              due.setUTCMonth(base.getUTCMonth() + item.month_index);
              const lastDay = new Date(Date.UTC(due.getUTCFullYear(), due.getUTCMonth() + 1, 0)).getDate();
              due.setUTCDate(Math.min(day, lastDay));
            } else due.setUTCDate(due.getUTCDate() + Number(item.offset_days || 0));
            return {
              installment_number: Number(item.installment_number || index + 1),
              due_date: due.toISOString().slice(0, 10),
              amount_due_ugx: Math.round(Number(item.amount_ugx)),
            };
          });
          // D1 batch is one atomic transaction. The device and its complete schedule
          // either both persist or both roll back; no compensating DELETE can erase
          // immutable repayment history after migration 0012 is applied.
          const scheduleInsert = env.DB.prepare(`INSERT INTO schedules
            (device_imei, org_id, plan_id, installment_number, due_date, amount_due_ugx, status)
            SELECT ?, ?, ?, CAST(json_extract(value, '$.installment_number') AS INTEGER),
              json_extract(value, '$.due_date'), CAST(json_extract(value, '$.amount_due_ugx') AS INTEGER), 'pending'
            FROM json_each(?)`).bind(imei, orgId, planId, JSON.stringify(scheduleRows));
          await env.DB.batch([deviceInsert, scheduleInsert]);
          installmentsCreated = scheduleRows.length;
        } else {
          await deviceInsert.run();
        }
        await logAudit(env, 'device', imei, 'registered', { customer_name: customerName, reseller_email: resellerEmail || null, plan_id: planId, installments_created: installmentsCreated });
        return json({ success: true, imei, payment_code: paymentCode, enrollment_token: enrollmentToken, plan_assigned: Boolean(plan), installments_created: installmentsCreated }, 201);
      }

      // Admin-managed approved app whitelist for Device Owner lock-task mode.
      const whitelistMatch = path.match(/^\/api\/devices\/(.+)\/whitelist$/);
      if (whitelistMatch && request.method === 'GET') {
        const imei = decodeURIComponent(whitelistMatch[1]);
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        const device = await env.DB.prepare(
          'SELECT allowed_apps FROM devices WHERE imei = ? AND org_id = ?'
        ).bind(imei, orgId).first();
        if (!device) return json({ error: 'Device not found' }, 404);
        let packages = [];
        try {
          const parsed = JSON.parse(device.allowed_apps || '[]');
          if (Array.isArray(parsed)) packages = parsed.filter(x => typeof x === 'string');
        } catch (_) { /* Malformed persisted JSON falls back to the safe empty configuration. */ }
        return json({ success: true, packages });
      }
      if (whitelistMatch && request.method === 'PUT') {
        const imei = decodeURIComponent(whitelistMatch[1]);
        const body = await request.json().catch(() => ({}));
        const packages = Array.isArray(body.packages) ? [...new Set(body.packages.map(x => String(x).trim()))] : null;
        if (!packages || packages.length > 30 || packages.some(x => !/^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/.test(x))) {
          return json({ error: 'Provide up to 30 valid Android package IDs' }, 400);
        }
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        const exists = await env.DB.prepare('SELECT imei FROM devices WHERE imei = ? AND org_id = ?').bind(imei, orgId).first();
        if (!exists) return json({ error: 'Device not found' }, 404);
        await env.DB.prepare('UPDATE devices SET allowed_apps = ? WHERE imei = ? AND org_id = ?').bind(JSON.stringify(packages), imei, orgId).run();
        await logAudit(env, 'device', imei, 'approved_app_whitelist_updated', { packages });
        await queueCommand(env, imei, 'REFRESH_POLICY', 'whitelist_updated');
        return json({ success: true, packages });
      }

      // Rotate a device's one-time enrollment credential. Admin-only.
      const enrollmentTokenMatch = path.match(/^\/api\/devices\/(.+)\/enrollment-token$/);
      if (enrollmentTokenMatch && request.method === 'POST') {
        const imei = decodeURIComponent(enrollmentTokenMatch[1]);
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        const exists = await env.DB.prepare('SELECT imei, enrollment_status FROM devices WHERE imei = ? AND org_id = ?').bind(imei, orgId).first();
        if (!exists) return json({ error: 'Device not found' }, 404);
        if (String(exists.enrollment_status || '').toLowerCase() === 'enrolled') return json({ error: 'Device is already enrolled. Do not rotate its credential unless it has been factory-reset and re-enrollment is intended.' }, 409);
        const assignedPlan = await env.DB.prepare(`SELECT COUNT(*) AS total FROM schedules s JOIN payment_plans p ON p.id=s.plan_id AND p.org_id=s.org_id WHERE s.device_imei=? AND s.org_id=?`).bind(imei, orgId).first();
        if (!Number(assignedPlan?.total || 0)) return json({ error: 'An approved payment plan and instalment schedule must be assigned before DPC provisioning.' }, 409);
        const enrollmentToken = makeSecret();
        const enrollmentExpiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
        await env.DB.prepare("UPDATE devices SET enrollment_token_hash = ?, enrollment_expires_at = ?, dpc_token_hash = NULL, enrollment_status = 'pending' WHERE imei = ? AND org_id = ?")
          .bind(await sha256Hex(enrollmentToken), enrollmentExpiresAt, imei, orgId).run();
        await logAudit(env, 'device', imei, 'enrollment_token_rotated', {});
        return json({ success: true, enrollment_token: enrollmentToken, enrollment_expires_at: enrollmentExpiresAt });
      }

      // OTP-session protected device commands for the browser dashboard.
      const adminCommandMatch = path.match(/^\/api\/commands\/(lock|unlock)$/);
      if (adminCommandMatch && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const imei = String(body.imei || '').trim();
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        if (!imei) return json({ error: 'Device IMEI is required' }, 400);
        const device = await env.DB.prepare('SELECT status FROM devices WHERE imei = ? AND org_id = ?').bind(imei, orgId).first();
        if (!device) return json({ error: 'Device not found' }, 404);
        const command = adminCommandMatch[1].toUpperCase();
        const status = command === 'LOCK' ? 'locked' : 'active';
        const reason = String(body.reason || 'admin_dashboard').slice(0, 120);
        await env.DB.prepare('UPDATE devices SET status = ? WHERE imei = ? AND org_id = ?').bind(status, imei, orgId).run();
        const queued = await queueCommand(env, imei, command, reason);
        await logAudit(env, 'device', imei, 'admin_' + command.toLowerCase(), { reason, command_id: queued.id });
        return json({ success: true, imei, status, command, command_id: queued.id, deduplicated: queued.deduplicated });
      }

      // ── Health ────────────────────────────────
      // ADMIN_DASHBOARD_READ_ROUTES_V1
      // Read-only routes used by the current admin dashboard. Keep Cloudflare Access
      // enabled for this API hostname; these endpoints expose customer/finance data.
      if (path === '/api/dashboard/summary' && request.method === 'GET') {
        const orgId = requestAdmin?.org_id || null;
        const stats = await env.DB.prepare(`
          SELECT
            (SELECT COUNT(*) FROM devices WHERE (? IS NULL OR org_id = ?)) AS total_devices,
            (SELECT COUNT(*) FROM devices WHERE status = 'active' AND (? IS NULL OR org_id = ?)) AS active_devices,
            (SELECT COUNT(*) FROM devices WHERE status = 'locked' AND (? IS NULL OR org_id = ?)) AS locked_devices,
            (SELECT COUNT(*) FROM schedules WHERE status = 'overdue' AND (? IS NULL OR org_id = ?)) AS overdue_schedules,
            (SELECT COUNT(*) FROM commands WHERE status = 'queued' AND (? IS NULL OR org_id = ?)) AS pending_commands,
            COALESCE((SELECT SUM(amount_paid_ugx) FROM schedules WHERE (? IS NULL OR org_id = ?)), 0) AS total_collected_ugx
        `).bind(orgId,orgId,orgId,orgId,orgId,orgId,orgId,orgId,orgId,orgId,orgId,orgId).first();
        return json(stats || {});
      }

      if (path === '/api/dashboard/devices' && request.method === 'GET') {
        const orgId = requestAdmin?.org_id || null;
        const rows = await env.DB.prepare(`
          SELECT d.*,
            COALESCE(SUM(CASE WHEN s.status = 'paid' THEN 1 ELSE 0 END), 0) AS paid_count,
            COUNT(CASE WHEN s.status <> 'superseded' THEN s.id END) AS total_count,
            COALESCE(SUM(CASE WHEN s.status NOT IN ('paid','superseded')
              THEN s.amount_due_ugx - COALESCE(s.amount_paid_ugx, 0) ELSE 0 END), 0) AS balance_ugx,
            MIN(CASE WHEN s.status IN ('pending', 'overdue') THEN s.due_date END) AS next_due_date
          FROM devices d
          LEFT JOIN schedules s ON s.device_imei = d.imei AND s.org_id = d.org_id
          WHERE (? IS NULL OR d.org_id = ?)
          GROUP BY d.imei
          ORDER BY d.created_at DESC
        `).bind(orgId,orgId).all();
        return json(rows.results || []);
      }

      if (path.startsWith('/api/dashboard/devices/') && request.method === 'GET') {
        const imei = decodeURIComponent(path.slice('/api/dashboard/devices/'.length));
        if (!imei || imei.includes('/')) return json({ error: 'Invalid device identifier' }, 400);
        const orgId = requestAdmin?.org_id || null;
        const device = await env.DB.prepare('SELECT * FROM devices WHERE imei = ? AND (? IS NULL OR org_id = ?)').bind(imei, orgId, orgId).first();
        if (!device) return json({ error: 'Device not found' }, 404);
        const [schedules, commands, transactions] = await Promise.all([
          env.DB.prepare('SELECT * FROM schedules WHERE device_imei = ? AND (? IS NULL OR org_id = ?) ORDER BY installment_number').bind(imei, orgId, orgId).all(),
          env.DB.prepare('SELECT * FROM commands WHERE device_imei = ? AND (? IS NULL OR org_id = ?) ORDER BY created_at DESC LIMIT 50').bind(imei, orgId, orgId).all(),
          env.DB.prepare(`SELECT t.* FROM transactions t
            LEFT JOIN schedules s ON s.id = t.schedule_id
            WHERE s.device_imei = ? AND (? IS NULL OR t.org_id = ?) ORDER BY t.paid_at DESC LIMIT 50`).bind(imei, orgId, orgId).all(),
        ]);
        return json({ device, schedules: schedules.results || [], commands: commands.results || [], transactions: transactions.results || [] });
      }

      if (path === '/api/resellers' && request.method === 'GET') {
        const orgId = requestAdmin?.org_id || null;
        const rows = await env.DB.prepare(`SELECT email, name, phone, region, address, nin, nin_verified,
          occupation, photo_url, id_front_url, id_back_url, created_at, updated_at
          FROM resellers WHERE (? IS NULL OR org_id = ?) ORDER BY created_at DESC`).bind(orgId, orgId).all();
        return json(await Promise.all((rows.results || []).map(row => hydrateResellerPhoto(env, row))));
      }

      if (path === '/health') return json({ status: 'ok', market: 'Uganda', time: new Date().toISOString() });


      // Existing legacy admin workflow endpoints remain available.
      if (path.startsWith('/admin/')) return await handleAdminRequest(request, env, url);

      if (path === '/download/apk' || path.startsWith('/download/apk/')) {
        if (!env.APK_BUCKET) return new Response('APK bucket not bound', { status: 500 });
        const key = path.startsWith('/download/apk/') ? path.slice('/download/apk/'.length) : '';
        if (!key || key.includes('..') || key.includes('\\')) return new Response('APK key required', { status: 400 });
        const object = await env.APK_BUCKET.get(key);
        if (!object) return new Response('APK not found', { status: 404 });
        return new Response(object.body, { headers: {
          'Content-Type': 'application/vnd.android.package-archive',
          'Content-Disposition': `attachment; filename=\"${key.split('/').pop()}\"`,
          'Cache-Control': 'public, max-age=3600',
          'X-Content-Type-Options': 'nosniff',
        }});
      }

      if (path === '/api/apk/latest' && request.method === 'GET') {
        const candidates = [
          { key: 'signal-dpc-v0.3.8.apk', version: '0.3.8', version_code: 35 },
          { key: 'signal-dpc-v0.3.7.apk', version: '0.3.7', version_code: 34 },
          { key: 'signal-dpc-v0.3.6.apk', version: '0.3.6', version_code: 33 },
          { key: 'signal-dpc-v0.3.5.apk', version: '0.3.5', version_code: 32 },
          { key: 'signal-dpc-v0.3.4.apk', version: '0.3.4', version_code: 31 },
        ];
        let selected = null;
        for (const candidate of candidates) {
          const apk = await env.APK_BUCKET.get(candidate.key);
          if (apk) { selected = { ...candidate, apk }; break; }
        }
        if (!selected) return json({ error: 'No verified DPC release is published yet' }, 503);
        const digest = await crypto.subtle.digest('SHA-256', await selected.apk.arrayBuffer());
        const digestBytes = new Uint8Array(digest);
        const sha256 = [...digestBytes].map(b => b.toString(16).padStart(2, '0')).join('');
        const sha256_base64 = btoa(String.fromCharCode(...digestBytes));
        const response = json({ version: selected.version, version_code: selected.version_code, sha256, sha256_base64, apk_url: 'https://device-finance-api.whiteghostpheonix.workers.dev/download/apk/' + encodeURIComponent(selected.key), released: new Date().toISOString().slice(0, 10) });
        response.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate');
        return response;
      }

      // ── Health ────────────────────────────────
      if (path === '/health') return json({ status: 'ok', market: 'Uganda', time: new Date().toISOString() });

      // ── Device-scoped DPC authentication ─────────────────────────
      if (path === '/dpc/enroll' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const imei = String(body.imei || '').trim();
        const enrollmentToken = String(body.enrollment_token || '');
        if (!imei || !/^[a-f0-9]{64}$/.test(enrollmentToken)) return json({ error: 'Valid device enrollment details are required' }, 400);
        const device = await env.DB.prepare(
          `SELECT imei, org_id, enrollment_token_hash, enrollment_expires_at, enrollment_status FROM devices WHERE imei = ?`
        ).bind(imei).first();
        if (!device || device.enrollment_status === 'enrolled' || !device.enrollment_token_hash) return json({ error: 'Enrollment is not available for this device' }, 403);
        if (device.enrollment_expires_at && new Date(device.enrollment_expires_at).getTime() < Date.now()) return json({ error: 'Enrollment token expired. Ask the administrator to regenerate the QR code.' }, 403);
        const suppliedHash = await sha256Hex(enrollmentToken);
        if (suppliedHash !== device.enrollment_token_hash) return json({ error: 'Invalid enrollment token' }, 403);
        const deviceToken = makeSecret();
        const tokenHash = await sha256Hex(deviceToken);
        const claim = await env.DB.prepare(
          `UPDATE devices SET dpc_token_hash = ?, enrollment_status = 'enrolled', enrollment_token_hash = NULL,
           enrollment_expires_at = NULL, last_seen_at = CURRENT_TIMESTAMP WHERE imei = ? AND org_id = ? AND enrollment_token_hash = ? AND enrollment_status != 'enrolled'`
        ).bind(tokenHash, imei, device.org_id, suppliedHash).run();
        if (!claim.meta?.changes) return json({ error: 'Enrollment token has already been used' }, 409);
        try {
          const commissionUpdate = await env.DB.prepare(
            `UPDATE retailer_device_commissions SET provisioned_at = CURRENT_TIMESTAMP, status = 'earned'
             WHERE device_imei = ? AND org_id = ? AND provisioned_at IS NULL AND status = 'earned'`
          ).bind(imei, device.org_id).run();
          if (commissionUpdate.meta?.changes) {
            const commission = await env.DB.prepare(
              `SELECT application_id, retailer_email, commission_amount_ugx, device_model FROM retailer_device_commissions
               WHERE device_imei = ? AND org_id = ? AND provisioned_at IS NOT NULL LIMIT 1`
            ).bind(imei, device.org_id).first();
            if (commission) {
              await ensureRetailerApplicationEvents(env);
              await env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)')
                .bind(crypto.randomUUID(),commission.application_id,'provisioned','system','DPC','dpc_enrollment_completed',JSON.stringify({device_imei:imei,commission_amount_ugx:commission.commission_amount_ugx}),device.org_id).run();
              try {
                await env.DB.prepare(
                  `INSERT INTO retailer_notifications(id, retailer_email, kind, message, org_id)
                   VALUES(?, ?, 'commission_provisioned', ?, ?)`
                ).bind(crypto.randomUUID(), commission.retailer_email,
                  `Commission for ${commission.device_model} (${imei}) is now payable after successful DPC provisioning: UGX ${Number(commission.commission_amount_ugx).toLocaleString('en-US')}.`, device.org_id).run();
                await notifyRetailer(env,commission.retailer_email,device.org_id,'commission_provisioned','Commission for '+commission.device_model+' ('+imei+') is now payable: UGX '+Number(commission.commission_amount_ugx).toLocaleString('en-US')+'.');
                await notifyAdmins(env,device.org_id,'commission_provisioned','Retailer commission was earned for device '+imei+'.');
              } catch (notificationError) {
                console.error('Retailer commission notification failed after DPC enrollment', { imei, message: notificationError?.message });
              }
            }
          }
        } catch (commissionError) {
          console.error('Retailer commission provisioning update failed after DPC enrollment', { imei, message: commissionError?.message });
        }
        await logAudit(env, 'device', imei, 'dpc_enrolled', { version: body.dpc_version || null });
        return json({ success: true, device_token: deviceToken, imei });
      }

      if (path === '/dpc/register' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const imei = String(body.imei || '').trim();
        const device = await authenticateDpc(request, env, imei);
        if (!device) return json({ error: 'Device authentication failed' }, 401);
        await env.DB.prepare(
          `UPDATE devices SET fcm_token = COALESCE(?, fcm_token), manufacturer = COALESCE(?, manufacturer),
           model = COALESCE(?, model), android_sdk = COALESCE(?, android_sdk), dpc_version = COALESCE(?, dpc_version),
           last_seen_at = CURRENT_TIMESTAMP WHERE imei = ? AND org_id = ?`
        ).bind(body.fcm_token || null, body.manufacturer || null, body.model || null,
          Number.isInteger(body.sdk) ? body.sdk : null, body.dpc_version || null, imei, device.org_id).run();
        return json({ success: true, imei });
      }

      if ((path === '/dpc/heartbeat' || path === '/api/device/heartbeat') && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const requestedImei = String(body.imei || '').trim();
        const device = requestedImei
          ? await authenticateDpc(request, env, requestedImei)
          : await authenticateDpcByToken(request, env);
        if (!device) return json({ error: 'Device authentication failed' }, 401);
        const imei = device.imei;
        await env.DB.prepare(
          `UPDATE devices SET last_seen_at = CURRENT_TIMESTAMP, manufacturer = COALESCE(?, manufacturer),
           model = COALESCE(?, model), android_sdk = COALESCE(?, android_sdk), dpc_version = COALESCE(?, dpc_version)
           WHERE imei = ? AND org_id = ?`
        ).bind(body.manufacturer || null, body.model || null, Number.isInteger(body.sdk) ? body.sdk : null,
          body.dpc_version || null, imei, device.org_id).run();
        const schedules = await env.DB.prepare(
          `SELECT s.installment_number, s.due_date, s.amount_due_ugx, s.amount_paid_ugx, s.status,
           (SELECT grace_period_days FROM payment_plans p WHERE p.id = s.plan_id AND p.org_id = s.org_id) AS grace_days
           FROM schedules s WHERE s.device_imei = ? AND s.org_id = ? AND s.status <> 'superseded' ORDER BY s.installment_number`
        ).bind(imei, device.org_id).all();
        const scheduleRows = schedules.results || [];
        const outstandingBalance = scheduleRows.reduce((sum, row) =>
          sum + Math.max(0, Number(row.amount_due_ugx || 0) - Number(row.amount_paid_ugx || 0)), 0);
        const nextDue = scheduleRows.find(row =>
          ['pending', 'overdue'].includes(String(row.status || '').toLowerCase()) &&
          Number(row.amount_due_ugx || 0) > Number(row.amount_paid_ugx || 0)
        ) || null;
        const hasOverdue = scheduleRows.some(row => String(row.status || '').toLowerCase() === 'overdue');
        const history = await env.DB.prepare(
          `SELECT amount_ugx, reference, paid_at FROM transactions
           WHERE device_imei = ? AND org_id = ? AND status = 'completed'
           ORDER BY paid_at DESC LIMIT 10`
        ).bind(imei, device.org_id).all();
        let allowedApps = [];
        let securityConfig = {};
        try {
          const parsed = JSON.parse(device.allowed_apps || '[]');
          if (Array.isArray(parsed)) allowedApps = parsed;
        } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ }
        try {
          const parsed = JSON.parse(device.security_config || '{}');
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) securityConfig = parsed;
        } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ }
        return json({
          success: true,
          ts: Date.now(),
          device_status: device.status,
          unlock_authorized: device.status === 'active' && !hasOverdue,
          payment_code: device.payment_code,
          schedule: scheduleRows,
          outstanding_balance_ugx: outstandingBalance,
          next_due_date: nextDue?.due_date || '',
          next_due_amount_ugx: nextDue
            ? Math.max(0, Number(nextDue.amount_due_ugx || 0) - Number(nextDue.amount_paid_ugx || 0))
            : 0,
          allowed_apps: allowedApps,
          security_config: securityConfig,
          payment_history: history.results || [],
          update: {},
        });
      }

      if ((path === '/dpc/ack' || path === '/api/device/ack') && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const requestedImei = String(body.imei || '').trim();
        const commandId = Number(body.command_id);
        const device = requestedImei
          ? await authenticateDpc(request, env, requestedImei)
          : await authenticateDpcByToken(request, env);
        if (!device) return json({ error: 'Device authentication failed' }, 401);
        if (!Number.isInteger(commandId) || commandId < 1) return json({ error: 'command_id required' }, 400);
        const result = await env.DB.prepare(
          `UPDATE commands SET status = 'acknowledged', acknowledged_at = CURRENT_TIMESTAMP
           WHERE id = ? AND device_imei = ? AND org_id = ?`
        ).bind(commandId, device.imei, device.org_id).run();
        if (!result.meta?.changes) return json({ error: 'Command not found for this device' }, 404);
        await logAudit(env, 'command', commandId, 'acknowledged', { via: 'authenticated_dpc', imei: device.imei });
        return json({ success: true, command_id: commandId });
      }

      if ((path === '/dpc/payment-session' || path === '/api/device/payment-session') && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const requestedImei = String(body.imei || '').trim();
        const device = requestedImei
          ? await authenticateDpc(request, env, requestedImei)
          : await authenticateDpcByToken(request, env);
        if (!device) return json({ error: 'Device authentication failed' }, 401);
        const sessionToken = makeSecret();
        const sessionHash = await sha256Hex(sessionToken);
        await env.DB.prepare(
          `INSERT INTO dpc_sessions (token_hash, device_imei, expires_at) VALUES (?, ?, datetime('now', '+30 minutes'))`
        ).bind(sessionHash, device.imei).run();
        const paymentUrl = `${url.origin}/pay?session=${sessionToken}`;
        return json({ success: true, session_token: sessionToken, payment_url: paymentUrl, expires_in: 1800 });
      }

      // ── Customer payment page ────────────────────
      // ── Customer payment: RohoPay STK Push ──
      // Usage: /pay?imei=XXX  OR  /pay?code=SGXXXX
      //   → initiates a RohoPay payment for the selected installment
      if (path === '/pay' && (request.method === 'GET' || request.method === 'HEAD')) {
        const sessionToken = url.searchParams.get('session') || '';
        const paymentSession = await getPaymentSession(env, sessionToken);
        if (!paymentSession) return json({ error: 'Payment session expired. Reopen payment from the Signal app.' }, 401);
        const imei = paymentSession.device_imei;
        const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Signal Electronics — Pay</title>
<style>
/* UNIQUE UI: Soft floating glass, deep dark theme, no magnified backgrounds */
* { box-sizing: border-box; }
body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 0; color: #fff; min-height: 100vh; background-color: #060b14; transition: background-image 1.5s ease-in-out; background-size: auto, cover; background-position: center; background-attachment: fixed; background-repeat: no-repeat; }
.overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: radial-gradient(circle at top, rgba(6, 11, 20, 0.4), rgba(6, 11, 20, 0.95)); z-index: -1; }
.header { text-align: center; padding: 40px 20px 20px; }
.header h1 { margin: 0 0 6px; font-size: 22px; font-weight: 800; letter-spacing: 0.5px; color: #fff; }
.header p { margin: 0; font-size: 12px; color: #94a3b8; letter-spacing: 1px; text-transform: uppercase; font-weight: 600; }
.container { max-width: 420px; margin: 0 auto; padding: 0 16px 40px; }

/* Floating Glass Cards */
.glass-card { background: rgba(255, 255, 255, 0.03); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px); border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 28px; padding: 24px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); margin-bottom: 20px; position: relative; overflow: hidden; }
.glass-card::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 1px; background: linear-gradient(90deg, transparent, rgba(255,255,255,0.15), transparent); }

.label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 1.5px; margin-bottom: 12px; font-weight: 700; }
.balance { font-size: 42px; font-weight: 800; color: #fff; margin: 0; letter-spacing: -1px; }

.deposit-box { background: rgba(59, 130, 246, 0.1); border: 1px solid rgba(59, 130, 246, 0.3); padding: 16px; border-radius: 16px; margin-top: 16px; display: flex; justify-content: space-between; align-items: center; }
.deposit-box .label { color: #60a5fa; margin-bottom: 0; }
.deposit-box .val { font-size: 18px; font-weight: 700; color: #60a5fa; }

.progress-wrap { font-size: 13px; color: #cbd5e1; line-height: 1.6; margin-top: 20px; padding-top: 20px; border-top: 1px solid rgba(255,255,255,0.05); }

.mode-btn { display: block; width: 100%; padding: 18px; margin-bottom: 12px; border: 1px solid rgba(255, 255, 255, 0.05); border-radius: 18px; background: rgba(255, 255, 255, 0.02); text-align: left; cursor: pointer; transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1); color: #fff; position: relative; }
.mode-btn.selected { border-color: #3b82f6; background: rgba(59, 130, 246, 0.1); box-shadow: 0 0 20px rgba(59, 130, 246, 0.15); }
.mode-btn strong { display: block; font-size: 15px; margin-bottom: 6px; color: #fff; font-weight: 700; }
.mode-btn span { font-size: 13px; color: #94a3b8; }

.input-group { margin-top: 16px; display: none; }
.input-group.active { display: block; animation: fadeIn 0.3s ease; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(-5px); } to { opacity: 1; transform: translateY(0); } }
.input-field { width: 100%; padding: 18px; border: 2px solid rgba(255,255,255,0.08); border-radius: 16px; background: rgba(0,0,0,0.3); color: #fff; font-size: 20px; font-weight: 700; text-align: center; font-family: inherit; outline: none; transition: border 0.2s; }
.input-field:focus { border-color: #3b82f6; background: rgba(59, 130, 246, 0.05); }
.hint { font-size: 12px; color: #60a5fa; text-align: center; margin-top: 10px; font-weight: 500;}

.pay-btn { display: block; width: 100%; padding: 20px; border: none; border-radius: 18px; background: linear-gradient(135deg, #3b82f6, #2563eb); color: #fff; font-size: 17px; font-weight: 800; cursor: pointer; margin-top: 10px; transition: transform 0.1s, opacity 0.2s; box-shadow: 0 10px 20px rgba(37, 99, 235, 0.3); }
.pay-btn:active { transform: scale(0.97); }
.pay-btn:disabled { opacity: 0.7; cursor: not-allowed; }

/* ELEGANT HELP CONTACT */
.help-card { text-align: center; padding: 24px; background: transparent; border: 1px dashed rgba(255,255,255,0.15); }
.help-title { font-size: 13px; color: #94a3b8; margin-bottom: 12px; }
.help-phone { display: inline-flex; align-items: center; justify-content: center; gap: 10px; background: rgba(255,255,255,0.05); padding: 14px 24px; border-radius: 50px; color: #fff; text-decoration: none; font-weight: 700; font-size: 16px; border: 1px solid rgba(255,255,255,0.1); transition: all 0.2s; }
.help-phone:active { background: rgba(59, 130, 246, 0.2); border-color: #3b82f6; }
.help-icon { font-size: 18px; }

.loader { display: inline-block; width: 18px; height: 18px; border: 3px solid rgba(255,255,255,0.3); border-top-color: #fff; border-radius: 50%; animation: spin 0.8s linear infinite; vertical-align: middle; margin-right: 10px; }
@keyframes spin { to { transform: rotate(360deg); } }

/* Signal Admin-matched light glass theme: white surfaces, soft blur, blue accents */
body { color: #14243b !important; background: #f3f6fb !important; background-image: none !important; }
.overlay { background: rgba(243,246,251,.78) !important; backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); }
.header h1 { color: #10233f !important; }
.header p { color: #68778d !important; }
.glass-card { background: rgba(255,255,255,.88) !important; color: #14243b !important; border: 1px solid #e2e9f2 !important; border-radius: 18px !important; box-shadow: 0 10px 28px rgba(25,48,82,.07) !important; backdrop-filter: blur(18px) !important; -webkit-backdrop-filter: blur(18px) !important; }
.glass-card::before { background: linear-gradient(90deg,transparent,rgba(20,85,192,.12),transparent) !important; }
.label { color: #68778d !important; }
.balance { color: #10233f !important; }
.deposit-box { background: #f1f6ff !important; border: 1px solid #d7e5fb !important; }
.deposit-box .label, .deposit-box .val { color: #1455c0 !important; }
.progress-wrap { color: #52647c !important; border-top-color: #edf1f6 !important; }
.mode-btn { color: #283a52 !important; background: rgba(255,255,255,.9) !important; border: 1px solid #e2e9f2 !important; border-radius: 13px !important; }
.mode-btn strong { color: #10233f !important; }
.mode-btn span { color: #68778d !important; }
.mode-btn.selected { border-color: #8eb1e8 !important; background: #f1f6ff !important; box-shadow: 0 0 0 3px rgba(20,85,192,.07) !important; }
.input-field { color: #14243b !important; background: #fff !important; border: 1px solid #dce4ef !important; }
.input-field:focus { border-color: #7ea6e8 !important; background: #fff !important; }
.hint { color: #1455c0 !important; }
.pay-btn { background: linear-gradient(135deg,#1b69dc,#103f91) !important; color: #fff !important; box-shadow: 0 7px 16px rgba(20,85,192,.18) !important; }
.help-card { background: rgba(255,255,255,.65) !important; border: 1px dashed #cbd7e7 !important; }
.help-title { color: #68778d !important; }
.help-phone { color: #1455c0 !important; background: #f5f8fd !important; border-color: #dce6f3 !important; }
#phone-group { border-top-color: #edf1f6 !important; }
#phone-group .label { color: #10233f !important; }


/* TakeNow-inspired customer checkout: clean white + Signal blue */
body { background:#f4f7fc !important; background-image:none !important; color:#14243b !important; }
.overlay { display:none !important; }
.header { padding:30px 20px 22px !important; }
.header h1 { font-size:24px !important; letter-spacing:-.6px !important; }
.header p { letter-spacing:1.4px !important; }
.container { max-width:460px !important; padding:0 16px 34px !important; }
.glass-card { border-radius:22px !important; padding:22px !important; margin-bottom:16px !important; box-shadow:0 12px 32px rgba(26,55,99,.075) !important; }
.label { font-size:11px !important; letter-spacing:1.1px !important; }
.balance { font-size:clamp(30px,8vw,40px) !important; letter-spacing:-1.2px !important; }
.deposit-box { border-radius:14px !important; padding:15px 16px !important; }
.progress-wrap { font-size:13px !important; line-height:1.7 !important; }
#pay-options > .label { color:#52647c !important; margin-bottom:14px !important; }
.mode-btn { position:relative !important; padding:17px 18px !important; margin-bottom:10px !important; border-radius:15px !important; text-align:left !important; min-height:74px !important; }
.mode-btn::after { content:'›'; position:absolute; right:18px; top:50%; transform:translateY(-50%); font-size:24px; color:#8da5c5; }
.mode-btn.selected { border:1.5px solid #2563eb !important; background:#f1f6ff !important; box-shadow:0 0 0 3px rgba(37,99,235,.08) !important; }
.mode-btn.selected::after { content:'✓'; color:#1d5fd0; font-size:17px; font-weight:800; }
.mode-btn strong { font-size:15px !important; padding-right:22px !important; }
.mode-btn span { display:block !important; padding-right:22px !important; line-height:1.45 !important; }
.input-group { margin-top:18px !important; }
#phone-group { border-top:1px solid #e8eef6 !important; padding-top:20px !important; margin-top:20px !important; }
#phone-group .label { color:#243b5a !important; }
.input-field { min-height:56px !important; border-radius:13px !important; padding:15px 16px !important; font-size:18px !important; text-align:left !important; letter-spacing:.3px !important; }
.input-field:focus { outline:3px solid rgba(37,99,235,.10) !important; }
.hint { font-size:12px !important; }
.pay-btn { min-height:56px !important; border-radius:14px !important; margin-top:22px !important; font-size:16px !important; letter-spacing:.1px !important; background:#1d5fd0 !important; box-shadow:0 8px 18px rgba(29,95,208,.2) !important; }
.pay-btn:hover { background:#174fae !important; }
.help-card { padding:18px !important; }
.help-phone { border-radius:12px !important; padding:12px 18px !important; }
@media (max-width:380px) { .header { padding-top:22px !important; } .glass-card { padding:18px !important; } .balance { font-size:29px !important; } }
@media (prefers-reduced-motion:reduce) { *,*::before,*::after { animation-duration:.01ms !important; transition-duration:.01ms !important; } }

</style>
</head>
<body>
<div class="overlay"></div>
<div class="header">
  <h1>Signal Electronics</h1>
  <p>Device Financing</p>
</div>
<div class="container">
  
  <div class="glass-card">
    <div class="label">Outstanding Balance</div>
    <div class="balance" id="balance">Loading…</div>
    
    <div id="deposit-section" style="display:none;">
      <div class="deposit-box">
        <div class="label">Initial Deposit Required</div>
        <div class="val" id="deposit-val">—</div>
      </div>
    </div>

    <div class="progress-wrap" id="progress-wrap" style="display: none;"></div>
  </div>

  <div class="glass-card" id="pay-options" style="display: none;">
    <div class="label">Select Payment Type</div>

    <button class="mode-btn selected" onclick="selectMode('single', this)">
      <strong id="single-title">Pay Next Installment</strong>
      <span id="single-desc">—</span>
    </button>

    <button class="mode-btn" onclick="selectMode('custom', this)">
      <strong>Pay Custom Amount</strong>
      <span>Enter any amount above 500 UGX.</span>
    </button>

    <button class="mode-btn" onclick="selectMode('full', this)">
      <strong>Clear Full Balance</strong>
      <span id="full-desc">—</span>
    </button>

    <div class="input-group" id="custom-group">
      <input type="number" id="custom-amount" class="input-field" min="500" step="100" oninput="updateSummary()" placeholder="Amount in UGX">
      <div class="hint" id="coverage-hint"></div>
    </div>

    <div class="input-group active" id="phone-group" style="margin-top: 24px; border-top: 1px solid rgba(255,255,255,0.05); padding-top: 24px;">
      <div class="label" style="color: #fff;">Mobile Money Number</div>
      <input type="tel" id="phone-number" class="input-field" placeholder="07XX XXX XXX" style="text-align: left; font-size: 18px; letter-spacing: 2px;">
      <div class="hint" style="text-align: left; color: #94a3b8; margin-top: 8px;">STK Push will be sent here.</div>
    </div>

    <button class="pay-btn" id="pay-btn" onclick="startPayment()" style="margin-top: 24px;">Pay Now</button>
  </div>

  <!-- NEW ELEGANT HELP SECTION -->
  <div class="glass-card help-card">
    <div class="help-title">Need assistance with your payment?</div>
    <a href="tel:+256706352822" class="help-phone">
      <span class="help-icon">📞</span> +256 706 352 822
    </a>
  </div>

</div>

<script>
const IMEI = ${JSON.stringify(imei)};
const SESSION_TOKEN = ${JSON.stringify(sessionToken)};
let currentMode = 'single';
let schedules = [];

// Background gallery: NATURAL SIZE, NO MAGNIFICATION
const IMAGES = [
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg1.png',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg2.jpg',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg3.jpg',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg4.jpg',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg5.jpg',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg6.jpg',
  'https://device-finance-api.whiteghostpheonix.workers.dev/media/static/bg7.jpg'
];
let idx = 0;
function rotateBg() {
  // Set background-size to 'auto' so it doesn't magnify, keeping the original image size
  document.body.style.backgroundImage = "url('" + IMAGES[idx % IMAGES.length] + "')";
  idx++;
}
if (IMAGES.length > 0) {
  IMAGES.forEach(src => { const i = new Image(); i.src = src; });
  rotateBg();
  setInterval(rotateBg, 8000);
}

function formatUGX(n) { return Math.round(n).toLocaleString(); }

async function loadSchedules() {
  try {
    const r = await fetch('/public/schedule?session=' + encodeURIComponent(SESSION_TOKEN));
    const data = await r.json();
    if (data.error) throw new Error(data.error);
    schedules = data.schedule || [];
    render();
  } catch (e) {
    document.getElementById('balance').innerText = 'Error loading data';
    document.getElementById('balance').style.color = '#ef4444';
  }
}

function render() {
  const unpaid = schedules.filter(s => s.status !== 'paid' && s.status !== 'superseded');
  const paid = schedules.filter(s => s.status === 'paid');
  const totalOwed = unpaid.reduce((sum, s) => sum + Math.max(0, s.amount_due_ugx - (s.amount_paid_ugx || 0)), 0);

  if (schedules.length === 0) {
    document.getElementById('balance').innerText = 'Payment plan not assigned';
    document.getElementById('balance').style.color = '#f59e0b';
    document.getElementById('deposit-section').style.display = 'none';
    document.getElementById('pay-options').style.display = 'none';
    const progress = document.getElementById('progress-wrap');
    progress.style.display = 'block';
    progress.innerText = 'Your approved device payment plan has not been linked yet. Please contact the retailer or administrator to assign your plan before making a payment.';
    return;
  }

  document.getElementById('balance').innerText = 'UGX ' + formatUGX(totalOwed);

  if (unpaid.length === 0) {
    document.getElementById('balance').innerText = 'Fully Paid';
    document.getElementById('balance').style.color = '#10b981';
    document.getElementById('pay-options').style.display = 'none';
    return;
  }

  const first = schedules[0];
  const isFirstUnpaid = first && first.status !== 'paid';
  
  if (isFirstUnpaid) {
    document.getElementById('deposit-section').style.display = 'block';
    const depOwed = first.amount_due_ugx - (first.amount_paid_ugx || 0);
    document.getElementById('deposit-val').innerText = 'UGX ' + formatUGX(depOwed);
    document.getElementById('single-title').innerText = 'Pay Initial Deposit';
    document.getElementById('single-desc').innerText = 'UGX ' + formatUGX(depOwed);
  } else {
    document.getElementById('deposit-section').style.display = 'none';
    document.getElementById('single-title').innerText = 'Pay Next Installment';
    document.getElementById('single-desc').innerText = 'UGX ' + formatUGX(unpaid[0].amount_due_ugx - (unpaid[0].amount_paid_ugx || 0));
  }

  const per = schedules[1]?.amount_due_ugx || 0;
  const progressWrap = document.getElementById('progress-wrap');
  progressWrap.style.display = 'block';
  
  if (isFirstUnpaid) {
    progressWrap.innerHTML = 'Once deposit is cleared, you will pay <strong>UGX ' + formatUGX(per) + '</strong> per installment.';
  } else {
    progressWrap.innerHTML = '<strong>' + paid.length + '</strong> of <strong>' + schedules.length + '</strong> payments cleared.<br>Recurring rate: <strong>UGX ' + formatUGX(per) + '</strong>.';
  }

  document.getElementById('full-desc').innerText = 'UGX ' + formatUGX(totalOwed) + ' (all remaining)';
  document.getElementById('pay-options').style.display = 'block';
  updateSummary();
}

function selectMode(mode, el) {
  currentMode = mode;
  document.querySelectorAll('.mode-btn').forEach(b => b.classList.remove('selected'));
  el.classList.add('selected');
  document.getElementById('custom-group').classList.toggle('active', mode === 'custom');
  updateSummary();
}

function computeAmount() {
  const unpaid = schedules.filter(s => s.status !== 'paid');
  if (currentMode === 'single') return Math.round(unpaid[0].amount_due_ugx - (unpaid[0].amount_paid_ugx || 0));
  if (currentMode === 'custom') return Math.round(Number(document.getElementById('custom-amount').value) || 0);
  return Math.round(unpaid.reduce((sum, s) => sum + (s.amount_due_ugx - (s.amount_paid_ugx || 0)), 0));
}

function updateSummary() {
  if (currentMode === 'custom') {
    const amount = computeAmount();
    document.getElementById('coverage-hint').innerText = amount < 500 ? 'Minimum is 500 UGX' : 'You are paying UGX ' + formatUGX(amount);
  }
}

async function startPayment() {
  const amount = computeAmount();
  const phone = document.getElementById('phone-number').value.trim();
  
  if (amount < 500) { alert('Minimum payment is 500 UGX.'); return; }
  if (!phone || phone.length < 9) { alert('Please enter a valid phone number.'); return; }

  const btn = document.getElementById('pay-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="loader"></span> Connecting…';

  const attemptKey = 'signal_payment_attempt_' + IMEI;
  let attemptId = sessionStorage.getItem(attemptKey);
  if (!attemptId) { attemptId = (crypto.randomUUID ? crypto.randomUUID() : (Date.now().toString(36) + Math.random().toString(36).slice(2))); sessionStorage.setItem(attemptKey, attemptId); }
  const body = { session_token: SESSION_TOKEN, mode: currentMode, custom_amount_ugx: amount, phone: phone, attempt_id: attemptId };

  try {
    const r = await fetch('/public/create-order', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await r.json();
    if (r.status === 409) { try { sessionStorage.removeItem(attemptKey); } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ } }
    if (data.error) throw new Error(data.error);
    
    // REDIRECT TO NEW PROCESSING PAGE
    window.location.href = '/processing?amount=' + amount + '&phone=' + encodeURIComponent(phone) + '&ref=' + encodeURIComponent(data.reference) + '&imei=' + encodeURIComponent(IMEI) + '&session=' + encodeURIComponent(SESSION_TOKEN);
    
  } catch (e) {
    btn.disabled = false;
    btn.innerText = 'Pay Now';
    alert('Payment failed: ' + e.message);
  }
}

loadSchedules();
</script>
</body></html>`;
        return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
      }

      // Public: Create order (Trigger STK Push via RohoPay)
      if (path === '/public/create-order' && request.method === 'POST') {
        const body = await request.json();
        const { mode = 'single', custom_amount_ugx, phone, attempt_id } = body;
        const paymentSession = await getPaymentSession(env, String(body.session_token || ''));
        if (!paymentSession) return json({ error: 'Valid payment session required' }, 401);
        const device_imei = paymentSession.device_imei;
        if (!attempt_id || !/^[A-Za-z0-9_-]{16,80}$/.test(attempt_id)) return json({ error: 'A valid payment attempt ID is required' }, 400);
 
        const device = await env.DB.prepare(
          `SELECT imei, org_id, customer_name, customer_phone, payment_code FROM devices WHERE imei = ?`
        ).bind(device_imei).first();
        if (!device) return json({ error: 'Device not found' }, 404);
 
        const unpaid = await env.DB.prepare(
          `SELECT id, installment_number, amount_due_ugx, amount_paid_ugx FROM schedules
           WHERE device_imei = ? AND status IN ('pending','overdue') ORDER BY installment_number ASC`
        ).bind(device_imei).all();
        if (!unpaid.results?.length) return json({ error: 'No outstanding balance' }, 400);
 
        const totalOwed = unpaid.results.reduce(
          (sum, s) => sum + (s.amount_due_ugx - (s.amount_paid_ugx || 0)), 0
        );
 
        let amountToCharge = 0;
 
        if (mode === 'custom') {
          const requested = Math.round(Number(custom_amount_ugx) || 0);
          if (requested < 500) return json({ error: 'Minimum payment is 500 UGX' }, 400);
          if (requested > totalOwed) {
            return json({ error: 'Maximum you can pay is ' + Math.round(totalOwed).toLocaleString() + ' UGX' }, 400);
          }
          amountToCharge = requested;
        } else if (mode === 'single') {
          amountToCharge = unpaid.results[0].amount_due_ugx - (unpaid.results[0].amount_paid_ugx || 0);
        } else if (mode === 'full') {
          amountToCharge = totalOwed;
        } else {
          return json({ error: 'Invalid mode' }, 400);
        }
 
        amountToCharge = Math.round(amountToCharge);
        if (amountToCharge < 500) return json({ error: 'Minimum payment is 500 UGX' }, 400);
 
        const merchantRef = 'SG-' + (device.payment_code || device.imei.slice(-4)) + '-' + attempt_id;
        
        let rawPhone = phone || device.customer_phone || '';
        rawPhone = rawPhone.replace(/\D/g, ''); 
        if (rawPhone.startsWith('0')) rawPhone = '256' + rawPhone.slice(1);
        if (rawPhone.startsWith('7') && rawPhone.length === 9) rawPhone = '256' + rawPhone;

        if (!rawPhone || rawPhone.length < 12) {
          return json({ error: 'A valid phone number is required for RohoPay' }, 400);
        }

        const callbackUrl = url.origin + '/api/rohopay-callback?ref=' + merchantRef;

        // A device may have only one live RohoPay collection at a time. Reuse
        // its pending attempt instead of prompting the customer to pay twice.
        const outstandingAttempt = await env.DB.prepare(
          `SELECT reference, status FROM transactions WHERE device_imei = ? AND org_id = ? AND provider = 'rohopay'
           AND status IN ('pending','processing') ORDER BY id DESC LIMIT 1`
        ).bind(device_imei, device.org_id).first();
        if (outstandingAttempt && outstandingAttempt.reference !== merchantRef) {
          return json({ success: true, message: 'A previous payment is still awaiting provider confirmation. Do not pay again yet.',
            reference: outstandingAttempt.reference, status: outstandingAttempt.status, reused: true });
        }

        try {
          // Create the local pending ledger entry before contacting the provider.
          // A repeated request with the same attempt_id reuses the same provider idempotency key.
          let txn = await env.DB.prepare(
            `SELECT id, device_imei, org_id, amount_ugx, status, provider_tx_id, provider_payload FROM transactions WHERE reference = ? AND org_id = ? AND provider = 'rohopay' ORDER BY id DESC LIMIT 1`
          ).bind(merchantRef, device.org_id).first();

          if (txn && (txn.device_imei !== device_imei || Number(txn.amount_ugx) !== amountToCharge)) {
            return json({ error: 'This payment attempt is already tied to a different amount or device. Start a new attempt.' }, 409);
          }
          if (txn && (txn.status === 'completed' || txn.status === 'failed' || txn.provider_tx_id)) {
            return json({ success: true, message: 'Payment attempt already exists', reference: merchantRef, status: txn.status });
          }

          if (!txn) {
            let inserted;
            try {
              inserted = await env.DB.prepare(
                `INSERT INTO transactions (device_imei, org_id, amount_ugx, payment_method, reference, status, provider, fee_amount, net_amount, updated_at)
                 VALUES (?, ?, ?, 'RohoPay', ?, 'pending', 'rohopay', 0, ?, CURRENT_TIMESTAMP)`
              ).bind(device_imei, device.org_id, amountToCharge, merchantRef, amountToCharge).run();
            } catch (insertError) {
              const racedAttempt = await env.DB.prepare(
                `SELECT reference, status FROM transactions WHERE device_imei = ? AND org_id = ? AND provider = 'rohopay'
                 AND status IN ('pending','processing') ORDER BY id DESC LIMIT 1`
              ).bind(device_imei, device.org_id).first();
              if (racedAttempt) return json({ success: true, message: 'A payment is already awaiting confirmation.',
                reference: racedAttempt.reference, status: racedAttempt.status, reused: true });
              throw insertError;
            }
            txn = { id: inserted.meta.last_row_id, status: 'pending', provider_tx_id: null };
          }

          const providerResult = await collectPayment(env, {
            phone: rawPhone,
            amount: amountToCharge,
            currency: 'UGX',
            description: 'Device Installment - ' + device_imei,
            callbackUrl,
            idempotencyKey: merchantRef,
          });

          await env.DB.prepare(
            `UPDATE transactions SET provider_tx_id = ?, provider_payload = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending'`
          ).bind(providerResult?.transaction_id || providerResult?.id
              ? String(providerResult.transaction_id || providerResult.id) : null,
            JSON.stringify(providerResult || {}), txn.id).run();

          return json({
            success: true,
            message: providerResult?.status === 'pending' ? 'STK Push sent. Enter your PIN to authorize.' : 'Payment request submitted; awaiting provider confirmation.',
            reference: merchantRef,
            status: 'pending',
          });

        } catch (err) {
          // Keep the ledger entry pending: a network timeout may happen after the provider accepted it.
          console.error('RohoPay collect error:', String(err?.message || err));
          return json({ error: 'Payment request could not be confirmed. Check status before retrying.', reference: merchantRef, status: 'pending' }, 502);
        }
      }

if (path === '/api/rohopay-callback' && request.method === 'POST') {
        const rawBody = await request.text();
        const signature = request.headers.get('x-rohopay-signature') || '';
        if (!(await verifyRohoWebhook(env, rawBody, signature))) {
          console.warn('Rejected RohoPay webhook: invalid signature');
          return json({ error: 'Invalid signature' }, 401);
        }

        let payload;
        try { payload = JSON.parse(rawBody); }
        catch (_) { return json({ error: 'Invalid webhook JSON' }, 400); }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
          return json({ error: 'Invalid webhook event envelope' }, 400);
        }

        // RohoPay sends an event envelope: { id, type, data: { transaction fields } }.
        // The callback URL is unique to the local payment attempt; the signed body
        // supplies the provider transaction and event identifiers.
        const eventData = payload.data && typeof payload.data === 'object' ? payload.data : payload;
        const eventName = String(request.headers.get('x-rohopay-event') || payload.type || payload.event || '').toLowerCase();
        const paymentStatus = String(eventData.status || '').toLowerCase();
        const merchantRef = url.searchParams.get('ref');
        const signedReference = String(eventData.internal_reference || eventData.reference || payload.reference || '').trim();
        if (!merchantRef) return json({ error: 'Missing local payment reference on callback URL' }, 400);
        if (!signedReference) return json({ error: 'Missing signed provider payment reference' }, 400);
        // Event.id is optional in the SDK contract; derive a stable event key when absent.
        const eventId = request.headers.get('x-rohopay-event-id') || payload.id || payload.event_id ||
          [eventData.id || eventData.transaction_id || merchantRef, eventName || 'rohopay',
            paymentStatus || 'unknown', payload.created_at || payload.timestamp || ''].join(':');

        const priorEvent = await env.DB.prepare(
          `SELECT id FROM webhook_events WHERE provider = 'rohopay' AND event_id = ? LIMIT 1`
        ).bind(String(eventId)).first();
        if (priorEvent) return json({ received: true, duplicate: true });

        const txn = await env.DB.prepare(
          `SELECT id, device_imei, org_id, amount_ugx, status, provider_tx_id, provider_payload FROM transactions
           WHERE reference = ? AND provider = 'rohopay' ORDER BY id DESC LIMIT 1`
        ).bind(merchantRef).first();
        if (!txn) {
          console.warn('RohoPay webhook has no matching local payment reference');
          return json({ received: true, unmatched: true });
        }
        if (txn.status === 'completed') return json({ received: true, duplicate: true });

        // RohoPay's public reference differs from our local merchant reference.
        // If the webhook races the collect response, return 409 so RohoPay retries
        // after the provider reference has been persisted.
        let providerPayload = {};
        try { providerPayload = txn.provider_payload ? JSON.parse(txn.provider_payload) : {}; } catch (_) { /* Invalid stored metadata is treated as an unmatched callback. */ }
        const expectedProviderReference = String(providerPayload.reference || '').trim();
        if (!expectedProviderReference) {
          console.warn('RohoPay callback arrived before provider reference was stored; requesting retry');
          return json({ error: 'Provider reference not yet recorded' }, 409);
        }
        if (signedReference !== expectedProviderReference) {
          console.warn('RohoPay callback public reference does not match the stored provider reference');
          return json({ error: 'Provider reference mismatch' }, 409);
        }

        const rawTransactionType = String(eventData.type || eventData.transaction_type || eventData.tx_type || '').toLowerCase();
        // RohoPay collection callbacks may identify the operation as either "collect" or "collection".
        const transactionType = rawTransactionType === 'collect' ? 'collection' : rawTransactionType;
        const providerTransactionId = eventData.transaction_id || eventData.id || eventData.provider_reference || null;
        if (!providerTransactionId || !txn.provider_tx_id) {
          return json({ error: 'Provider transaction ID is not yet available' }, 409);
        }
        if (String(txn.provider_tx_id) !== String(providerTransactionId)) {
          console.warn('RohoPay callback transaction ID does not match the pending local payment');
          return json({ error: 'Provider transaction mismatch' }, 409);
        }
        if (['payout', 'withdraw', 'withdrawal', 'disbursement'].includes(transactionType)) {
          return json({ received: true, ignored: true, reason: 'not_a_customer_payment' });
        }
        if (transactionType && transactionType !== 'collection') {
          return json({ error: 'Unsupported RohoPay transaction type' }, 400);
        }
        const isSuccess = ['success', 'successful', 'succeeded', 'completed'].includes(paymentStatus);
        const isFailure = (eventName.endsWith('.failed') || eventName.endsWith('.expired') || eventName.endsWith('.cancelled'))
          || ['failed', 'failure', 'cancelled', 'canceled', 'expired'].includes(paymentStatus);

        if (isFailure) {
          await env.DB.prepare(
            `UPDATE transactions SET status = 'failed', provider_payload = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending'`
          ).bind(rawBody, txn.id).run();
          await env.DB.prepare(
            `INSERT OR IGNORE INTO webhook_events (provider, event_id, event_type, payload) VALUES ('rohopay', ?, ?, ?)`
          ).bind(String(eventId), eventName || 'payment.failed', rawBody).run();
          try {
          const applicationLink=await env.DB.prepare('SELECT application_id,retailer_email,org_id FROM retailer_device_commissions WHERE device_imei=? AND org_id=?').bind(txn.device_imei,txn.org_id).first();
          if(applicationLink){
            await ensureRetailerApplicationEvents(env);
            const depositFailed=String(merchantRef).startsWith('SGD-');
            await env.DB.batch([
              env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.application_id,depositFailed?'deposit_failed':'payment_failed','system','ROHOPay',depositFailed?'initial_deposit_failed':'repayment_failed',JSON.stringify({reference:merchantRef,amount_ugx:Number(txn.amount_ugx)}),applicationLink.org_id),
              env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.retailer_email,depositFailed?'deposit_failed':'payment_failed',depositFailed?'The customer initial deposit was not completed. The admin can safely retry the request after checking the payment status.':'A customer repayment attempt failed or expired. Check the payment status before retrying.',applicationLink.org_id),
            ]);
            await notifyRetailer(env,applicationLink.retailer_email,applicationLink.org_id,depositFailed?'deposit_failed':'payment_failed',depositFailed?'The initial deposit was not completed. The admin will check the provider status before any retry.':'A customer repayment attempt failed or expired.');
            await notifyAdmins(env,applicationLink.org_id,depositFailed?'deposit_failed':'payment_failed','A ROHOPay payment attempt failed for device '+txn.device_imei+'.');
          }
          } catch (workflowEventError) {
            console.error('Retailer failure event could not be recorded after payment failure', { transaction_id: txn.id, message: workflowEventError?.message });
          }
          await sendDeviceNotification(env,txn.device_imei,'Payment not completed','Your recent payment attempt was not completed. Check your payment status before retrying.',{reference:merchantRef});
          return json({ received: true, status: 'failed' });
        }
        if (!isSuccess) {
          await env.DB.prepare(
            `INSERT OR IGNORE INTO webhook_events (provider, event_id, event_type, payload) VALUES ('rohopay', ?, ?, ?)`
          ).bind(String(eventId), eventName || 'payment.pending', rawBody).run();
          return json({ received: true, status: 'pending' });
        }

        const amount = Number(eventData.amount);
        const currency = String(eventData.currency || '').toUpperCase();
        if (!Number.isFinite(amount) || amount !== Number(txn.amount_ugx) || currency !== 'UGX') {
          console.error('RohoPay webhook amount/currency mismatch for local payment reference');
          return json({ error: 'Payment amount or currency mismatch' }, 400);
        }

        // Atomic conditional claim prevents two concurrent callbacks from applying one payment twice.
        const claim = await env.DB.prepare(
          `UPDATE transactions SET status = 'processing', provider_tx_id = COALESCE(?, provider_tx_id),
             provider_payload = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending'`
        ).bind(providerTransactionId ? String(providerTransactionId) : null, rawBody, txn.id).run();
        if (!claim.meta?.changes) {
          const latest = await env.DB.prepare(`SELECT status FROM transactions WHERE id = ?`).bind(txn.id).first();
          return json({ received: true, status: latest?.status || 'pending', duplicate: true });
        }

        try {
        const unpaid = await env.DB.prepare(
          `SELECT id, amount_due_ugx, amount_paid_ugx, status FROM schedules
           WHERE device_imei = ? AND org_id = ? AND status IN ('pending','overdue') ORDER BY installment_number ASC`
        ).bind(txn.device_imei, txn.org_id).all();
        if (!unpaid.results?.length) {
          await env.DB.prepare(`UPDATE transactions SET status = 'failed', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'processing'`).bind(txn.id).run();
          return json({ error: 'No outstanding schedule found for payment' }, 409);
        }

        let remaining = amount;
        let firstScheduleId = null;
        const paidScheduleIds = [];
        const appliedAllocations = [];
        const statements = [];
        for (const schedule of unpaid.results) {
          if (remaining <= 0) break;
          const owed = Math.max(0, Number(schedule.amount_due_ugx) - Number(schedule.amount_paid_ugx || 0));
          const applied = Math.min(remaining, owed);
          if (applied <= 0) continue;
          const newPaid = Number(schedule.amount_paid_ugx || 0) + applied;
          const newStatus = newPaid >= Number(schedule.amount_due_ugx) ? 'paid' : schedule.status;
          if (!firstScheduleId) firstScheduleId = schedule.id;
          appliedAllocations.push({ scheduleId: schedule.id, amount: applied });
          if (newStatus === 'paid') paidScheduleIds.push(schedule.id);
          statements.push(env.DB.prepare(`UPDATE schedules SET amount_paid_ugx = ?, status = ? WHERE id = ? AND org_id = ?`)
            .bind(newPaid, newStatus, schedule.id, txn.org_id));
          remaining -= applied;
        }
        if (remaining > 0) {
          await env.DB.prepare(`UPDATE transactions SET status = 'failed', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'processing'`).bind(txn.id).run();
          return json({ error: 'Provider amount exceeds outstanding balance' }, 409);
        }

        statements.push(env.DB.prepare(
          `UPDATE transactions SET schedule_id = ?, status = 'completed', paid_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND org_id = ? AND status = 'processing'`
        ).bind(firstScheduleId, txn.id, txn.org_id));
        // Keep the reconciliation record and provider event in the same atomic D1 batch
        // as the balance updates. Retries cannot leave a paid transaction without a match.
        statements.push(env.DB.prepare(
          `INSERT OR IGNORE INTO webhook_events (provider, event_id, event_type, payload) VALUES ('rohopay', ?, ?, ?)`
        ).bind(String(eventId), eventName || 'payment.succeeded', rawBody));
        for (const allocation of appliedAllocations) {
          statements.push(env.DB.prepare(
            `INSERT INTO payment_matches (webhook_event_id, device_imei, schedule_id, match_method, amount_ugx, status, org_id)
             SELECT id, ?, ?, 'rohopay_reference', ?, 'paid', ? FROM webhook_events
             WHERE provider = 'rohopay' AND event_id = ?`
          ).bind(txn.device_imei, allocation.scheduleId, allocation.amount, txn.org_id, String(eventId)));
        }
        await env.DB.batch(statements);

        try {
        const applicationLink=await env.DB.prepare('SELECT application_id,retailer_email,org_id FROM retailer_device_commissions WHERE device_imei=? AND org_id=?').bind(txn.device_imei,txn.org_id).first();
        if(applicationLink){
          await ensureRetailerApplicationEvents(env);
          const isDepositPayment=String(merchantRef).startsWith('SGD-');
          const remainingSchedules=await env.DB.prepare("SELECT COUNT(*) AS cnt FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue')").bind(txn.device_imei,txn.org_id).first();
          const workflowEventStatus=isDepositPayment?'deposit_paid':Number(remainingSchedules?.cnt||0)===0?'completed':'active_repayment';
          await env.DB.batch([
            env.DB.prepare('INSERT INTO retailer_application_events(id,application_id,status,actor_type,actor_id,action,details_json,org_id) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.application_id,workflowEventStatus,'system','ROHOPay',isDepositPayment?'initial_deposit_paid':workflowEventStatus,JSON.stringify({reference:merchantRef,amount_ugx:amount,schedule_ids_paid:paidScheduleIds}),applicationLink.org_id),
            env.DB.prepare('INSERT INTO retailer_notifications(id,retailer_email,kind,message,org_id) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),applicationLink.retailer_email,isDepositPayment?'deposit_paid':workflowEventStatus,isDepositPayment?'The initial deposit was confirmed by RohoPay. The device is now ready for retailer DPC provisioning.':workflowEventStatus==='completed'?'The customer has completed all scheduled repayments.':'A customer repayment was confirmed by RohoPay.',applicationLink.org_id),
          ]);
          await notifyRetailer(env,applicationLink.retailer_email,applicationLink.org_id,isDepositPayment?'deposit_paid':workflowEventStatus,isDepositPayment?'The initial deposit is confirmed. The device is ready for retailer DPC provisioning.':workflowEventStatus==='completed'?'The customer has completed all repayments.':'A customer repayment was confirmed.');
          await notifyAdmins(env,applicationLink.org_id,isDepositPayment?'deposit_paid':workflowEventStatus,'A ROHOPay payment was confirmed for device '+txn.device_imei+'.');
        }

        } catch (workflowEventError) {
          console.error('Retailer payment event could not be recorded after confirmed payment', { transaction_id: txn.id, message: workflowEventError?.message });
        }

        await sendDeviceNotification(env,txn.device_imei,'Payment confirmed','Your payment of UGX '+amount.toLocaleString('en-US')+' has been confirmed.',{reference:merchantRef,amount_ugx:amount});

        const overdueLeft = await env.DB.prepare(
          `SELECT COUNT(*) AS cnt FROM schedules WHERE device_imei = ? AND org_id = ? AND status = 'overdue'`
        ).bind(txn.device_imei, txn.org_id).first();
        if (Number(overdueLeft?.cnt || 0) === 0 && env.ROHOPAY_TEST_MODE !== 'true') {
          const device = await env.DB.prepare(`SELECT status FROM devices WHERE imei = ? AND org_id = ?`).bind(txn.device_imei, txn.org_id).first();
          if (device?.status === 'locked') {
            await env.DB.prepare(`UPDATE devices SET status = 'active' WHERE imei = ? AND org_id = ?`).bind(txn.device_imei, txn.org_id).run();
            await queueCommand(env, txn.device_imei, 'UNLOCK', 'payment_received');
          }
        }

        await logAudit(env, 'payment', txn.id, 'rohopay_confirmed', {
          device_imei: txn.device_imei, amount_ugx: amount, reference: merchantRef,
          schedule_ids_paid: paidScheduleIds,
        });
        return json({ received: true, status: 'completed', transaction_id: txn.id });
        } catch (processingError) {
          // D1 batch is atomic. If the ledger transaction failed, release the claim
          // so RohoPay's retry can safely process the same signed event again.
          await env.DB.prepare(
            `UPDATE transactions SET status = 'pending', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'processing'`
          ).bind(txn.id).run();
          console.error('RohoPay ledger processing failed; payment claim released for retry:', String(processingError?.message || processingError));
          return json({ error: 'Temporary payment ledger failure; retry webhook' }, 500);
        }
      }

      // Public: Processing Confirmation Page
      // Public: Processing Confirmation Page
      if (path === '/processing' && request.method === 'GET') {
        const amount = url.searchParams.get('amount') || '0';
        const phone = url.searchParams.get('phone') || 'your phone';
        const ref = url.searchParams.get('ref') || '';
        const sessionToken = url.searchParams.get('session') || '';
        const paymentSession = await getPaymentSession(env, sessionToken);
        if (!paymentSession) return json({ error: 'Payment session expired. Reopen payment from the Signal app.' }, 401);
        const imei = paymentSession.device_imei;
        const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Processing Payment</title>
<style>
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #060b14; color: #fff; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; text-align: center; overflow: hidden; }
.state-container { display: none; flex-direction: column; align-items: center; animation: fadeIn 0.4s ease; width: 100%; max-width: 400px; }
.state-container.active { display: flex; }
@keyframes fadeIn { from { opacity: 0; transform: scale(0.95); } to { opacity: 1; transform: scale(1); } }

/* Loading State */
.pulse-ring { width: 80px; height: 80px; border-radius: 50%; background: #3b82f6; margin: 0 auto 30px; position: relative; display: flex; align-items: center; justify-content: center; font-size: 32px; }
.pulse-ring::before { content: ''; position: absolute; width: 100%; height: 100%; border-radius: 50%; background: #3b82f6; opacity: 0.6; animation: pulse 1.5s ease-out infinite; z-index: -1; }
@keyframes pulse { 0% { transform: scale(1); opacity: 0.6; } 100% { transform: scale(1.5); opacity: 0; } }

/* Success & Error Icons */
.big-icon { font-size: 70px; margin-bottom: 20px; }
.success .big-icon { color: #10b981; }
.error .big-icon { color: #ef4444; }

h1 { font-size: 26px; margin: 0 0 12px; letter-spacing: -0.5px; }
p { color: #94a3b8; line-height: 1.6; font-size: 15px; margin: 0 0 20px; }
.amount-card { background: rgba(30, 41, 59, 0.5); border: 1px solid rgba(255,255,255,0.1); padding: 20px; border-radius: 20px; margin-bottom: 30px; width: 100%; }
.amount { font-size: 36px; font-weight: 800; color: #60a5fa; margin: 0; }
.phone { font-weight: 600; color: #fff; }
.btn { display: inline-block; padding: 16px 30px; background: #3b82f6; color: #fff; text-decoration: none; border-radius: 12px; font-weight: 700; width: 100%; border: none; font-size: 16px; }
.btn-outline { background: transparent; border: 1px solid rgba(255,255,255,0.2); color: #94a3b8; }

/* Unified blue-and-white mobile-money confirmation experience */
body { background:#f3f7fd !important; color:#14243b !important; overflow:auto !important; }
.state-container { max-width:430px !important; background:#fff !important; border:1px solid #e4ebf5 !important; border-radius:24px !important; padding:30px 24px !important; box-shadow:0 18px 48px rgba(25,55,100,.10) !important; }
h1 { color:#142b4b !important; font-size:25px !important; letter-spacing:-.6px !important; }
p { color:#65758d !important; }
.phone { color:#1b5fc9 !important; }
.pulse-ring { background:#eaf2ff !important; color:#1d5fd0 !important; box-shadow:inset 0 0 0 1px #d7e6ff !important; }
.pulse-ring::before { background:#8db7fa !important; opacity:.35 !important; }
.amount-card { background:#f4f8ff !important; border:1px solid #dce8fa !important; border-radius:16px !important; margin-bottom:22px !important; }
.amount-card p { color:#73839a !important; }
.amount { color:#185bc3 !important; font-size:34px !important; }
.btn { min-height:54px !important; display:flex !important; align-items:center !important; justify-content:center !important; border-radius:13px !important; background:#1d5fd0 !important; box-shadow:0 8px 18px rgba(29,95,208,.16) !important; }
.btn-outline { color:#31557f !important; background:#f6f9fe !important; border:1px solid #dce6f3 !important; box-shadow:none !important; }
.success .big-icon { color:#15966b !important; }
.error .big-icon { color:#dc4545 !important; }
#state-error .btn { background:#1d5fd0 !important; }
@media (max-width:380px) { .state-container { padding:24px 18px !important; } .amount { font-size:30px !important; } }
@media (prefers-reduced-motion:reduce) { *,*::before,*::after { animation-duration:.01ms !important; transition-duration:.01ms !important; } }

</style>
</head>
<body>

  <!-- STATE 1: WAITING FOR PIN / WEBHOOK -->
  <div class="state-container active" id="state-loading">
    <div class="pulse-ring">📲</div>
    <h1>Check Your Phone</h1>
    <p>We sent a PIN prompt to <span class="phone">${phone}</span>. Please enter your PIN to authorize.</p>
    <div class="amount-card">
      <p style="font-size: 12px; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px;">Amount</p>
      <div class="amount">UGX ${Number(amount).toLocaleString()}</div>
    </div>
    <p style="font-size: 13px; color: #64748b; margin-bottom: 20px;">Waiting for confirmation...</p>
    <button class="btn btn-outline" onclick="cancelPayment()">Cancel Payment</button>
  </div>

  <!-- STATE 2: SUCCESS -->
  <div class="state-container success" id="state-success">
    <div class="big-icon">✅</div>
    <h1>Payment Successful</h1>
    <p>Your payment of <strong>UGX ${Number(amount).toLocaleString()}</strong> has been received.</p>
    <p style="font-size: 13px;">Your device schedule has been updated.</p>
    <a href="/pay?imei=" class="btn" style="margin-top: 20px;" id="return-btn-success">Return to App</a>
  </div>

  <!-- STATE 3: ERROR / TIMEOUT -->
  <div class="state-container error" id="state-error">
    <div class="big-icon">❌</div>
    <h1>Payment Not Received</h1>
    <p>We could not confirm your payment. This usually means the PIN was cancelled or there were insufficient funds.</p>
    <a href="/pay?imei=" class="btn" style="margin-top: 20px; background: #ef4444;" id="return-btn-error">Try Again</a>
  </div>

<script>
const REF = ${JSON.stringify(ref)};
const IMEI = ${JSON.stringify(imei)};
const SESSION_TOKEN = ${JSON.stringify(sessionToken)};
let pollCount = 0;
let pollInterval;

// Link the return buttons to the correct IMEI
document.getElementById('return-btn-success').href = 'signaldpc://payment-return?status=completed';
document.getElementById('return-btn-error').href = '/pay?session=' + encodeURIComponent(SESSION_TOKEN);

function switchState(stateId) {
  document.querySelectorAll('.state-container').forEach(el => el.classList.remove('active'));
  document.getElementById(stateId).classList.add('active');
}

function checkStatus() {
  pollCount++;
  
  // A timeout is not proof of failure. Keep the payment pending until the
  // server receives an authoritative provider result.
  if (pollCount === 20) {
    const waiting = document.querySelector('#state-loading p:last-of-type');
    if (waiting) waiting.textContent = 'Still checking with the payment provider. Do not pay again yet.';
  }

  fetch('/public/payment-status/' + encodeURIComponent(REF) + '?session=' + encodeURIComponent(SESSION_TOKEN))
    .then(res => res.json())
    .then(data => {
      if (data.status === 'completed') {
        try { sessionStorage.removeItem('signal_payment_attempt_' + IMEI); } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ }
        clearInterval(pollInterval);
        switchState('state-success');
        try { if (window.SignalDpcPayment) window.SignalDpcPayment.onConfirmed(); } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ }
      } else if (data.status === 'failed') {
        try { sessionStorage.removeItem('signal_payment_attempt_' + IMEI); } catch (_) { /* Invalid stored JSON falls back to the safe empty configuration. */ }
        clearInterval(pollInterval);
        switchState('state-error');
      }
      // If 'pending', do nothing, just wait for the next poll
    })
    .catch(err => console.log('Polling error', err));
}

function cancelPayment() {
  clearInterval(pollInterval);
  window.location.href = '/pay?session=' + encodeURIComponent(SESSION_TOKEN);
}

// Start polling every 3 seconds
if (REF) {
  pollInterval = setInterval(checkStatus, 3000);
}
</script>
</body></html>`;
        return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
      }



      // Public: Get schedule for a specific device
      if (path === '/public/schedule' && request.method === 'GET') {
        const paymentSession = await getPaymentSession(env, url.searchParams.get('session') || '');
        if (!paymentSession) return json({ error: 'Valid payment session required' }, 401);
        const imei = paymentSession.device_imei;
        
        const device = await env.DB.prepare(
          `SELECT imei, customer_name, status FROM devices WHERE imei = ?`
        ).bind(imei).first();
        
        if (!device) return json({ error: 'Device not found' }, 404);

        const schedules = await env.DB.prepare(
          `SELECT id, installment_number, amount_due_ugx, amount_paid_ugx, due_date, status 
           FROM schedules WHERE device_imei = ? ORDER BY installment_number`
        ).bind(imei).all();

        return json({
          device: device,
          schedule: schedules.results || []
        });
      }

      // Public: Check payment status
      if (path.startsWith('/public/payment-status/') && request.method === 'GET') {
        const paymentSession = await getPaymentSession(env, url.searchParams.get('session') || '');
        if (!paymentSession) return json({ error: 'Valid payment session required' }, 401);
        const ref = path.split('/').pop();
        const txn = await env.DB.prepare(
          `SELECT status FROM transactions WHERE reference = ? AND device_imei = ?`
        ).bind(ref, paymentSession.device_imei).first();
        if (!txn) return json({ status: 'pending' });
        return json({ status: txn.status });
      }

      if (path.match(/^\/api\/devices\/[^/]+\/qr$/) && request.method === 'GET') {
        const orgId = requestAdmin?.org_id || 'org-signal-electronics';
        const imei = decodeURIComponent(path.split('/')[3]);
        const device = await env.DB.prepare(`SELECT imei, org_id, enrollment_status FROM devices WHERE imei = ? AND org_id = ?`).bind(imei, orgId).first();
        if (!device) return json({ error: 'Device not found' }, 404);
        if (String(device.enrollment_status || '').toLowerCase() === 'enrolled') return json({ error: 'Device is already enrolled. Do not regenerate its QR unless it has been factory-reset and re-enrollment is intended.' }, 409);
        const assignedPlan = await env.DB.prepare(`SELECT COUNT(*) AS total FROM schedules s JOIN payment_plans p ON p.id=s.plan_id AND p.org_id=s.org_id WHERE s.device_imei=? AND s.org_id=?`).bind(imei, orgId).first();
        if (!Number(assignedPlan?.total || 0)) return json({ error: 'An approved payment plan and instalment schedule must be assigned before DPC provisioning.' }, 409);
        const candidates = ['signal-dpc-v0.3.6.apk', 'signal-dpc-v0.3.5.apk', 'signal-dpc-v0.3.4.apk'];
        let apkKey = '', apk = null;
        for (const candidate of candidates) {
          const found = await env.APK_BUCKET.get(candidate);
          if (found) { apkKey = candidate; apk = found; break; }
        }
        if (!apk) return json({ error: 'DPC APK is not published yet. No enrollment credentials were changed.' }, 404);
        const apkUrl = 'https://device-finance-api.whiteghostpheonix.workers.dev/download/apk/' + apkKey;
        const enrollmentToken = makeSecret();
        const enrollmentHash = await sha256Hex(enrollmentToken);
        await env.DB.prepare(
          `UPDATE devices SET enrollment_token_hash = ?, enrollment_expires_at = datetime('now', '+30 minutes'),
           enrollment_status = 'pending', dpc_token_hash = NULL WHERE imei = ? AND org_id = ?`
        ).bind(enrollmentHash, imei, orgId).run();
        const checksum = await crypto.subtle.digest('SHA-256', await apk.arrayBuffer());
        const checksumB64 = btoa(String.fromCharCode(...new Uint8Array(checksum)));
        const payload = {
          'android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME': 'ug.co.signalelectronics.devicefinance/.SignalDeviceAdminReceiver',
          'android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION': apkUrl,
          'android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM': checksumB64,
          'android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED': true,
          'android.app.extra.PROVISIONING_SKIP_ENCRYPTION': false,
          'android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE': { imei, enrollment_token: enrollmentToken, server_url: url.origin },
        };
        return json({ imei, expires_in: 1800, payload, payload_json: JSON.stringify(payload) });
      }

      const adminPlansResponse = await handleAdminPlansRoute(request, env, json);
      if (adminPlansResponse) return adminPlansResponse;

      return json({ error: 'Not found', path }, 404);
    } catch (error) {
      const errorId = crypto.randomUUID();
      const msg = error?.message || error?.toString?.() || 'Unknown server error';
      console.error('Worker error:', { errorId, path, method: request.method, message: msg, stack: error?.stack });
      return json({ error: 'The request could not be completed', code: 'INTERNAL_ERROR', error_id: errorId }, 500);
    }
  },

  scheduled(_controller, env, ctx) {
    ctx.waitUntil((async () => {
      const result = await detectOverdue(env);
      await logAudit(env, 'system', 'cron', 'overdue_check', result);
      console.log('Cron overdue check:', JSON.stringify(result));
    })());
  },
};

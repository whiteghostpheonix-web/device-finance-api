const OTP_TTL_MINUTES = 10;
const SESSION_TTL_HOURS = 8;
const INITIAL_ADMIN_EMAIL = 'whiteghostpheonix@gmail.com';
const ALLOWED_ORIGINS = new Set([
  'https://signal-dashboard.whiteghostpheonix.workers.dev',
  'https://signal-admin.whiteghostpheonix.workers.dev',
  'http://localhost:5173',
  'http://localhost:3000',
]);

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map((value) => value.toString(16).padStart(2, '0')).join('');
}

async function sha256(value) {
  return bytesToHex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function randomOtp() {
  return String(new DataView(randomBytes(4).buffer).getUint32(0) % 1000000).padStart(6, '0');
}

function randomToken() {
  return [...randomBytes(32)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Derive the OTP HMAC from the Resend API key so no separate OTP pepper is needed.
// Rotating the Resend key invalidates any OTP challenge created with the prior key.
async function otpDigest(env, email, otp) {
  if (!env.RESEND_API_KEY) throw new Error('RESEND_API_KEY is not configured');
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(env.RESEND_API_KEY),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${email}:${otp}`));
  return bytesToHex(digest);
}

async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}

function response(data, status, requestOrigin) {
  const origin = ALLOWED_ORIGINS.has(requestOrigin)
    ? requestOrigin
    : 'https://signal-admin.whiteghostpheonix.workers.dev';
  return Response.json(data, {
    status,
    headers: {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
      'Cache-Control': 'no-store',
      'Vary': 'Origin',
    },
  });
}

export async function ensureAdminTables(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active', created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS tenant_branding (
    org_id TEXT PRIMARY KEY, brand_name TEXT NOT NULL, logo_url TEXT,
    primary_color TEXT NOT NULL DEFAULT '#2563eb', support_phone TEXT,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO organizations (id,name,slug,status)
    VALUES ('org-signal-electronics','Signal Electronics','signal-electronics','active')`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO tenant_branding (org_id,brand_name,primary_color)
    VALUES ('org-signal-electronics','Signal Electronics','#2563eb')`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admins (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    role TEXT NOT NULL DEFAULT 'SUB_ADMIN',
    org_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_otp_challenges (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_id) REFERENCES admins(id)
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT,
    FOREIGN KEY (admin_id) REFERENCES admins(id)
  )`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO admins (id, email, display_name, active, role, org_id)
    VALUES ('primary-admin', ?, 'Primary Admin', 1, 'SUPER_ADMIN', NULL)`).bind(INITIAL_ADMIN_EMAIL).run();
  await env.DB.prepare("UPDATE admins SET role = 'SUPER_ADMIN', org_id = NULL WHERE id = 'primary-admin'").run();
}

export async function getRequestAdmin(request, env) {
  const authorization = request.headers.get('Authorization') || '';
  if (!authorization.startsWith('Bearer ')) return null;
  const token = authorization.slice(7).trim();
  if (!/^[a-f0-9]{64}$/.test(token)) return null;
  return env.DB.prepare(`
    SELECT a.id, a.email, a.display_name, a.role, a.org_id,
      o.name AS organization_name, o.status AS organization_status
    FROM admin_sessions s JOIN admins a ON a.id = s.admin_id
    LEFT JOIN organizations o ON o.id = a.org_id
    WHERE s.token_hash = ? AND s.expires_at > datetime('now')
      AND s.revoked_at IS NULL AND a.active = 1
      AND (a.role = 'SUPER_ADMIN' OR (a.org_id IS NOT NULL AND o.status = 'active')) LIMIT 1
  `).bind(await sha256(token)).first();
}

export function isAdminProtectedPath(path, _method) {
  if (path === '/api/admin/push-token' || path === '/api/admin/notifications' || path === '/api/admin/payments' || path === '/api/admin/repayment-change-requests' || path.startsWith('/api/admin/repayment-change-requests/')) return true;
  if (path.startsWith('/api/dashboard/')) return true;
  if (path === '/api/plans' || path.startsWith('/api/plans/')) return true;
  if (path === '/api/resellers' || path.startsWith('/api/resellers/')) return true;
  if (path === '/api/payments' || path.startsWith('/api/payments/')) return true;
  if (path.startsWith('/api/commands/')) return true;
  if (path === '/api/devices' || path.startsWith('/api/devices/')) return true;
  if (path === '/api/customers' || path.startsWith('/api/customers/')) return true;
  if (path.startsWith('/api/reports/')) return true;
  if (path === '/api/assign-plan' || path === '/api/validate-nin') return true;
  return false;
}

async function sendOtp(env, email, otp) {
  if (!env.RESEND_API_KEY) throw new Error('RESEND_API_KEY is not configured');
  const result = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      // Match the sender used by the supplied working Resend example.
      from: 'Signal <onboarding@resend.dev>',
      to: email,
      subject: 'Your Signal admin sign-in code',
      html: `<h1 style="color:#2563eb">Signal Admin Login</h1><p>Your sign-in code is:</p><h2 style="font-family:monospace;font-size:36px;letter-spacing:8px">${otp}</h2><p>This code expires in ${OTP_TTL_MINUTES} minutes. If you did not request it, ignore this email.</p>`,
      text: `Your Signal admin sign-in code is ${otp}. It expires in ${OTP_TTL_MINUTES} minutes. If you did not request it, ignore this email.`,
    }),
  });
  if (!result.ok) {
    const providerBody = await result.text().catch(() => '');
    // Log provider diagnostics, never the API key or OTP.
    console.error('Resend rejected admin OTP email', JSON.stringify({ status: result.status, body: providerBody.slice(0, 1000) }));
    let providerDetail = '';
    try {
      const parsed = JSON.parse(providerBody);
      providerDetail = [parsed.name, parsed.message].filter(Boolean).join(': ').slice(0, 300);
    } catch (_) { /* Ignore provider error bodies that are not valid JSON. */ }
    throw new Error(`Resend rejected OTP email (HTTP ${result.status}${providerDetail ? `; ${providerDetail}` : ''})`);
  }
}

export async function handleAdminRoute(request, env) {
  const origin = request.headers.get('Origin') || '';
  const path = new URL(request.url).pathname;
  if (path === '/api/admin/request-otp' && request.method === 'POST') {
    const { email: rawEmail } = await readJson(request);
    const email = normalizeEmail(rawEmail);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return response({ error: 'Enter a valid admin email address' }, 400, origin);
    try {
      const admin = await env.DB.prepare('SELECT id FROM admins WHERE email = ? AND active = 1').bind(email).first();
      if (!admin) return response({ ok: true, message: 'If this address is authorized, a sign-in code will be sent.' }, 200, origin);
      const recent = await env.DB.prepare(`SELECT COUNT(*) AS count FROM admin_otp_challenges
        WHERE admin_id = ? AND created_at > datetime('now', '-15 minutes')`).bind(admin.id).first();
      if (Number(recent?.count || 0) >= 3) return response({ error: 'Too many codes requested. Wait 15 minutes and try again.' }, 429, origin);
      const otp = randomOtp();
      await env.DB.prepare(`INSERT INTO admin_otp_challenges (id, admin_id, otp_hash, expires_at)
        VALUES (?, ?, ?, datetime('now', '+${OTP_TTL_MINUTES} minutes'))`)
        .bind(crypto.randomUUID(), admin.id, await otpDigest(env, email, otp)).run();
      await sendOtp(env, email, otp);
      return response({ ok: true, message: 'If this address is authorized, a sign-in code will be sent.' }, 200, origin);
    } catch (error) {
      console.error('Admin OTP request failed:', error.message);
      try {
        await env.DB.prepare(`INSERT INTO admin_api_errors
          (id, route, method, error_code, message, admin_email)
          VALUES (?, ?, ?, ?, ?, ?)`)
          .bind(crypto.randomUUID(), path, request.method, 'OTP_DELIVERY_FAILED', String(error.message || 'OTP delivery failed').slice(0, 500), email)
          .run();
      } catch (logError) {
        console.error('Admin OTP diagnostic write failed:', logError?.message || logError);
      }
      return response({ error: 'Unable to send a sign-in code right now. Check server configuration.' }, 503, origin);
    }
  }
  if (path === '/api/admin/verify-otp' && request.method === 'POST') {
    const body = await readJson(request);
    const email = normalizeEmail(body.email);
    const otp = String(body.otp || '').trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(otp)) return response({ error: 'Invalid or expired code' }, 401, origin);
    const admin = await env.DB.prepare('SELECT id, email, display_name, role, org_id FROM admins WHERE email = ? AND active = 1').bind(email).first();
    if (!admin) return response({ error: 'Invalid or expired code' }, 401, origin);
    const challenge = await env.DB.prepare(`SELECT id, otp_hash, attempts FROM admin_otp_challenges
      WHERE admin_id = ? AND consumed_at IS NULL AND expires_at > datetime('now')
      ORDER BY created_at DESC LIMIT 1`).bind(admin.id).first();
    if (!challenge || Number(challenge.attempts) >= 5) return response({ error: 'Invalid or expired code' }, 401, origin);
    if (await otpDigest(env, email, otp) !== challenge.otp_hash) {
      await env.DB.prepare('UPDATE admin_otp_challenges SET attempts = attempts + 1 WHERE id = ?').bind(challenge.id).run();
      return response({ error: 'Invalid or expired code' }, 401, origin);
    }
    await env.DB.prepare("UPDATE admin_otp_challenges SET consumed_at = datetime('now') WHERE id = ?").bind(challenge.id).run();
    const token = randomToken();
    await env.DB.prepare(`INSERT INTO admin_sessions (token_hash, admin_id, expires_at)
      VALUES (?, ?, datetime('now', '+${SESSION_TTL_HOURS} hours'))`).bind(await sha256(token), admin.id).run();
    return response({ ok: true, token, admin }, 200, origin);
  }
  if (path === '/api/admin/me' && request.method === 'GET') {
    const admin = await getRequestAdmin(request, env);
    return admin ? response({ admin }, 200, origin) : response({ error: 'Unauthorized' }, 401, origin);
  }
  if (path === '/api/admin/logout' && request.method === 'POST') {
    const authorization = request.headers.get('Authorization') || '';
    const token = authorization.startsWith('Bearer ') ? authorization.slice(7).trim() : '';
    if (/^[a-f0-9]{64}$/.test(token)) await env.DB.prepare("UPDATE admin_sessions SET revoked_at = datetime('now') WHERE token_hash = ?").bind(await sha256(token)).run();
    return response({ ok: true }, 200, origin);
  }
  if (path === '/api/admin/organizations' && request.method === 'GET') {
    const actor = await getRequestAdmin(request, env);
    if (!actor || actor.role !== 'SUPER_ADMIN') return response({ error: 'Unauthorized' }, 401, origin);
    const result = await env.DB.prepare(`
      SELECT o.id,o.name,o.slug,o.status,o.created_at,
        (SELECT COUNT(*) FROM admins a WHERE a.org_id=o.id) AS admin_count,
        (SELECT COUNT(*) FROM devices d WHERE d.org_id=o.id) AS device_count
      FROM organizations o ORDER BY o.created_at
    `).all();
    return response({ organizations: result.results || [] }, 200, origin);
  }
  if (path === '/api/admin/organizations' && request.method === 'POST') {
    const actor = await getRequestAdmin(request, env);
    if (!actor || actor.role !== 'SUPER_ADMIN') return response({ error: 'Unauthorized' }, 401, origin);
    const body = await readJson(request);
    const name = String(body.name || '').trim().slice(0, 120);
    const slug = String(body.slug || '').trim().toLowerCase();
    if (!name || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) return response({ error: 'Enter an organization name and a valid lowercase slug' }, 400, origin);
    const id = 'org-' + slug;
    try {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO organizations(id,name,slug,status,created_by) VALUES(?,?,?,'active',?)").bind(id,name,slug,actor.email),
        env.DB.prepare("INSERT INTO tenant_branding(org_id,brand_name,primary_color) VALUES(?,?,'#2563eb')").bind(id,name),
      ]);
      return response({ ok: true, organization: { id, name, slug, status: 'active' } }, 201, origin);
    } catch (error) {
      console.error('Organization creation failed', error?.message);
      return response({ error: 'Organization slug already exists or the organization could not be created' }, 409, origin);
    }
  }
  if (path === '/api/admin/users' && request.method === 'GET') {
    const actor = await getRequestAdmin(request, env);
    if (!actor || !['SUPER_ADMIN', 'ADMIN'].includes(actor.role)) return response({ error: 'Unauthorized' }, 401, origin);
    const result = actor.role === 'SUPER_ADMIN'
      ? await env.DB.prepare('SELECT id,email,display_name,active,role,org_id,created_at FROM admins ORDER BY created_at').all()
      : await env.DB.prepare('SELECT id,email,display_name,active,role,org_id,created_at FROM admins WHERE org_id = ? ORDER BY created_at').bind(actor.org_id).all();
    return response({ users: result.results || [] }, 200, origin);
  }
  if (path === '/api/admin/users' && request.method === 'POST') {
    const actor = await getRequestAdmin(request, env);
    if (!actor || !['SUPER_ADMIN', 'ADMIN'].includes(actor.role)) return response({ error: 'Unauthorized' }, 401, origin);
    const body = await readJson(request);
    const email = normalizeEmail(body.email);
    const displayName = String(body.display_name || email.split('@')[0]).trim().slice(0, 100);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return response({ error: 'Enter a valid email address' }, 400, origin);
    // SUPER_ADMIN creates an organization ADMIN; an organization ADMIN creates only a SUB_ADMIN in its own tenant.
    let role = 'SUB_ADMIN';
    let orgId = actor.org_id;
    if (actor.role === 'SUPER_ADMIN') {
      orgId = String(body.org_id || '').trim();
      if (!orgId) return response({ error: 'Select an organization for this admin' }, 400, origin);
      const organization = await env.DB.prepare("SELECT id FROM organizations WHERE id = ? AND status = 'active'").bind(orgId).first();
      if (!organization) return response({ error: 'The selected organization is not active' }, 404, origin);
      role = 'ADMIN';
    } else if (actor.role !== 'ADMIN' || !actor.org_id) {
      return response({ error: 'Only an organization ADMIN can create sub-admins here' }, 403, origin);
    }
    const id = crypto.randomUUID();
    try {
      await env.DB.prepare("INSERT INTO admins (id,email,display_name,active,role,org_id) VALUES (?,?,?,?,?,?)").bind(id,email,displayName,1,role,orgId).run();
      return response({ ok: true, admin: { id,email,display_name:displayName,active:1,role,org_id:orgId } }, 201, origin);
    } catch {
      return response({ error: 'Admin already exists or could not be added' }, 409, origin);
    }
  }
  return null;
}

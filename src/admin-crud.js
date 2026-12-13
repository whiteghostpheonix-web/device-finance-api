import { getRequestAdmin } from './admin-auth.js';

const ORG_FALLBACK = 'org-signal-electronics';
const MEDIA_PREFIX = 'https://device-finance-api.whiteghostpheonix.workers.dev/media/';
const emailOf = value => String(value || '').trim().toLowerCase();
const textOf = (value, max = 500) => String(value ?? '').trim().slice(0, max);
const validEmail = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const validNin = value => /^(CM|CF)[A-Z0-9]{12}$/.test(String(value || '').trim().toUpperCase());
const jsonError = (json, message, status = 400) => json({ error: message }, status);

function dataUrlBytes(value) {
  if (typeof value !== 'string' || value.length > 8 * 1024 * 1024) throw new Error('Image is too large. Capture or select a smaller image.');
  const match = value.match(/^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/]+={0,2})$/i);
  if (!match) throw new Error('Image must be a JPEG, PNG or WebP data URL.');
  const binary = atob(match[2]);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return { bytes, type: match[1].toLowerCase().replace('jpg', 'jpeg') };
}

async function savePrivateImage(env, orgId, owner, field, value) {
  if (!value) return null;
  const { bytes, type } = dataUrlBytes(value);
  const ext = type.split('/')[1];
  const key = `kyc/${orgId}/${encodeURIComponent(owner)}/${field}-${crypto.randomUUID()}.${ext}`;
  await env.MEDIA_BUCKET.put(key, bytes, { httpMetadata: { contentType: type } });
  return key;
}

function mediaKey(value) {
  if (!value) return null;
  const text = String(value);
  return text.startsWith(MEDIA_PREFIX) ? text.slice(MEDIA_PREFIX.length) : text;
}

async function imageDataUrl(env, stored) {
  const key = mediaKey(stored);
  if (!key || !env.MEDIA_BUCKET) return null;
  const object = await env.MEDIA_BUCKET.get(key);
  if (!object) return null;
  const bytes = new Uint8Array(await object.arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return `data:${object.httpMetadata?.contentType || 'image/jpeg'};base64,${btoa(binary)}`;
}

async function hydrateMedia(env, row, fields) {
  if (!row) return row;
  const output = { ...row };
  await Promise.all(fields.map(async field => { output[field] = await imageDataUrl(env, row[field]); }));
  return output;
}

async function ensureKycAmendmentsTable(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS kyc_amendments (id TEXT PRIMARY KEY, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, org_id TEXT NOT NULL, reason TEXT NOT NULL, previous_json TEXT NOT NULL, amended_json TEXT NOT NULL, amended_by TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)').run();
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_kyc_amendments_entity ON kyc_amendments(entity_type,entity_id,created_at)').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS kyc_amendment_authorizations (id TEXT PRIMARY KEY,table_name TEXT NOT NULL,entity_id TEXT NOT NULL,org_id TEXT NOT NULL,expires_at TEXT NOT NULL,used_at TEXT)').run();
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_kyc_amendment_authorizations_lookup ON kyc_amendment_authorizations(table_name,entity_id,org_id,used_at,expires_at)').run();
}

async function scopedDevice(env, admin, imei) {
  return admin.role === 'SUPER_ADMIN'
    ? env.DB.prepare('SELECT imei, org_id, customer_name, customer_phone, enrollment_status FROM devices WHERE imei = ?').bind(imei).first()
    : env.DB.prepare('SELECT imei, org_id, customer_name, customer_phone, enrollment_status FROM devices WHERE imei = ? AND org_id = ?').bind(imei, admin.org_id).first();
}

function buildInstallments(plan) {
  const count = Math.max(1, Math.min(2000, Number(plan.installment_count || plan.period_count || 1)));
  const frequency = String(plan.frequency || plan.period_type || 'monthly').toLowerCase();
  const rows = [];
  if (Number(plan.has_deposit) === 1 && Number(plan.deposit_amount) > 0) {
    rows.push({ installment_number: 1, offset_days: Number(plan.deposit_due_days || 0), amount_ugx: Number(plan.deposit_amount), label: 'Deposit', month_index: null });
  }
  for (let i = 0; i < count; i++) {
    const monthly = frequency.includes('month');
    const weekly = frequency.includes('week');
    rows.push({
      installment_number: rows.length + 1,
      offset_days: monthly ? null : i * (weekly ? 7 : 1),
      amount_ugx: Number(plan.amount_per_period || Math.ceil(Number(plan.total_amount_ugx || 0) / count)),
      label: null,
      month_index: monthly ? i : null,
    });
  }
  return rows;
}

function dueDate(startDate, item) {
  const due = new Date(`${startDate}T00:00:00.000Z`);
  if (item.month_index !== undefined && item.month_index !== null) {
    const day = due.getUTCDate();
    due.setUTCDate(1);
    due.setUTCMonth(due.getUTCMonth() + Number(item.month_index));
    const lastDay = new Date(Date.UTC(due.getUTCFullYear(), due.getUTCMonth() + 1, 0)).getUTCDate();
    due.setUTCDate(Math.min(day, lastDay));
  } else due.setUTCDate(due.getUTCDate() + Number(item.offset_days || 0));
  return due.toISOString().slice(0, 10);
}

export async function handleAdminCrudRoute(request, env, json) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = request.method;
  const isRoute = path === '/api/customers' || path.startsWith('/api/customers/') ||
    path === '/api/resellers' || path.startsWith('/api/resellers/') ||
    path === '/api/validate-nin' || path === '/api/assign-plan' || path === '/api/payments' || path === '/api/kyc-amendments' || /^\/api\/plans\/\d+$/.test(path);
  if (!isRoute) return null;

  const admin = await getRequestAdmin(request, env);
  if (!admin || !['SUPER_ADMIN', 'ADMIN'].includes(admin.role)) return jsonError(json, 'Unauthorized', 401);
  if (admin.role === 'ADMIN' && !admin.org_id) return jsonError(json, 'Organization context required', 403);

  try {
    if (path === '/api/validate-nin' && method === 'POST') {
      const body = await request.json().catch(() => null);
      const nin = textOf(body?.nin, 32).toUpperCase();
      return json({ valid: validNin(nin), reason: validNin(nin) ? null : 'Invalid Uganda NIN format. Expected CM/CF + 12 characters', verification: 'format_only' });
    }

    if (path === '/api/kyc-amendments' && method === 'GET') {
      await ensureKycAmendmentsTable(env);
      const entityType=textOf(url.searchParams.get('entity_type'),32),entityId=textOf(url.searchParams.get('entity_id'),160);
      const rows=await env.DB.prepare('SELECT id,entity_type,entity_id,reason,previous_json,amended_json,amended_by,created_at FROM kyc_amendments WHERE (?=1 OR org_id=?) AND (?=\'\' OR entity_type=?) AND (?=\'\' OR entity_id=?) ORDER BY created_at DESC LIMIT 100').bind(admin.role==='SUPER_ADMIN'?1:0,admin.org_id,entityType,entityType,entityId,entityId).all();
      return json(rows.results || []);
    }

    const customerAmendmentMatch = path.match(/^\/api\/customers\/([^/]+)\/kyc-amendments$/);
    if (customerAmendmentMatch && method === 'POST') {
      if (admin.role !== 'SUPER_ADMIN') return jsonError(json, 'Only a super admin can authorize a locked customer KYC amendment', 403);
      const imei=decodeURIComponent(customerAmendmentMatch[1]),device=await scopedDevice(env,admin,decodeURIComponent(customerAmendmentMatch[1]));
      if(!device)return jsonError(json,'Device not found in your organization',404);
      const current=await env.DB.prepare('SELECT * FROM customers WHERE imei=? AND org_id=? ORDER BY id DESC LIMIT 1').bind(imei,device.org_id).first();
      if(!current)return jsonError(json,'Customer KYC record not found',404);
      const b=await request.json().catch(()=>null),reason=textOf(b?.reason,1000);
      if(!b||reason.length<10)return jsonError(json,'A valid correction reason (at least 10 characters) is required');
      const nin=textOf(b.nin??current.nin,32).toUpperCase()||null;
      if(nin&&!validNin(nin))return jsonError(json,'Enter a valid Uganda NIN');
      const income=b.monthly_income===undefined?current.monthly_income:(b.monthly_income===null||b.monthly_income===''?null:Number(b.monthly_income));
      if(income!==null&&(!Number.isFinite(income)||income<0))return jsonError(json,'Monthly income must be a valid non-negative number');
      const media={
        photo_url:b.photo_base64?await savePrivateImage(env,device.org_id,imei,'customer-photo-amendment',b.photo_base64):current.photo_url,
        photo_with_reseller_url:b.photo_with_reseller_base64?await savePrivateImage(env,device.org_id,imei,'customer-retailer-photo-amendment',b.photo_with_reseller_base64):current.photo_with_reseller_url,
        device_photo_url:b.device_photo_base64?await savePrivateImage(env,device.org_id,imei,'device-photo-amendment',b.device_photo_base64):current.device_photo_url,
        id_front_url:b.id_front_base64?await savePrivateImage(env,device.org_id,imei,'customer-id-front-amendment',b.id_front_base64):current.id_front_url,
        id_back_url:b.id_back_base64?await savePrivateImage(env,device.org_id,imei,'customer-id-back-amendment',b.id_back_base64):current.id_back_url,
      };
      const amended={full_name:textOf(b.full_name??current.full_name,160),phone:textOf(b.phone??current.phone,40)||null,nin,dob:textOf(b.dob??current.dob,20)||null,address:textOf(b.address??current.address,1000)||null,occupation:textOf(b.occupation??current.occupation,120)||null,monthly_income:income,...media};
      if(!amended.full_name)return jsonError(json,'Customer full name is required');
      const keys=['full_name','phone','nin','dob','address','occupation','monthly_income','photo_url','photo_with_reseller_url','device_photo_url','id_front_url','id_back_url'];
      const previous=Object.fromEntries(keys.map(k=>[k,current[k]??null])),id=crypto.randomUUID(),customerAuthId=crypto.randomUUID(),deviceAuthId=crypto.randomUUID();
      await ensureKycAmendmentsTable(env);
      await env.DB.batch([
        env.DB.prepare('INSERT INTO kyc_amendments(id,entity_type,entity_id,org_id,reason,previous_json,amended_json,amended_by) VALUES(?,?,?,?,?,?,?,?)').bind(id,'customer',imei,device.org_id,reason,JSON.stringify(previous),JSON.stringify(amended),admin.email),
        env.DB.prepare("INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) VALUES(?,'customers',?,?,datetime('now','+5 minutes'))").bind(customerAuthId,imei,device.org_id),
        env.DB.prepare("INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) VALUES(?,'devices',?,?,datetime('now','+5 minutes'))").bind(deviceAuthId,imei,device.org_id),
        env.DB.prepare("UPDATE customers SET full_name=?,phone=?,nin=?,dob=?,address=?,occupation=?,monthly_income=?,photo_url=?,photo_with_reseller_url=?,device_photo_url=?,id_front_url=?,id_back_url=?,nin_verified=0,kyc_status='amended_pending_review',updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?").bind(amended.full_name,amended.phone,amended.nin,amended.dob,amended.address,amended.occupation,amended.monthly_income,amended.photo_url,amended.photo_with_reseller_url,amended.device_photo_url,amended.id_front_url,amended.id_back_url,current.id,device.org_id),
        env.DB.prepare('UPDATE devices SET customer_name=?,customer_phone=?,nin=? WHERE imei=? AND org_id=?').bind(amended.full_name,amended.phone,amended.nin,imei,device.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('customer',?,'customer_kyc_amended',?,?)").bind(imei,JSON.stringify({amendment_id:id,reason,amended_by:admin.email}),device.org_id),
      ]);
      return json({success:true,amendment_id:id,kyc_status:'amended_pending_review'});
    }

    const guarantorAmendmentMatch = path.match(/^\/api\/customers\/([^/]+)\/guarantors\/(\d+)\/kyc-amendments$/);
    if (guarantorAmendmentMatch && method === 'POST') {
      if(admin.role!=='SUPER_ADMIN')return jsonError(json,'Only a super admin can authorize a locked guarantor KYC amendment',403);
      const imei=decodeURIComponent(guarantorAmendmentMatch[1]),guarantorId=Number(guarantorAmendmentMatch[2]);
      const device=await scopedDevice(env,admin,imei);
      if(!device||device.enrollment_status!=='enrolled')return jsonError(json,'A provisioned device is required for an exceptional guarantor KYC amendment',409);
      const current=await env.DB.prepare('SELECT * FROM guarantors WHERE id=? AND customer_imei=? AND org_id=?').bind(guarantorId,imei,device.org_id).first();
      if(!current)return jsonError(json,'Guarantor record not found',404);
      const b=await request.json().catch(()=>null),reason=textOf(b?.reason,1000);
      if(!b||reason.length<10)return jsonError(json,'A valid correction reason (at least 10 characters) is required');
      const amended={
        full_name:textOf(b.full_name??current.full_name,160),
        phone:textOf(b.phone??current.phone,40),
        relationship:textOf(b.relationship??current.relationship,100),
        address:textOf(b.address??current.address,1000)||null,
        occupation:textOf(b.occupation??current.occupation,120)||null,
        photo_url:b.photo_base64?await savePrivateImage(env,device.org_id,imei,'guarantor-photo-amendment',b.photo_base64):current.photo_url,
        id_front_url:b.id_front_base64?await savePrivateImage(env,device.org_id,imei,'guarantor-id-front-amendment',b.id_front_base64):current.id_front_url,
      };
      if(!amended.full_name||!amended.phone||!amended.relationship)return jsonError(json,'Guarantor name, contact and relationship are required');
      const previous={full_name:current.full_name,phone:current.phone,relationship:current.relationship,address:current.address,occupation:current.occupation,photo_url:current.photo_url,id_front_url:current.id_front_url};
      const amendmentId=crypto.randomUUID(),guarantorAuthId=crypto.randomUUID(),deviceAuthId=crypto.randomUUID();
      await ensureKycAmendmentsTable(env);
      if(![1,2].includes(Number(current.slot)))return jsonError(json,'Invalid guarantor slot',409);
      const deviceColumn=Number(current.slot)===1?'guarantor1':'guarantor2';
      await env.DB.batch([
        env.DB.prepare('INSERT INTO kyc_amendments(id,entity_type,entity_id,org_id,reason,previous_json,amended_json,amended_by) VALUES(?,?,?,?,?,?,?,?)').bind(amendmentId,'guarantor',String(guarantorId),device.org_id,reason,JSON.stringify(previous),JSON.stringify(amended),admin.email),
        env.DB.prepare("INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) VALUES(?,'guarantors',?,?,datetime('now','+5 minutes'))").bind(guarantorAuthId,String(guarantorId),device.org_id),
        env.DB.prepare("INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) VALUES(?,'devices',?,?,datetime('now','+5 minutes'))").bind(deviceAuthId,imei,device.org_id),
        env.DB.prepare('UPDATE guarantors SET full_name=?,phone=?,relationship=?,address=?,occupation=?,photo_url=?,id_front_url=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?').bind(amended.full_name,amended.phone,amended.relationship,amended.address,amended.occupation,amended.photo_url,amended.id_front_url,guarantorId,device.org_id),
        env.DB.prepare('UPDATE devices SET '+deviceColumn+'_name=?,'+deviceColumn+'_phone=? WHERE imei=? AND org_id=?').bind(amended.full_name,amended.phone,imei,device.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('guarantor',?,'guarantor_kyc_amended',?,?)").bind(String(guarantorId),JSON.stringify({amendment_id:amendmentId,reason,amended_by:admin.email,device_imei:imei}),device.org_id),
      ]);
      return json({success:true,amendment_id:amendmentId,kyc_status:'amended_pending_review'});
    }

    const verifyCustomerKycMatch = path.match(/^\/api\/customers\/([^/]+)\/verify-kyc$/);
    if (verifyCustomerKycMatch && method === 'POST') {
      const imei=decodeURIComponent(verifyCustomerKycMatch[1]),device=await scopedDevice(env,admin,imei);
      if(!device)return jsonError(json,'Device not found in your organization',404);
      const customer=await env.DB.prepare('SELECT * FROM customers WHERE imei=? AND org_id=? ORDER BY id DESC LIMIT 1').bind(imei,device.org_id).first();
      if(!customer)return jsonError(json,'Customer KYC record not found',404);
      if(!validNin(customer.nin)||!customer.full_name||!customer.id_front_url||!customer.id_back_url)return jsonError(json,'Customer KYC requires a valid Uganda NIN and both saved ID images before verification',409);
      await env.DB.batch([
        env.DB.prepare("UPDATE customers SET nin_verified=1,kyc_status='verified',updated_at=CURRENT_TIMESTAMP WHERE imei=? AND org_id=?").bind(imei,device.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('customer',?,'customer_kyc_verified',?,?)").bind(imei,JSON.stringify({verified_by:admin.email}),device.org_id),
      ]);
      return json({success:true,kyc_verified:true,kyc_locked:device.enrollment_status==='enrolled'});
    }

    const customerMatch = path.match(/^\/api\/customers\/([^/]+)$/);
    if (customerMatch && method === 'GET') {
      const imei = decodeURIComponent(customerMatch[1]);
      const device = await scopedDevice(env, admin, imei);
      if (!device) return jsonError(json, 'Device not found', 404);
      const customer = await env.DB.prepare('SELECT * FROM customers WHERE imei = ? AND org_id = ? ORDER BY id DESC LIMIT 1').bind(imei, device.org_id).first();
      const guarantors = await env.DB.prepare('SELECT id,customer_imei,slot,full_name,phone,relationship,address,occupation,photo_url,id_front_url,org_id,created_at,updated_at FROM guarantors WHERE customer_imei = ? AND org_id = ? ORDER BY slot').bind(imei, device.org_id).all();
      const hydratedCustomer = await hydrateMedia(env, customer, ['photo_url','photo_with_reseller_url','device_photo_url','id_front_url','id_back_url']);
      const hydratedGuarantors = await Promise.all((guarantors.results || []).map(row => hydrateMedia(env, row, ['photo_url','id_front_url'])));
      return json({ customer: hydratedCustomer, guarantors: hydratedGuarantors });
    }

    if (path === '/api/customers' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== 'object') return jsonError(json, 'A valid JSON request body is required');
      const imei = textOf(body.imei, 32);
      const fullName = textOf(body.full_name, 160);
      if (!imei || !fullName) return jsonError(json, 'Device IMEI and customer full name are required');
      const device = await scopedDevice(env, admin, imei);
      if (!device) return jsonError(json, 'Device not found in your organization', 404);
      if (device.enrollment_status === 'enrolled') return jsonError(json, 'Customer KYC is locked after successful DPC provisioning. Use the audited amendment process for any correction.', 409);
      const orgId = device.org_id || (admin.org_id || ORG_FALLBACK);
      const existing = await env.DB.prepare('SELECT * FROM customers WHERE imei = ? AND org_id = ? ORDER BY id DESC LIMIT 1').bind(imei, orgId).first();
      const income = body.monthly_income === null || body.monthly_income === '' || body.monthly_income === undefined ? null : Number(body.monthly_income);
      if (income !== null && (!Number.isFinite(income) || income < 0)) return jsonError(json, 'Monthly income must be a valid non-negative number');
      const media = {};
      for (const [input, column] of Object.entries({ photo_base64:'photo_url', photo_with_reseller_base64:'photo_with_reseller_url', device_photo_base64:'device_photo_url', id_front_base64:'id_front_url', id_back_base64:'id_back_url' })) {
        media[column] = body[input] ? await savePrivateImage(env, orgId, imei, column, body[input]) : existing?.[column] || null;
      }
      const nin = textOf(body.nin, 32).toUpperCase();
      const values = [fullName, textOf(body.phone, 40) || null, nin || null, textOf(body.dob, 20) || null, textOf(body.address, 1000) || null,
        media.photo_url, media.photo_with_reseller_url, media.device_photo_url, media.id_front_url, media.id_back_url,
        textOf(body.occupation, 120) || null, income,
        0, 'submitted', imei, orgId];
      if (existing) {
        await env.DB.prepare(`UPDATE customers SET full_name=?,phone=?,nin=?,dob=?,address=?,photo_url=?,photo_with_reseller_url=?,device_photo_url=?,id_front_url=?,id_back_url=?,occupation=?,monthly_income=?,nin_verified=?,kyc_status=?,updated_at=CURRENT_TIMESTAMP WHERE imei=? AND org_id=?`).bind(...values).run();
      } else {
        await env.DB.prepare(`INSERT INTO customers(full_name,phone,nin,dob,address,photo_url,photo_with_reseller_url,device_photo_url,id_front_url,id_back_url,occupation,monthly_income,nin_verified,kyc_status,imei,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(...values).run();
      }
      await env.DB.prepare('UPDATE devices SET customer_name=?,customer_phone=?,nin=? WHERE imei=? AND org_id=?').bind(fullName, values[1], nin || null, imei, orgId).run();
      return json({ success: true, imei, kyc_status: 'submitted' });
    }

    const guarantorAmendmentMatch = path.match(/^\/api\/customers\/([^/]+)\/guarantors\/([12])\/kyc-amendments$/);
    if (guarantorAmendmentMatch && method === 'POST') {
      if(admin.role!=='SUPER_ADMIN')return jsonError(json,'Only a super admin can authorize a locked guarantor KYC amendment',403);
      const imei=decodeURIComponent(guarantorAmendmentMatch[1]),slot=Number(guarantorAmendmentMatch[2]),device=await scopedDevice(env,admin,decodeURIComponent(guarantorAmendmentMatch[1]));
      if(!device)return jsonError(json,'Device not found in your organization',404);
      const current=await env.DB.prepare('SELECT * FROM guarantors WHERE customer_imei=? AND slot=? AND org_id=? ORDER BY id DESC LIMIT 1').bind(imei,slot,device.org_id).first();
      if(!current)return jsonError(json,'Guarantor record not found',404);
      const b=await request.json().catch(()=>null),reason=textOf(b?.reason,1000);
      if(!b||reason.length<10)return jsonError(json,'A valid correction reason (at least 10 characters) is required');
      const amended={full_name:textOf(b.full_name??current.full_name,160)||null,phone:textOf(b.phone??current.phone,40)||null,relationship:textOf(b.relationship??current.relationship,100)||null};
      if(!amended.full_name||!amended.phone)return jsonError(json,'Guarantor name and phone are required');
      const previous={full_name:current.full_name,phone:current.phone,relationship:current.relationship},id=crypto.randomUUID(),entityId=imei+':'+slot;
      await ensureKycAmendmentsTable(env);
      await env.DB.batch([
        env.DB.prepare('INSERT INTO kyc_amendments(id,entity_type,entity_id,org_id,reason,previous_json,amended_json,amended_by) VALUES(?,?,?,?,?,?,?,?)').bind(id,'guarantor',entityId,device.org_id,reason,JSON.stringify(previous),JSON.stringify(amended),admin.email),
        env.DB.prepare('UPDATE guarantors SET full_name=?,phone=?,relationship=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?').bind(amended.full_name,amended.phone,amended.relationship,current.id,device.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('guarantor',?,'guarantor_kyc_amended',?,?)").bind(entityId,JSON.stringify({amendment_id:id,reason,amended_by:admin.email}),device.org_id),
      ]);
      return json({success:true,amendment_id:id});
    }

    const guarantorMatch = path.match(/^\/api\/customers\/([^/]+)\/guarantors$/);
    if (guarantorMatch && method === 'POST') {
      const imei = decodeURIComponent(guarantorMatch[1]);
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== 'object') return jsonError(json, 'A valid JSON request body is required');
      const slot = Number(body.slot);
      if (![1, 2].includes(slot)) return jsonError(json, 'Guarantor slot must be 1 or 2');
      const device = await scopedDevice(env, admin, imei);
      if (!device) return jsonError(json, 'Device not found in your organization', 404);
      if (device.enrollment_status === 'enrolled') return jsonError(json, 'Customer KYC is locked after successful DPC provisioning. Use the audited amendment process for any correction.', 409);
      const orgId = device.org_id || (admin.org_id || ORG_FALLBACK);
      const fullName = textOf(body.full_name, 160), phone = textOf(body.phone, 40), relationship=textOf(body.relationship,100);
      if (!fullName || !phone || !relationship) return jsonError(json, 'Enter guarantor name, phone and relationship');
      const existing = await env.DB.prepare('SELECT id,photo_url,id_front_url FROM guarantors WHERE customer_imei=? AND slot=? AND org_id=? ORDER BY id DESC LIMIT 1').bind(imei, slot, orgId).first();
      const photo = body.photo_base64 ? await savePrivateImage(env, orgId, `${imei}-guarantor-${slot}`, 'photo', body.photo_base64) : existing?.photo_url || null;
      const idFront = body.id_front_base64 ? await savePrivateImage(env, orgId, `${imei}-guarantor-${slot}`, 'id-front', body.id_front_base64) : existing?.id_front_url || null;
      if (existing) {
        await env.DB.prepare(`UPDATE guarantors SET full_name=?,phone=?,relationship=?,address=?,occupation=?,photo_url=?,id_front_url=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND org_id=?`).bind(fullName, phone, relationship, textOf(body.address, 1000) || null, textOf(body.occupation, 120) || null, photo, idFront, existing.id, orgId).run();
      } else {
        await env.DB.prepare(`INSERT INTO guarantors(customer_imei,slot,full_name,phone,relationship,address,occupation,photo_url,id_front_url,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)`).bind(imei, slot, fullName, phone, relationship, textOf(body.address, 1000) || null, textOf(body.occupation, 120) || null, photo, idFront, orgId).run();
      }
      await env.DB.prepare(`UPDATE devices SET guarantor${slot}_name=?,guarantor${slot}_phone=? WHERE imei=? AND org_id=?`).bind(fullName, phone, imei, orgId).run();
      return json({ success: true, slot });
    }

    const verifyRetailerKycMatch = path.match(/^\/api\/resellers\/([^/]+)\/verify-kyc$/);
    if (verifyRetailerKycMatch && method === 'POST') {
      const email = emailOf(decodeURIComponent(verifyRetailerKycMatch[1]));
      const row = admin.role === 'SUPER_ADMIN'
        ? await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=?').bind(email).first()
        : await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=? AND org_id=?').bind(email, admin.org_id).first();
      if (!row) return jsonError(json, 'Retailer not found', 404);
      if (Number(row.nin_verified) === 1) return json({ success: true, kyc_locked: true, already_locked: true });
      if (!validNin(row.nin) || !row.id_front_url || !row.id_back_url) {
        return jsonError(json, 'Retailer KYC requires a valid NIN and both saved ID images before it can be locked', 409);
      }
      await env.DB.batch([
        env.DB.prepare('UPDATE resellers SET nin_verified=1, updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=? AND nin_verified=0').bind(email, row.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('retailer',?,'retailer_kyc_locked',?,?)").bind(email, JSON.stringify({ locked_by: admin.email, reason: 'onboarding_verified' }), row.org_id),
      ]);
      return json({ success: true, kyc_locked: true });
    }

    const retailerAmendmentMatch = path.match(/^\/api\/resellers\/([^/]+)\/kyc-amendments$/);
    if (retailerAmendmentMatch && method === 'POST') {
      if(admin.role!=='SUPER_ADMIN')return jsonError(json,'Only a super admin can authorize a locked retailer KYC amendment',403);
      const email=emailOf(decodeURIComponent(retailerAmendmentMatch[1])),current=await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=?').bind(email).first();
      if(!current||(admin.org_id&&current.org_id!==admin.org_id))return jsonError(json,'Retailer not found',404);
      const b=await request.json().catch(()=>null),reason=textOf(b?.reason,1000);
      if(!b||reason.length<10)return jsonError(json,'A valid correction reason (at least 10 characters) is required');
      const nin=textOf(b.nin??current.nin,32).toUpperCase();
      if(nin&&!validNin(nin))return jsonError(json,'Enter a valid Uganda NIN');
      const media={
        id_front_url:b.id_front_base64?await savePrivateImage(env,current.org_id,email,'retailer-id-front-amendment',b.id_front_base64):current.id_front_url,
        id_back_url:b.id_back_base64?await savePrivateImage(env,current.org_id,email,'retailer-id-back-amendment',b.id_back_base64):current.id_back_url,
      };
      const amended={name:textOf(b.name??current.name,160),phone:textOf(b.phone??current.phone,40),address:textOf(b.address??current.address,1000),nin,occupation:textOf(b.occupation??current.occupation,120),...media};
      if(!amended.name)return jsonError(json,'Retailer name is required');
      const keys=['name','phone','address','nin','occupation','id_front_url','id_back_url','nin_verified'],previous=Object.fromEntries(keys.map(k=>[k,current[k]??null])),id=crypto.randomUUID(),authId=crypto.randomUUID();
      await ensureKycAmendmentsTable(env);
      await env.DB.batch([
        env.DB.prepare('INSERT INTO kyc_amendments(id,entity_type,entity_id,org_id,reason,previous_json,amended_json,amended_by) VALUES(?,?,?,?,?,?,?,?)').bind(id,'retailer',email,current.org_id,reason,JSON.stringify(previous),JSON.stringify(amended),admin.email),
        env.DB.prepare("INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) VALUES(?,'resellers',?,?,datetime('now','+5 minutes'))").bind(authId,email,current.org_id),
        env.DB.prepare('UPDATE resellers SET name=?,phone=?,address=?,nin=?,occupation=?,id_front_url=?,id_back_url=?,nin_verified=0,updated_at=CURRENT_TIMESTAMP WHERE lower(email)=? AND org_id=?').bind(amended.name,amended.phone,amended.address,amended.nin,amended.occupation,amended.id_front_url,amended.id_back_url,email,current.org_id),
        env.DB.prepare("INSERT INTO audit_log(entity,entity_id,action,details,org_id) VALUES('retailer',?,'retailer_kyc_amended',?,?)").bind(email,JSON.stringify({amendment_id:id,reason,amended_by:admin.email}),current.org_id),
      ]);
      return json({success:true,amendment_id:id,kyc_locked:false,requires_reverification:true});
    }

    const resellerMatch = path.match(/^\/api\/resellers\/([^/]+)$/);
    if (resellerMatch && method === 'GET') {
      const email = emailOf(decodeURIComponent(resellerMatch[1]));
      const row = admin.role === 'SUPER_ADMIN'
        ? await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=?').bind(email).first()
        : await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=? AND org_id=?').bind(email, admin.org_id).first();
      if (!row) return jsonError(json, 'Retailer not found', 404);
      return json(await hydrateMedia(env, row, ['photo_url','id_front_url','id_back_url']));
    }

    if (path === '/api/resellers' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== 'object') return jsonError(json, 'A valid JSON request body is required');
      const email = emailOf(body.email);
      if (!validEmail(email)) return jsonError(json, 'Enter a valid retailer email address');
      const orgId = admin.role === 'SUPER_ADMIN' ? textOf(body.org_id, 128) || ORG_FALLBACK : admin.org_id;
      const org = await env.DB.prepare("SELECT id FROM organizations WHERE id=? AND status='active'").bind(orgId).first();
      if (!org) return jsonError(json, 'Organization not found or inactive', 404);
      const existing = await env.DB.prepare('SELECT * FROM resellers WHERE lower(email)=? AND org_id=?').bind(email, orgId).first();
      const kycLocked = Number(existing?.nin_verified) === 1;
      if (kycLocked) {
        const changed = (body.name !== undefined && textOf(body.name,160) !== String(existing.name || '')) ||
          (body.phone !== undefined && textOf(body.phone,40) !== String(existing.phone || '')) ||
          (body.region !== undefined && textOf(body.region,120) !== String(existing.region || '')) ||
          (body.nin !== undefined && textOf(body.nin,32).toUpperCase() !== String(existing.nin || '')) ||
          (body.address !== undefined && textOf(body.address,1000) !== String(existing.address || '')) ||
          (body.occupation !== undefined && textOf(body.occupation,120) !== String(existing.occupation || ''));
        if (changed) return jsonError(json, 'Retailer KYC is locked after onboarding verification. Use the audited amendment process for any correction.', 409);
      }
      const media = {};
      for (const [input, column] of Object.entries({photo_base64:'photo_url',id_front_base64:'id_front_url',id_back_base64:'id_back_url'})) {
        if (kycLocked && column !== 'photo_url') { media[column] = existing?.[column] || null; continue; }
        media[column] = body[input] ? await savePrivateImage(env, orgId, email, column, body[input]) : existing?.[column] || null;
      }
      const values = [kycLocked ? existing.name : textOf(body.name,160),kycLocked ? existing.phone : textOf(body.phone,40),kycLocked ? existing.region : textOf(body.region,120),media.photo_url,kycLocked ? existing.address : textOf(body.address,1000),kycLocked ? existing.nin : textOf(body.nin,32).toUpperCase(),media.id_front_url,media.id_back_url,kycLocked ? existing.occupation : textOf(body.occupation,120),kycLocked ? 1 : 0,email,orgId];
      if (existing) {
        if (kycLocked) {
          await env.DB.prepare('UPDATE resellers SET photo_url=?,updated_at=CURRENT_TIMESTAMP WHERE email=? AND org_id=?').bind(media.photo_url,email,orgId).run();
        } else {
          await env.DB.prepare(`UPDATE resellers SET name=?,phone=?,region=?,photo_url=?,address=?,nin=?,id_front_url=?,id_back_url=?,occupation=?,nin_verified=?,updated_at=CURRENT_TIMESTAMP WHERE email=? AND org_id=?`).bind(...values).run();
        }
      } else {
        await env.DB.prepare(`INSERT INTO resellers(name,phone,region,photo_url,address,nin,id_front_url,id_back_url,occupation,nin_verified,email,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).bind(...values).run();
      }
      return json({ success: true, email });
    }

    const planMatch = path.match(/^\/api\/plans\/(\d+)$/);
    if (planMatch && method === 'GET') {
      const id = Number(planMatch[1]);
      const plan = admin.role === 'SUPER_ADMIN'
        ? await env.DB.prepare('SELECT * FROM payment_plans WHERE id=?').bind(id).first()
        : await env.DB.prepare('SELECT * FROM payment_plans WHERE id=? AND org_id=?').bind(id,admin.org_id).first();
      if (!plan) return jsonError(json, 'Payment plan not found', 404);
      const explicit = await env.DB.prepare('SELECT installment_number,offset_days,amount_ugx,label FROM plan_installments WHERE plan_id=? AND org_id=? ORDER BY installment_number').bind(id,plan.org_id).all();
      const installments = explicit.results?.length ? explicit.results : buildInstallments(plan);
      return json({ ...plan, installments });
    }

    if (path === '/api/payments' && method === 'POST') {
      // Admin payment action creates a short-lived checkout session only.
      // The actual collection and ledger update remain exclusively in the ROHOPay flow.
      const body = await request.json().catch(() => null);
      const scheduleId = Number(body?.schedule_id);
      if (!Number.isSafeInteger(scheduleId) || scheduleId < 1) return jsonError(json, 'A valid installment is required');
      const schedule = admin.role === 'SUPER_ADMIN'
        ? await env.DB.prepare(`SELECT s.id,s.device_imei,s.org_id,s.status,s.amount_due_ugx,s.amount_paid_ugx,d.customer_phone FROM schedules s JOIN devices d ON d.imei=s.device_imei AND d.org_id=s.org_id WHERE s.id=?`).bind(scheduleId).first()
        : await env.DB.prepare(`SELECT s.id,s.device_imei,s.org_id,s.status,s.amount_due_ugx,s.amount_paid_ugx,d.customer_phone FROM schedules s JOIN devices d ON d.imei=s.device_imei AND d.org_id=s.org_id WHERE s.id=? AND s.org_id=?`).bind(scheduleId,admin.org_id).first();
      if (!schedule) return jsonError(json, 'Installment not found in your organization', 404);
      if (schedule.status === 'paid') return jsonError(json, 'This installment is already paid', 409);
      const remaining = Math.round(Number(schedule.amount_due_ugx) - Number(schedule.amount_paid_ugx || 0));
      if (!Number.isSafeInteger(remaining) || remaining < 500) return jsonError(json, 'The remaining amount is below the ROHOPay minimum or is invalid', 400);
      const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
      const token = [...tokenBytes].map(byte => byte.toString(16).padStart(2,'0')).join('');
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
      const tokenHash = [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2,'0')).join('');
      await env.DB.prepare(`INSERT INTO dpc_sessions(token_hash,device_imei,expires_at) VALUES(?,?,datetime('now','+15 minutes'))`).bind(tokenHash,schedule.device_imei).run();
      return json({ success:true, payment_url:`https://device-finance-api.whiteghostpheonix.workers.dev/pay?session=${token}`, expires_in:900, amount_ugx:remaining, provider:'ROHOPay' },201);
    }

    if (path === '/api/assign-plan' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== 'object') return jsonError(json, 'A valid JSON request body is required');
      const imei = textOf(body.imei,32), planId = Number(body.plan_id), startDate = textOf(body.start_date,10);
      if (!imei || !Number.isInteger(planId) || planId < 1) return jsonError(json, 'Device IMEI and a valid payment plan are required');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate) || Number.isNaN(Date.parse(`${startDate}T00:00:00Z`)) || new Date(`${startDate}T00:00:00.000Z`).toISOString().slice(0,10)!==startDate) return jsonError(json, 'Enter a valid plan start date');
      const device = await scopedDevice(env,admin,imei);
      if (!device) return jsonError(json, 'Device not found in your organization',404);
      const plan = await env.DB.prepare('SELECT * FROM payment_plans WHERE id=? AND org_id=?').bind(planId,device.org_id).first();
      if (!plan) return jsonError(json, 'Payment plan not found in the device organization',404);
      const anySchedule = await env.DB.prepare('SELECT COUNT(*) AS count FROM schedules WHERE device_imei=? AND org_id=?').bind(imei,device.org_id).first();
      if (Number(anySchedule?.count||0)>0) return jsonError(json, 'The original plan is locked once assigned. Use the customer repayment-change request workflow to revise only future installments.',409);
      const existing = await env.DB.prepare("SELECT COUNT(*) AS count FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue')").bind(imei,device.org_id).first();
      if (Number(existing?.count||0)>0) return jsonError(json, 'This device already has unpaid installments. Resolve or review the existing schedule before assigning another plan.',409);
      const explicit = await env.DB.prepare('SELECT installment_number,offset_days,amount_ugx,label FROM plan_installments WHERE plan_id=? AND org_id=? ORDER BY installment_number').bind(planId,device.org_id).all();
      const rows = explicit.results?.length ? explicit.results : buildInstallments(plan);
      const statements = rows.map((item,index)=>env.DB.prepare("INSERT INTO schedules(device_imei,org_id,plan_id,installment_number,due_date,amount_due_ugx,status) VALUES(?,?,?,?,?,?,'pending')").bind(imei,device.org_id,planId,Number(item.installment_number||index+1),dueDate(startDate,item),Number(item.amount_ugx)));
      for(let i=0;i<statements.length;i+=20) await env.DB.batch(statements.slice(i,i+20));
      return json({ success:true, imei, plan_id:planId, installments_created:statements.length },201);
    }

    return null;
  } catch (error) {
    const status = Number.isInteger(error?.status) ? error.status : 500;
    console.error('Admin CRUD route failed:', { path, method, message: error?.message || String(error) });
    return jsonError(json, status >= 500 ? 'The request could not be completed' : error.message, status);
  }
}

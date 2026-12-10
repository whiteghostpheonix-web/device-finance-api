const ROHOPAY_COLLECT_URL = 'https://api.rohopay.com/api/v1/collect';

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let mismatch = 0;
  for (let i = 0; i < left.length; i++) mismatch |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return mismatch === 0;
}

export async function collectPayment(env, {
  phone, amount, currency = 'UGX', description, callbackUrl, idempotencyKey,
}) {
  const environment = String(env.ROHOPAY_ENVIRONMENT || '').trim().toLowerCase();
  const apiKey = String(env.ROHOPAY_API_KEY || '');
  const testMode = String(env.ROHOPAY_TEST_MODE || '').trim().toLowerCase() === 'true';

  if (!apiKey) throw new Error('ROHOPAY_API_KEY is not configured');
  if (!idempotencyKey || typeof idempotencyKey !== 'string') {
    throw new Error('A stable payment-attempt idempotency key is required');
  }
  if (environment === 'sandbox') {
    if (!testMode || !apiKey.startsWith('test_')) {
      throw new Error('Sandbox requires test mode and a sandbox credential');
    }
  } else if (environment === 'live') {
    if (testMode || !apiKey.startsWith('live_')) {
      throw new Error('Live environment requires a production credential and test mode disabled');
    }
  } else {
    throw new Error('ROHOPAY_ENVIRONMENT must be sandbox or live');
  }

  const payload = { phone, amount, currency, description, callback_url: callbackUrl };
  let response;
  try {
    response = await fetch(ROHOPAY_COLLECT_URL, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + apiKey,
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify(payload),
    });
  } catch (_) {
    const error = new Error('RohoPay collection outcome is uncertain');
    error.retryable = true;
    throw error;
  }

  if (!response.ok) {
    const error = new Error('RohoPay collection request failed (' + response.status + ')');
    error.retryable = response.status === 408 || response.status === 429 || response.status >= 500;
    throw error;
  }

  try {
    return await response.json();
  } catch (_) {
    const error = new Error('RohoPay returned an unreadable collection response');
    error.retryable = true;
    throw error;
  }
}

export async function verifyRohoWebhook(env, rawBody, signature) {
  if (!signature || !env.ROHOPAY_WEBHOOK_SECRET) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(env.ROHOPAY_WEBHOOK_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(rawBody)));
  const hex = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
  const base64 = btoa(String.fromCharCode(...digest));
  const supplied = String(signature).trim().replace(/^sha256=/i, '');
  return constantTimeEqual(supplied.toLowerCase(), hex) || constantTimeEqual(supplied, base64);
}

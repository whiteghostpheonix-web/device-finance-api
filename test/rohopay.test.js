import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { collectPayment, verifyRohoWebhook } from '../src/rohopay.js';

const input = {
  phone: '256700000000',
  amount: 500,
  currency: 'UGX',
  description: 'Automated mock test',
  callbackUrl: 'https://example.invalid/rohopay/callback',
  idempotencyKey: 'test-idempotency-key-001',
};

function mockProviderResponse() {
  return new Response(JSON.stringify({
    success: true,
    data: { internal_reference: 'TEST-REFERENCE-001', id: 'TEST-TRANSACTION-001', status: 'pending' },
  }), { status: 200, headers: { 'content-type': 'application/json' } });
}

test('sandbox collections are sent only to the RohoPay sandbox host', async () => {
  const originalFetch = globalThis.fetch;
  let calledUrl = '';
  let calledOptions;
  globalThis.fetch = async (url, options) => {
    calledUrl = String(url);
    calledOptions = options;
    return mockProviderResponse();
  };
  try {
    const result = await collectPayment({
      ROHOPAY_ENVIRONMENT: 'sandbox',
      ROHOPAY_TEST_MODE: 'true',
      ROHOPAY_API_KEY: 'test_mock_key',
    }, input);
    assert.equal(calledUrl, 'https://sandbox.api.rohopay.com/api/v1/collect');
    assert.equal(calledOptions.headers['Idempotency-Key'], input.idempotencyKey);
    const requestBody = JSON.parse(calledOptions.body);
    assert.equal(requestBody.callback_url, input.callbackUrl);
    assert.equal(requestBody.payment_method, undefined);
    assert.equal(result.reference, 'TEST-REFERENCE-001');
    assert.equal(result.transaction_id, 'TEST-TRANSACTION-001');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('live collections remain on the production host', async () => {
  const originalFetch = globalThis.fetch;
  let calledUrl = '';
  globalThis.fetch = async url => {
    calledUrl = String(url);
    return mockProviderResponse();
  };
  try {
    await collectPayment({
      ROHOPAY_ENVIRONMENT: 'live',
      ROHOPAY_TEST_MODE: 'false',
      ROHOPAY_API_KEY: 'live_mock_key',
    }, input);
    assert.equal(calledUrl, 'https://api.rohopay.com/api/v1/collect');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('sandbox refuses a live credential before making a network request', async () => {
  const originalFetch = globalThis.fetch;
  let called = false;
  globalThis.fetch = async () => { called = true; return mockProviderResponse(); };
  try {
    await assert.rejects(
      collectPayment({
        ROHOPAY_ENVIRONMENT: 'sandbox',
        ROHOPAY_TEST_MODE: 'true',
        ROHOPAY_API_KEY: 'live_mock_key',
      }, input),
      /Sandbox requires test mode and a sandbox API credential/,
    );
    assert.equal(called, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('webhook verification supports the official raw-body and timestamped signature formats', async () => {
  const secret = 'unit-test-webhook-secret';
  const rawBody = JSON.stringify({ event: 'payment.successful', internal_reference: 'TEST-REFERENCE-001' });
  const digest = createHmac('sha256', secret).update(rawBody).digest();
  const hex = digest.toString('hex');
  const base64 = digest.toString('base64');
  const env = { ROHOPAY_WEBHOOK_SECRET: secret };
  assert.equal(await verifyRohoWebhook(env, rawBody, 'sha256=' + hex), true);
  assert.equal(await verifyRohoWebhook(env, rawBody, hex), true);
  assert.equal(await verifyRohoWebhook(env, rawBody, 't=' + Math.floor(Date.now() / 1000) + ',v=' + base64), true);
  assert.equal(await verifyRohoWebhook(env, rawBody, 't=' + (Math.floor(Date.now() / 1000) - 600) + ',v=' + hex), false);
  assert.equal(await verifyRohoWebhook(env, rawBody + ' ', 'sha256=' + hex), false);
  assert.equal(await verifyRohoWebhook(env, rawBody, 'sha256=invalid'), false);
});

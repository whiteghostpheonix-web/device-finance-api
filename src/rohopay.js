export async function collectPayment(env, { phone, amount, currency = "UGX", description, callbackUrl, idempotencyKey }) {
  if (!env.ROHOPAY_API_KEY) throw new Error("RohoPay server key is not configured");
  if (!idempotencyKey || typeof idempotencyKey !== "string") throw new Error("A stable payment idempotency key is required");
  if (!callbackUrl || typeof callbackUrl !== "string") throw new Error("A callback URL is required for payment confirmation");

  // Fail closed: never allow a live credential in sandbox or a test credential in live.
  const environment = String(env.ROHOPAY_ENVIRONMENT || "").trim().toLowerCase();
  const testMode = String(env.ROHOPAY_TEST_MODE || "").trim().toLowerCase() === "true";
  const apiKey = String(env.ROHOPAY_API_KEY || "");
  if (environment === "sandbox") {
    if (!testMode || !apiKey.startsWith("test_")) {
      throw new Error("Sandbox requires test mode and a sandbox API credential");
    }
  } else if (environment === "live") {
    if (testMode || !apiKey.startsWith("live_")) {
      throw new Error("Live requires production mode and a live API credential");
    }
  } else {
    throw new Error("ROHOPAY_ENVIRONMENT must be explicitly set to sandbox or live");
  }
  // Keep test credentials on the provider sandbox host; never send them to live.
  const baseUrl = environment === "sandbox"
    ? "https://sandbox.api.rohopay.com"
    : "https://api.rohopay.com";

  const payload = { phone, amount, currency, description, callback_url: callbackUrl };
  const response = await fetch(`${baseUrl}/api/v1/collect`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "Idempotency-Key": idempotencyKey,
    },
    body: JSON.stringify(payload),
  });

  const responseText = await response.text();
  let envelope;
  try { envelope = responseText ? JSON.parse(responseText) : {}; }
  catch (_) { throw new Error(`RohoPay returned non-JSON response (HTTP ${response.status})`); }

  if (!response.ok || envelope?.success === false) {
    const message = envelope?.error?.message || envelope?.message || `HTTP ${response.status}`;
    console.error("RohoPay collection rejected", { status: response.status, message });
    throw new Error(`RohoPay API error: ${message}`);
  }

  // The SDK response is an envelope whose transaction is under data.
  const transaction = envelope?.data && typeof envelope.data === "object" ? envelope.data : envelope;
  // The official SDK names the local-facing reference internal_reference.
  // Normalize it to reference so the signed webhook can be matched to our local attempt.
  const publicReference = transaction?.internal_reference || transaction?.reference || transaction?.provider_reference;
  if (!publicReference) {
    console.error("RohoPay response missing public reference", { status: transaction?.status || null });
    throw new Error("RohoPay response did not include its payment reference");
  }
  if (!transaction?.transaction_id && !transaction?.id) {
    console.error("RohoPay response missing transaction ID", { status: transaction?.status || null });
    throw new Error("RohoPay response did not include its transaction ID");
  }
  console.log("RohoPay collection accepted", {
    environment,
    status: transaction.status || null,
    hasTransactionId: !!(transaction.transaction_id || transaction.id),
    hasReference: true,
  });
  return {
    ...transaction,
    reference: String(publicReference),
    transaction_id: transaction.transaction_id || transaction.id,
  };
}

/**
 * RohoPay SDK 1.1.3 documents X-RohoPay-Signature as:
 *   sha256=<hex HMAC-SHA256 of the exact raw request body>
 * Do not accept timestamped or unsigned legacy variants: they are not part
 * of the documented contract for this merchant integration.
 */
export async function verifyRohoWebhook(env, rawBody, signature) {
  const secret = env.ROHOPAY_WEBHOOK_SECRET;
  const header = String(signature || '').trim();
  if (!secret || !/^sha256=[0-9a-f]{64}$/i.test(header)) return false;

  try {
    const supplied = header.slice('sha256='.length).toLowerCase();
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const digest = new Uint8Array(await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(rawBody),
    ));
    const expected = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
    if (supplied.length !== expected.length) return false;
    let mismatch = 0;
    for (let i = 0; i < expected.length; i++) {
      mismatch |= expected.charCodeAt(i) ^ supplied.charCodeAt(i);
    }
    return mismatch === 0;
  } catch (_) {
    return false;
  }
}

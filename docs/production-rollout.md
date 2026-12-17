# Production rollout — additive DPC completion

Baseline verified: 2026-12-14. This is a deployment checklist, not authorization to deploy.

## Deployed baseline observed

- API Worker: `device-finance-api`, deployed version `4eece090-a5eb-4f1b-9146-91808bd1304e` at 100%.
- API D1: `device-finance-db`, ID `de160f9b-e8ed-481d-b08b-a792c4ca5959`.
- Admin Worker: `signal-admin`, deployed version `111ade2d-e7b7-46f9-b5fb-54289277cf84` at 100%.
- Retailer Worker: `retailers-dashboard`, deployed version `d464727e-f95c-4cc0-8213-f38244f36d22` at 100%.
- Production D1 migration ledger currently ends at `0010_retailer_commission_provisioning.sql`.
- The live API's `rohopay.js`, `admin-plans.js`, `admin-workflows.js`, and `admin.js` source modules were byte-for-byte matched against the proposed branch where their Git blob hashes matched. Other modules were reviewed as extensions and require final review before release.
- Production schema contains the columns referenced by migrations 0011 and 0012: customer/device/guarantor/retailer KYC fields and the schedule term fields. The existing schedule table uses `pending` and `overdue` rows; migration 0012 only blocks edits to assigned terms and deletion, while allowing status-only superseding.
- The initial device-registration schedule insert was changed to a single atomic D1 batch (device row plus all schedule rows). Its `json_each(?)` insert SQL was syntax-checked against the production D1 schema using read-only `EXPLAIN`; no production rows were written. This removes the old compensating schedule-delete path that would conflict with migration 0012.

## Prepared changes

1. API branch: KYC amendment audit/authorization, KYC lock triggers, immutable repayment terms, DPC schedule history and customer repayment-change request/approval endpoints, retailer media/profile support, and APK metadata fallback.
2. DPC branch: customer repayment overview/history/request screen, version 0.3.5 / versionCode 32. Release signing is checked against the published v0.3.4 certificate.
3. Retailer branch: provisioning QR action, KYC profile/media visibility, and application status history.
4. Super Admin review page: `admin-ui/repayment-requests.html`, using the existing `admin_token` and admin repayment review endpoints. It is staged in `signal-admin` Worker version 46 as `/repayment-requests`, with a sign-in-aware shortcut in the existing portal. Version 46 is uploaded but not deployed; production remains on version 44. The existing Super Admin bundle and CSS/JS assets are retained unchanged.

## Required release order

1. Finish source reconciliation against the current deployed Worker bundles; do not restore old commits or deploy the stale `main` snapshot over the live modular API.
2. Run the API validation workflow and DPC Android UI/build workflow; verify the retailer Worker build.
3. Review and apply only migrations `0011` and `0012` after confirming their SQL against the production schema. Do not re-run or replace migrations 0001–0010.
4. Deploy the additive API Worker update while preserving existing Worker secrets and bindings. Do not edit, rotate, print, or re-enter ROHOPay production credentials.
5. Deploy the already-staged `signal-admin` Worker version 46 only after verifying the new review page and shortcut. Verify OTP login and all existing tabs/forms/scanners before deployment.
6. Deploy the retailer Worker update and verify existing sign-in, forms, camera capture, ID/IMEI scanning, profile, and provisioning.
7. Publish DPC v0.3.5 only after the API and Super Admin review flow are live. The release workflow now requires the explicit `publish_production=true` input; a default run or merge must not upload to production R2.
8. Verify health, admin review, retailer QR, APK metadata/checksum, and payment/webhook behavior using non-charging checks. Do not create test charges against live customer accounts.

## Data and credential protections

- No production migration, Worker deployment, APK upload, secret mutation, payment initiation, or customer/payment row mutation was performed during baseline review.
- Keep all existing D1 customer, device, schedule, transaction, and webhook rows unchanged.
- Keep the current live ROHOPay API key and webhook secret untouched.
- Do not add new guarantor NIN form fields; retain the agreed guarantor name, contact, and relationship fields.
- Preserve the current portal styles, forms, live scanners, and navigation; all additions must be additive.

## Separate follow-on work not included in this release batch

- Web push registration for the Admin and Retailer browser portals is not yet complete. The API-side FCM sender/token endpoints exist, but no Firebase Web app configuration or VAPID public key was found in the portal source. Do not claim browser push notifications are active until those values are supplied and registration is tested.
- A separate Admin mobile app, a separate Retailer mobile app, and the multilingual text/voice assistant are not part of these three draft PRs. They must be built as separate additive projects and must not be allowed to approve payments, change balances, or unlock devices.
- SMS delivery is not configured; no SMS provider credentials or route were changed.

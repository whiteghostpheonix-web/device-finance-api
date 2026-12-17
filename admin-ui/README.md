# Super Admin repayment review page

`repayment-requests.html` is a standalone, additive review screen for the API routes:

- `GET /api/admin/repayment-change-requests`
- `POST /api/admin/repayment-change-requests/:id/decision`

It uses the existing `admin_token` stored by the deployed Super Admin sign-in flow and keeps approval decisions server-authorized. It does not process payments or change paid instalments.

## Deployment integration required

This page is not deployed by the API Worker. Before release, add it as an additional static asset/route in the existing `signal-admin` Worker and add a link from the existing Super Admin navigation. Keep the current `/super-admin` app, assets, forms, styling, and authentication untouched. Verify the final Worker version against the live `signal-admin` baseline before deploying.

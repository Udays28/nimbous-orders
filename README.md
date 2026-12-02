# Order Status Portal

Mobile-friendly page where the sales team looks up NimbusPost orders by order number or AWB.

## Run it

```bash
node server.js
```

Open http://localhost:3000. Phones on the same Wi-Fi can use the "Phones on same Wi-Fi" address printed at start.

## Settings (`.env`)

| Name | What it is |
|---|---|
| `NIMBUSPOST_API_KEY` / `NIMBUSPOST_API_SECRET` | NimbusPost v2 API credentials. These stay on the server; the browser never sees them. |
| `TEAM_PASSCODE` | Passcode the team enters once per phone (session lasts 30 days). Change it to log everyone out. |
| `COST_TSHIRT` / `COST_SWEATSHIRT` / `COST_HOODIE` / `COMMISSION_PCT` | Optional, for the loss figures in the Finance tab. Kept out of the code on purpose. |
| `PORT` | Optional, default 3000. |

## What the team sees

- **Status tiles**: live counts for New, Pickup pending, Pickup scheduled, In transit, Out for delivery, Undelivered, Delivered, RTO and Cancelled. Tap a tile to list those orders.
- **Attention tab**: orders that need action, most urgent first: failed deliveries, failed pickups, late shipments (past expected delivery), returns in progress, delayed pickups, and orders not shipped after 3 days (last 60 days only). Chips filter by reason.
- **Finance tab**: COD money by stage (new, pickup, in transit, out for delivery, undelivered, payout due / late / paid, RTO, lost). Uses the COD amount to collect; clones of the same order are counted once for new and RTO. Filter by order date; tap a tile to list its orders. Loss from returns covers COD orders only, net of any advance the customer paid.
- **Search** by order number (`9734`, `#9734`, `Uday3`), AWB, customer phone, or customer name (`first name`, `first last`).
- **Customer card** on phone search: orders delivered/active/returned/cancelled, total value, customer since, and a risk badge when they have returned orders (helps decide on COD).
- **Order detail**: status, timeline, courier, AWB, ETA, pickup time, amount, items, live tracking link, a "Share with customer" button, and the customer's phone with all but the last 4 digits hidden. Always fetched live when opened.

Counts, the Attention list and phone/name search come from an in-memory copy of all orders, reloaded fully every 10 minutes (newest orders every 2 minutes). After a restart it takes about 20 seconds to load.

It is read-only. Nothing in the portal can create, change or cancel shipments.

## Deploying

Any Node 18+ host works (Render, Railway, a VPS). Start command: `node server.js`. Set the `.env` values as environment variables on the host. Use HTTPS. The session cookie is marked `Secure` when the host sends `X-Forwarded-Proto: https`.


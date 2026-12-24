# COLONY LOYALTY

A multi-tenant customer loyalty platform by COLONY.

## Stack
- Cloudflare Pages for the web interface
- Cloudflare Pages Functions / Workers for the API
- Cloudflare D1 for relational data
- Programmatically generated QR codes (no image storage, no R2)

## Core principles
- Strict tenant isolation: each merchant can access only their own store and customer data.
- Merchants can register and view the dashboard before activation; write operations remain locked until their subscription is active.
- Only the Super Admin manages merchant accounts and subscriptions.
- Customer loyalty lookup uses the store QR link, phone number, and permanent 4-digit membership number.
- Arabic, French, and English interfaces.

## Project structure
- `index.html` — public landing page
- `assets/css/style.css` — visual system
- `assets/js/app.js` — language switching and UI behavior
- `functions/api/` — API endpoints (planned)
- `schema.sql` — D1 database schema (planned)

## Development status
Initial frontend scaffold. Authentication, tenant isolation, subscription enforcement, and loyalty workflows are next.

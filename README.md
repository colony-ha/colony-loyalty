# COLONY LOYALTY

Multi-tenant customer loyalty platform by COLONY.

## Production architecture
- **Frontend:** Cloudflare Pages, deployed from the `public/` directory.
- **API:** Cloudflare Worker at `https://colony-loyalty-api.colonyus666.workers.dev`.
- **Database:** Cloudflare D1, accessed only by the Worker.
- The Pages frontend sends all authentication, merchant, admin, and customer API requests to the Worker API origin.
- Worker CORS currently permits browser requests from Pages origins; authentication uses Bearer tokens.

## Cloudflare Pages settings
- Connect this GitHub repository: `colony-ha/colony-loyalty`.
- Production branch: `main`.
- Build command: leave empty (static site).
- Build output directory: `public`.
- Root directory: `/` (repository root).

## Cloudflare Worker
- Worker name: `colony-loyalty-api`.
- Config: `wrangler.jsonc`.
- Static asset binding remains available for the Worker, but the public website should be opened from the Cloudflare Pages domain.
- D1 binding: `DB`.

## Project principles
- Strict tenant isolation: merchants can access only their own store and customer data.
- Merchants can register and view the dashboard before activation; write operations remain locked until subscription activation.
- Only the Super Admin manages merchant accounts and subscriptions.
- Arabic, French, and English interfaces.
- QR codes are generated programmatically; no R2 or image storage is required.

-- COLONY LOYALTY: complete merchant loyalty modules.
-- Additive only: existing merchants, stores, customers, sessions and subscriptions are preserved.
CREATE TABLE IF NOT EXISTS loyalty_settings (
  store_id TEXT PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
  points_per_amount REAL NOT NULL DEFAULT 0,
  amount_unit INTEGER NOT NULL DEFAULT 100,
  currency TEXT NOT NULL DEFAULT 'DZD',
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS purchases (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  invoice_number TEXT NOT NULL UNIQUE,
  amount REAL NOT NULL CHECK(amount > 0),
  points_earned INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_purchases_store_created ON purchases(store_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_purchases_customer ON purchases(customer_id,created_at DESC);
CREATE TABLE IF NOT EXISTS points_ledger (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  purchase_id TEXT REFERENCES purchases(id) ON DELETE SET NULL,
  entry_type TEXT NOT NULL CHECK(entry_type IN ('earn','redeem','adjust')),
  points INTEGER NOT NULL CHECK(points <> 0),
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_points_store_created ON points_ledger(store_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_points_customer ON points_ledger(customer_id,created_at DESC);
CREATE TABLE IF NOT EXISTS rewards (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  points_cost INTEGER NOT NULL CHECK(points_cost > 0),
  reward_type TEXT NOT NULL DEFAULT 'gift',
  reward_value TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS redemptions (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  reward_id TEXT NOT NULL REFERENCES rewards(id) ON DELETE CASCADE,
  points_spent INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS offers (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  offer_type TEXT NOT NULL CHECK(offer_type IN ('gift','bonus_points')),
  bonus_points INTEGER NOT NULL DEFAULT 0,
  terms TEXT NOT NULL DEFAULT '',
  starts_at INTEGER,
  ends_at INTEGER,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_offers_store_active ON offers(store_id,active,ends_at);
CREATE TABLE IF NOT EXISTS reviews (
  id TEXT PRIMARY KEY,
  store_id TEXT NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  reviewer_name TEXT NOT NULL,
  rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
  comment TEXT NOT NULL DEFAULT '',
  merchant_reply TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  replied_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_reviews_store_created ON reviews(store_id,created_at DESC);

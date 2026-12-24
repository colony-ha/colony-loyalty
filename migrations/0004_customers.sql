-- The customers table already belongs to the core store schema (store_id, membership_code).
-- This migration only adds lookup indexes; it does not recreate or alter customer data.
CREATE INDEX IF NOT EXISTS idx_customers_store_created ON customers(store_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_customers_store_name ON customers(store_id, name);

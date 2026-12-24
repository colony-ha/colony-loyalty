-- Add the purchase points calculation unit to existing loyalty settings.
-- Safe additive migration; existing settings and customer data are preserved.
ALTER TABLE loyalty_settings ADD COLUMN amount_unit INTEGER NOT NULL DEFAULT 100;

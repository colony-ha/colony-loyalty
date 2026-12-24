-- Bring legacy purchases table in line with current loyalty API.
-- Preserve historical totals by copying total_amount into amount.
ALTER TABLE purchases ADD COLUMN amount REAL;
UPDATE purchases SET amount = total_amount WHERE amount IS NULL;
ALTER TABLE purchases ADD COLUMN note TEXT NOT NULL DEFAULT '';

-- Preserve existing purchase rows while adding invoice numbers.
ALTER TABLE purchases ADD COLUMN invoice_number TEXT;
UPDATE purchases
SET invoice_number = 'OLD-' || id
WHERE invoice_number IS NULL OR invoice_number = '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_invoice_number
ON purchases(invoice_number);

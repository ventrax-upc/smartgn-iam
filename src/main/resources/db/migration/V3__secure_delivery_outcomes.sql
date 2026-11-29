ALTER TABLE iam.secure_deliveries
    ADD COLUMN provider_message_id text,
    ADD COLUMN last_error_code text,
    ADD COLUMN expired_at timestamptz;

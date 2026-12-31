-- One table per record type. Applied at every start, so each statement must be
-- safe to repeat.
--
-- public_bytes, enclave_sig and the sealed_* columns hold what the enclave
-- service returned, byte for byte. The other columns are unsigned copies of
-- fields inside public_bytes. They serve lookups only and are never returned.
-- Times are Unix seconds.

CREATE TABLE IF NOT EXISTS requests (
    request_id      text   PRIMARY KEY,
    title           text   NOT NULL,
    description     text   NOT NULL,
    tags            text[] NOT NULL,
    created_at      bigint NOT NULL,
    expires_at      bigint NOT NULL,
    -- From the outer header of create_request, not from public_bytes.
    read_token_hash bytea  NOT NULL CHECK (octet_length(read_token_hash) = 32),
    public_bytes    bytea  NOT NULL,
    enclave_sig     bytea  NOT NULL,
    sealed_owner    bytea  NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_tags ON requests USING gin (tags);
CREATE INDEX IF NOT EXISTS requests_expires_at ON requests (expires_at);

-- A seller is an email with a KEM key, so new keys make a new seller.
CREATE TABLE IF NOT EXISTS tenders (
    tender_id         text   PRIMARY KEY,
    request_id        text   NOT NULL REFERENCES requests,
    seller_email      text   NOT NULL,
    -- SHA-256 of the seller's KEM public key.
    seller_key_hash   bytea  NOT NULL CHECK (octet_length(seller_key_hash) = 32),
    created_at        bigint NOT NULL,
    public_bytes      bytea  NOT NULL,
    enclave_sig       bytea  NOT NULL,
    sealed_for_buyer  bytea  NOT NULL,
    sealed_for_seller bytea  NOT NULL
);
-- Upgrades a table from before sellers were told apart by their key, which
-- allowed one tender per email. The key is in the public part of every tender.
ALTER TABLE tenders ADD COLUMN IF NOT EXISTS seller_key_hash bytea CHECK (octet_length(seller_key_hash) = 32);
UPDATE tenders SET seller_key_hash = sha256(decode(
        translate(convert_from(public_bytes, 'UTF8')::json ->> 'seller_kem_public_key', '-_', '+/') || '=', 'base64'))
    WHERE seller_key_hash IS NULL;
ALTER TABLE tenders ALTER COLUMN seller_key_hash SET NOT NULL;
ALTER TABLE tenders DROP CONSTRAINT IF EXISTS tenders_request_id_seller_email_key;
-- Also serves as the index on request_id.
CREATE UNIQUE INDEX IF NOT EXISTS tenders_one_per_seller ON tenders (request_id, seller_email, seller_key_hash);
CREATE INDEX IF NOT EXISTS tenders_seller_email ON tenders (seller_email);

CREATE TABLE IF NOT EXISTS awards (
    tender_id      text   PRIMARY KEY REFERENCES tenders,
    request_id     text   NOT NULL REFERENCES requests,
    awarded_at     bigint NOT NULL,
    public_bytes   bytea  NOT NULL,
    enclave_sig    bytea  NOT NULL,
    sealed_contact bytea  NOT NULL
);
CREATE INDEX IF NOT EXISTS awards_request_id ON awards (request_id);

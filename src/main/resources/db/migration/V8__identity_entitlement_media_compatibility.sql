-- Independent compatibility for explicitly authorized offline imports and ordinary future use.
-- No legacy schema is reproduced and no historical data is bundled.
CREATE TABLE account_profile (
 account_id UUID PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
 display_name VARCHAR(64), phone VARCHAR(32) UNIQUE,
 CHECK(phone IS NULL OR phone ~ '^[0-9]{11}$')
);
-- One shared identity namespace prevents a newly registered username from
-- colliding with another account's imported phone alias, even under concurrency.
CREATE TABLE account_login_identifier (
 identifier VARCHAR(80) PRIMARY KEY,
 account_id UUID NOT NULL REFERENCES account(id) ON DELETE CASCADE,
 kind VARCHAR(8) NOT NULL CHECK(kind IN ('USERNAME','PHONE')),
 UNIQUE(account_id,kind)
);
INSERT INTO account_login_identifier(identifier,account_id,kind)
 SELECT username,id,'USERNAME' FROM account;
CREATE FUNCTION maintain_username_identifier() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO account_login_identifier(identifier,account_id,kind) VALUES(NEW.username,NEW.id,'USERNAME');
 RETURN NEW;
END;
$$;
CREATE TRIGGER account_username_identifier AFTER INSERT ON account
 FOR EACH ROW EXECUTE FUNCTION maintain_username_identifier();
-- There is no account rename API. Keep the principal and alias namespace stable.
CREATE FUNCTION prevent_username_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.username<>OLD.username THEN
  RAISE EXCEPTION 'Username changes are not supported' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER account_username_immutable BEFORE UPDATE OF username ON account
 FOR EACH ROW EXECUTE FUNCTION prevent_username_change();
CREATE FUNCTION maintain_phone_identifier() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  DELETE FROM account_login_identifier WHERE account_id=OLD.account_id AND kind='PHONE';
  RETURN OLD;
 END IF;
 DELETE FROM account_login_identifier WHERE account_id=NEW.account_id AND kind='PHONE';
 IF NEW.phone IS NOT NULL AND NEW.phone<>(SELECT username FROM account WHERE id=NEW.account_id) THEN
  INSERT INTO account_login_identifier(identifier,account_id,kind) VALUES(NEW.phone,NEW.account_id,'PHONE');
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER account_phone_identifier AFTER INSERT OR UPDATE OR DELETE ON account_profile
 FOR EACH ROW EXECUTE FUNCTION maintain_phone_identifier();

ALTER TABLE entitlement ADD COLUMN expires_at TIMESTAMPTZ;
ALTER TABLE entitlement DROP CONSTRAINT entitlement_source_kind_check;
ALTER TABLE entitlement ADD CONSTRAINT entitlement_source_kind_check
 CHECK(source_kind IN ('ORDER','CLASS','MIGRATION'));
-- Imported grants with no surviving order or class source must have an explicit
-- expiry, never an invented business transaction or a perpetual grant.
ALTER TABLE entitlement ADD CONSTRAINT entitlement_migration_expiration
 CHECK(source_kind<>'MIGRATION' OR expires_at IS NOT NULL);

ALTER TABLE media_asset ADD COLUMN imported BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE media_asset ADD COLUMN full_format VARCHAR(4) NOT NULL DEFAULT 'MP4'
 CHECK(full_format IN ('MP4','WEBM'));
ALTER TABLE media_asset ALTER COLUMN preview_sha256 DROP NOT NULL;
ALTER TABLE media_asset ALTER COLUMN preview_bytes DROP NOT NULL;
ALTER TABLE media_asset ADD CONSTRAINT media_asset_preview_pair
 CHECK((preview_sha256 IS NULL)=(preview_bytes IS NULL));
ALTER TABLE media_asset ADD CONSTRAINT media_asset_normal_upload_shape
 CHECK(imported OR (full_format='MP4' AND preview_sha256 IS NOT NULL AND preview_bytes IS NOT NULL));
-- Only explicitly imported full media may have a different format or lack an
-- independent preview. The ordinary upload path continues to create MP4+preview.

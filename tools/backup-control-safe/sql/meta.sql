-- runnerのinitだけが適用する専用identityと適用履歴。001が backup_control の不在を要求するため別schemaに置く。
CREATE SCHEMA backup_control_meta;
REVOKE ALL ON SCHEMA backup_control_meta FROM PUBLIC,anon,authenticated,service_role;
CREATE TABLE backup_control_meta.identity (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 purpose text NOT NULL CHECK(purpose='sobae-backup-control'),
 environment text NOT NULL CHECK(environment IN ('local','staging','production')),
 project_ref text NOT NULL,
 control_database_id uuid NOT NULL,
 auth_issuer text NOT NULL,
 anchor_user_id uuid NOT NULL,
 meta_sha256 text NOT NULL CHECK(meta_sha256 ~ '^[0-9a-f]{64}$'),
 initialized_commit text NOT NULL,
 initialized_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE backup_control_meta.history (
 version integer PRIMARY KEY CHECK(version>0),
 filename text NOT NULL UNIQUE,
 sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 source_commit text NOT NULL,
 applied_by text NOT NULL DEFAULT session_user,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE backup_control_meta.identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_control_meta.history ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE backup_control_meta.identity,backup_control_meta.history FROM PUBLIC,anon,authenticated,service_role;
CREATE FUNCTION backup_control_meta.fn_reject_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 RAISE EXCEPTION USING MESSAGE='CONTROL_HISTORY_APPEND_ONLY';
END
$fn$;
REVOKE ALL ON FUNCTION backup_control_meta.fn_reject_change() FROM PUBLIC,anon,authenticated,service_role;
CREATE TRIGGER identity_no_change BEFORE UPDATE OR DELETE ON backup_control_meta.identity FOR EACH ROW EXECUTE FUNCTION backup_control_meta.fn_reject_change();
CREATE TRIGGER identity_no_truncate BEFORE TRUNCATE ON backup_control_meta.identity FOR EACH STATEMENT EXECUTE FUNCTION backup_control_meta.fn_reject_change();
CREATE TRIGGER history_no_change BEFORE UPDATE OR DELETE ON backup_control_meta.history FOR EACH ROW EXECUTE FUNCTION backup_control_meta.fn_reject_change();
CREATE TRIGGER history_no_truncate BEFORE TRUNCATE ON backup_control_meta.history FOR EACH STATEMENT EXECUTE FUNCTION backup_control_meta.fn_reject_change();

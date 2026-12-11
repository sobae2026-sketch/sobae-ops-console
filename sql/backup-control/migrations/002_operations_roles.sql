-- 目的: 運用DBの最小権限runtime LOGIN、追記専用の管理監査、操作者/取得可否の管理routineを追加する。
-- 作成日: 2026-12-10
-- 依存: 001_control_plane.sql。tools/backup-control-safe 以外では適用しない。
-- ロールバック: 新規専用DBでのみ。実運用後のDROPは別計画。
-- runtime LOGINはパスワード未設定で作る(認証できない)。設定はrunnerのbootstrapが行う。
DO $guard$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='backup_control') THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BASE_REQUIRED'; END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sobae_backup_control_executor') THEN RAISE EXCEPTION USING MESSAGE='CONTROL_ROLE_ALREADY_EXISTS'; END IF;
END
$guard$;
CREATE ROLE sobae_backup_control_executor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
GRANT sobae_backup_control_api TO sobae_backup_control_executor WITH INHERIT TRUE, SET FALSE;
SET LOCAL ROLE sobae_backup_control_owner;
CREATE TABLE backup_control.admin_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 action text NOT NULL CHECK(action IN ('bootstrap','set_operator','set_capture','set_runtime_credential')),
 target_user uuid,
 details jsonb NOT NULL,
 actor text NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE backup_control.admin_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_control.admin_events FORCE ROW LEVEL SECURITY;
CREATE POLICY admin_events_read ON backup_control.admin_events FOR SELECT TO sobae_backup_control_owner USING (true);
CREATE POLICY admin_events_append ON backup_control.admin_events FOR INSERT TO sobae_backup_control_owner WITH CHECK (true);
REVOKE ALL ON TABLE backup_control.admin_events FROM PUBLIC,anon,authenticated,service_role,sobae_backup_control_api;
CREATE FUNCTION backup_control.fn_reject_admin_event_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,backup_control AS $fn$
BEGIN
 RAISE EXCEPTION USING MESSAGE='CONTROL_AUDIT_APPEND_ONLY';
END
$fn$;
CREATE TRIGGER admin_events_no_change BEFORE UPDATE OR DELETE ON backup_control.admin_events
 FOR EACH ROW EXECUTE FUNCTION backup_control.fn_reject_admin_event_change();
CREATE TRIGGER admin_events_no_truncate BEFORE TRUNCATE ON backup_control.admin_events
 FOR EACH STATEMENT EXECUTE FUNCTION backup_control.fn_reject_admin_event_change();
-- 初回のみ。取得は必ず無効で始める。既存の設定があれば何も変えずに停止する。
CREATE PROCEDURE backup_control.proc_admin_bootstrap(
 p_project text,p_database uuid,p_package text,p_package_sha256 text,p_user uuid,p_capabilities text[])
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,backup_control AS $proc$
BEGIN
 LOCK TABLE backup_control.binding,backup_control.operators IN EXCLUSIVE MODE;
 IF EXISTS (SELECT 1 FROM backup_control.binding) OR EXISTS (SELECT 1 FROM backup_control.operators)
 THEN RAISE EXCEPTION USING MESSAGE='CONTROL_ALREADY_BOOTSTRAPPED'; END IF;
 IF p_user IS NULL OR p_capabilities IS NULL OR cardinality(p_capabilities)=0
 OR NOT p_capabilities <@ ARRAY['view','capture','devices']::text[]
 OR cardinality(p_capabilities)<>(SELECT count(DISTINCT c) FROM unnest(p_capabilities) c)
 THEN RAISE EXCEPTION USING MESSAGE='CONTROL_OPERATOR_INPUT_INVALID'; END IF;
 INSERT INTO backup_control.binding(project_ref,database_id,package_id,package_sha256,capture_enabled)
 VALUES(p_project,p_database,p_package,p_package_sha256,false);
 BEGIN
  INSERT INTO backup_control.operators(user_id,capabilities) VALUES(p_user,p_capabilities);
 EXCEPTION WHEN foreign_key_violation THEN RAISE EXCEPTION USING MESSAGE='CONTROL_OPERATOR_NOT_FOUND';
 END;
 INSERT INTO backup_control.admin_events(action,target_user,details) VALUES('bootstrap',p_user,jsonb_build_object(
  'before',NULL,'after',jsonb_build_object('enabled',true,'capabilities',to_jsonb(p_capabilities),'capture_enabled',false,'database_id',p_database,'package_id',p_package)));
END
$proc$;
CREATE PROCEDURE backup_control.proc_admin_set_operator(
 p_project text,p_user uuid,p_enabled boolean,p_capabilities text[],INOUT p_changed boolean DEFAULT NULL)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,backup_control AS $proc$
DECLARE previous backup_control.operators; before_state jsonb;
BEGIN
 LOCK TABLE backup_control.operators IN EXCLUSIVE MODE;
 IF NOT EXISTS (SELECT 1 FROM backup_control.binding WHERE project_ref=p_project) THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BINDING_MISMATCH'; END IF;
 IF p_user IS NULL OR p_enabled IS NULL OR p_capabilities IS NULL
 OR NOT p_capabilities <@ ARRAY['view','capture','devices']::text[]
 OR cardinality(p_capabilities)<>(SELECT count(DISTINCT c) FROM unnest(p_capabilities) c)
 THEN RAISE EXCEPTION USING MESSAGE='CONTROL_OPERATOR_INPUT_INVALID'; END IF;
 SELECT * INTO previous FROM backup_control.operators WHERE user_id=p_user FOR UPDATE;
 IF previous.user_id IS NOT NULL THEN
  IF previous.enabled=p_enabled AND previous.capabilities<@p_capabilities AND p_capabilities<@previous.capabilities
  THEN p_changed:=false; RETURN; END IF;
  before_state:=jsonb_build_object('enabled',previous.enabled,'capabilities',to_jsonb(previous.capabilities));
 END IF;
 BEGIN
  INSERT INTO backup_control.operators(user_id,enabled,capabilities) VALUES(p_user,p_enabled,p_capabilities)
  ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled,capabilities=excluded.capabilities;
 EXCEPTION WHEN foreign_key_violation THEN RAISE EXCEPTION USING MESSAGE='CONTROL_OPERATOR_NOT_FOUND';
 END;
 INSERT INTO backup_control.admin_events(action,target_user,details) VALUES('set_operator',p_user,jsonb_build_object(
  'before',before_state,'after',jsonb_build_object('enabled',p_enabled,'capabilities',to_jsonb(p_capabilities))));
 p_changed:=true;
END
$proc$;
CREATE PROCEDURE backup_control.proc_admin_set_capture(p_project text,p_enabled boolean,INOUT p_changed boolean DEFAULT NULL)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,backup_control AS $proc$
DECLARE previous boolean;
BEGIN
 IF p_enabled IS NULL THEN RAISE EXCEPTION USING MESSAGE='CONTROL_OPERATOR_INPUT_INVALID'; END IF;
 SELECT capture_enabled INTO previous FROM backup_control.binding WHERE project_ref=p_project FOR UPDATE;
 IF previous IS NULL THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BINDING_MISMATCH'; END IF;
 IF previous=p_enabled THEN p_changed:=false; RETURN; END IF;
 UPDATE backup_control.binding SET capture_enabled=p_enabled;
 INSERT INTO backup_control.admin_events(action,details) VALUES('set_capture',jsonb_build_object(
  'before',jsonb_build_object('capture_enabled',previous),'after',jsonb_build_object('capture_enabled',p_enabled)));
 p_changed:=true;
END
$proc$;
-- パスワードや検証子は受け取らない。runnerがALTER ROLEと同じtransactionで呼ぶ。
CREATE PROCEDURE backup_control.proc_admin_record_runtime_credential(p_project text)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,backup_control AS $proc$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM backup_control.binding WHERE project_ref=p_project) THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BINDING_MISMATCH'; END IF;
 INSERT INTO backup_control.admin_events(action,details) VALUES('set_runtime_credential',jsonb_build_object('role','sobae_backup_control_executor'));
END
$proc$;
REVOKE ALL ON ROUTINE backup_control.fn_reject_admin_event_change(),
 backup_control.proc_admin_bootstrap(text,uuid,text,text,uuid,text[]),
 backup_control.proc_admin_set_operator(text,uuid,boolean,text[],boolean),
 backup_control.proc_admin_set_capture(text,boolean,boolean),
 backup_control.proc_admin_record_runtime_credential(text)
 FROM PUBLIC,anon,authenticated,service_role,sobae_backup_control_api;
RESET ROLE;

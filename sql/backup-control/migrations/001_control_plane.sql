-- 目的: 業務DBから独立したConsole運用DBに、明示権限・端末・単回ジョブを作る。
-- 作成日: 2026-12-04
-- 依存: Console専用Auth DBのauth.users。業務DB/既存Console runnerには適用しない。
-- ロールバック: 新規専用DBでのみ。実運用後のDROPは別計画。
DO $guard$
BEGIN
 IF to_regclass('public.organizations') IS NOT NULL OR to_regclass('sobae_meta.database_state') IS NOT NULL
 OR to_regclass('console.migration_history') IS NOT NULL THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BUSINESS_DB_REJECTED'; END IF;
 IF to_regclass('auth.users') IS NULL THEN RAISE EXCEPTION USING MESSAGE='CONTROL_AUTH_SCHEMA_REQUIRED'; END IF;
 IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='backup_control') THEN RAISE EXCEPTION USING MESSAGE='CONTROL_ALREADY_INITIALIZED'; END IF;
END
$guard$;
DO $roles$
DECLARE role_name text;
BEGIN
 FOREACH role_name IN ARRAY ARRAY['sobae_backup_control_owner','sobae_backup_control_api'] LOOP
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=role_name) THEN RAISE EXCEPTION USING MESSAGE='CONTROL_ROLE_ALREADY_EXISTS'; END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',role_name);
 END LOOP;
 EXECUTE format('GRANT sobae_backup_control_owner TO %I WITH INHERIT FALSE, SET TRUE',current_user);
END
$roles$;
CREATE SCHEMA backup_control AUTHORIZATION sobae_backup_control_owner;
REVOKE ALL ON SCHEMA backup_control FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA backup_control TO sobae_backup_control_api;
CREATE TABLE backup_control.binding (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 project_ref text NOT NULL CHECK(project_ref ~ '^[a-z0-9-]{3,40}$'),
 database_id uuid NOT NULL,
 package_id text NOT NULL CHECK(package_id ~ '^[a-zA-Z0-9._-]{1,80}$'),
 package_sha256 text NOT NULL CHECK(package_sha256 ~ '^[0-9a-f]{64}$'),
 capture_enabled boolean NOT NULL DEFAULT false
);
CREATE TABLE backup_control.operators (
 user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
 enabled boolean NOT NULL DEFAULT true,
 capabilities text[] NOT NULL CHECK(capabilities <@ ARRAY['view','capture','devices']::text[]),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE backup_control.enrollments (
 ticket_hash bytea PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES backup_control.operators(user_id) ON DELETE CASCADE,
 label text NOT NULL CHECK(label ~ '^[a-zA-Z0-9 _.-]{1,60}$'),
 expires_at timestamptz NOT NULL, consumed_at timestamptz
);
CREATE TABLE backup_control.devices (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL REFERENCES backup_control.operators(user_id) ON DELETE CASCADE,
 label text NOT NULL,token_hash bytea NOT NULL UNIQUE,revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Historical actor/device UUIDs remain after Auth account deletion; API procedures validate live membership.
CREATE TABLE backup_control.jobs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL,
 device_id uuid NOT NULL,
 request_id uuid NOT NULL,request_digest text NOT NULL,
 action text NOT NULL CHECK(action='capture'),database_id uuid NOT NULL,package_id text NOT NULL,package_sha256 text NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','captured','awaiting_vault','verified','completed','failed')),
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',claimed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(user_id,request_id)
);
CREATE TABLE backup_control.events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,job_id uuid NOT NULL REFERENCES backup_control.jobs(id),
 event text NOT NULL,details jsonb NOT NULL DEFAULT '{}'::jsonb,created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE backup_control.sets (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),job_id uuid NOT NULL UNIQUE REFERENCES backup_control.jobs(id),
 captured_at timestamptz NOT NULL,runner_commit text NOT NULL,backup_sha256 text NOT NULL,baseline_sha256 text NOT NULL,
 pack_sha256 text NOT NULL,manifest_sha256 text NOT NULL,bytes bigint NOT NULL CHECK(bytes>0)
);
DO $ownership$
DECLARE object_name text;
BEGIN
 FOREACH object_name IN ARRAY ARRAY['binding','operators','enrollments','devices','jobs','events','sets'] LOOP
  EXECUTE format('ALTER TABLE backup_control.%I OWNER TO sobae_backup_control_owner',object_name);
  EXECUTE format('ALTER TABLE backup_control.%I ENABLE ROW LEVEL SECURITY',object_name);
  EXECUTE format('ALTER TABLE backup_control.%I FORCE ROW LEVEL SECURITY',object_name);
  EXECUTE format('CREATE POLICY owner_access ON backup_control.%I TO sobae_backup_control_owner USING (true) WITH CHECK (true)',object_name);
  EXECUTE format('REVOKE ALL ON TABLE backup_control.%I FROM PUBLIC,anon,authenticated,service_role,sobae_backup_control_api',object_name);
 END LOOP;
END
$ownership$;
CREATE FUNCTION backup_control.fn_require_context(p_project text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $fn$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM backup_control.binding WHERE project_ref=p_project) THEN RAISE EXCEPTION USING MESSAGE='CONTROL_BINDING_MISMATCH'; END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
 OR pg_has_role(session_user,'sobae_backup_control_owner','MEMBER') OR NOT pg_has_role(session_user,'sobae_backup_control_api','MEMBER') THEN RAISE EXCEPTION USING MESSAGE='CONTROL_RUNTIME_ROLE_REJECTED'; END IF;
END
$fn$;
CREATE FUNCTION backup_control.fn_require_operator(p_project text,p_user uuid,p_capability text,p_aal text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $fn$
BEGIN
 PERFORM backup_control.fn_require_context(p_project);
 IF NOT EXISTS (SELECT 1 FROM backup_control.operators WHERE user_id=p_user AND enabled AND p_capability=ANY(capabilities)) THEN RAISE EXCEPTION USING MESSAGE='BACKUP_NOT_AUTHORIZED'; END IF;
 IF p_aal IS NOT NULL AND p_aal<>'aal2' THEN RAISE EXCEPTION USING MESSAGE='BACKUP_MFA_REQUIRED'; END IF;
END
$fn$;
CREATE FUNCTION backup_control.fn_require_device(p_project text,p_device uuid,p_token text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $fn$
DECLARE operator_id uuid;
BEGIN
 PERFORM backup_control.fn_require_context(p_project);
 IF p_token IS NULL OR p_token !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION USING MESSAGE='BACKUP_DEVICE_REJECTED'; END IF;
 SELECT d.user_id INTO operator_id FROM backup_control.devices d JOIN backup_control.operators o ON o.user_id=d.user_id
 WHERE d.id=p_device AND d.revoked_at IS NULL AND o.enabled AND 'capture'=ANY(o.capabilities)
 AND d.token_hash=sha256(convert_to(p_token,'UTF8')) FOR UPDATE OF d;
 IF operator_id IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_DEVICE_REJECTED'; END IF;
 RETURN operator_id;
END
$fn$;
CREATE FUNCTION backup_control.fn_overview(p_project text,p_user uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $fn$
DECLARE result jsonb;
BEGIN
 PERFORM backup_control.fn_require_operator(p_project,p_user,'view');
 SELECT jsonb_build_object(
 'capabilities',(SELECT to_jsonb(capabilities) FROM backup_control.operators WHERE user_id=p_user),
 'capture_enabled',(SELECT capture_enabled FROM backup_control.binding),
 'devices',coalesce((SELECT jsonb_agg(x) FROM (
  SELECT id,label,created_at,revoked_at FROM backup_control.devices WHERE user_id=p_user ORDER BY created_at DESC LIMIT 30
 )x),'[]'::jsonb),
 'jobs',coalesce((SELECT jsonb_agg(x) FROM (
  SELECT j.id,j.device_id,j.action,
  CASE WHEN j.state='pending' AND j.expires_at<clock_timestamp() THEN 'expired' ELSE j.state END AS state,
  j.created_at,j.updated_at,j.expires_at,s.captured_at,s.bytes,s.runner_commit,
  (SELECT e.details->>'code' FROM backup_control.events e WHERE e.job_id=j.id AND e.event='failed' ORDER BY e.id DESC LIMIT 1) AS failure_code
  FROM backup_control.jobs j LEFT JOIN backup_control.sets s ON s.job_id=j.id WHERE j.user_id=p_user ORDER BY j.created_at DESC LIMIT 100
 )x),'[]'::jsonb),'rehearsal_enabled',false,'production_cutover_enabled',false) INTO result;
 RETURN result;
END
$fn$;
CREATE PROCEDURE backup_control.proc_operator_command(
 p_project text,p_user uuid,p_aal text,p_command text,p_input jsonb,INOUT p_result jsonb DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $proc$
DECLARE ticket text; device_row backup_control.devices; job_row backup_control.jobs;
 policy backup_control.binding; request_hash text; requested_id uuid; target_device uuid;
BEGIN
 IF jsonb_typeof(p_input) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
 IF p_command='pair' THEN
  PERFORM backup_control.fn_require_operator(p_project,p_user,'devices',coalesce(p_aal,'aal1'));
  IF (SELECT count(*) FROM backup_control.enrollments WHERE user_id=p_user AND consumed_at IS NULL AND expires_at>clock_timestamp())>=5
  OR p_input->>'label' IS NULL OR p_input->>'label' !~ '^[a-zA-Z0-9 _.-]{1,60}$'
  OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k<>'label') THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
  ticket:=replace(gen_random_uuid()::text,'-','')||replace(gen_random_uuid()::text,'-','');
  INSERT INTO backup_control.enrollments(ticket_hash,user_id,label,expires_at) VALUES(sha256(convert_to(ticket,'UTF8')),p_user,p_input->>'label',clock_timestamp()+interval '5 minutes');
  p_result:=jsonb_build_object('ticket',ticket,'expires_in',300);
 ELSIF p_command='revoke' THEN
  PERFORM backup_control.fn_require_operator(p_project,p_user,'devices',coalesce(p_aal,'aal1'));
  IF p_input->>'device_id' IS NULL OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k<>'device_id') THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
  UPDATE backup_control.devices SET revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE id=(p_input->>'device_id')::uuid AND user_id=p_user RETURNING * INTO device_row;
  IF device_row.id IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_DEVICE_REJECTED'; END IF;
  p_result:=jsonb_build_object('revoked',true);
 ELSIF p_command='capture' THEN
  PERFORM backup_control.fn_require_operator(p_project,p_user,'capture',coalesce(p_aal,'aal1'));
  IF EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('device_id','request_id'))
  OR p_input->>'device_id' IS NULL OR p_input->>'request_id' IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
  target_device:=(p_input->>'device_id')::uuid; requested_id:=(p_input->>'request_id')::uuid;
  SELECT * INTO device_row FROM backup_control.devices WHERE id=target_device AND user_id=p_user AND revoked_at IS NULL FOR UPDATE;
  IF device_row.id IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_DEVICE_REJECTED'; END IF;
  SELECT * INTO STRICT policy FROM backup_control.binding;
  IF NOT policy.capture_enabled THEN RAISE EXCEPTION USING MESSAGE='BACKUP_CAPTURE_DISABLED'; END IF;
  request_hash:=encode(sha256(convert_to(jsonb_build_object('user',p_user,'device',target_device,'action','capture','database',policy.database_id,'package',policy.package_id,'sha256',policy.package_sha256)::text,'UTF8')),'hex');
  INSERT INTO backup_control.jobs(user_id,device_id,request_id,request_digest,action,database_id,package_id,package_sha256)
  VALUES(p_user,target_device,requested_id,request_hash,'capture',policy.database_id,policy.package_id,policy.package_sha256) ON CONFLICT(user_id,request_id) DO NOTHING;
  SELECT * INTO STRICT job_row FROM backup_control.jobs WHERE user_id=p_user AND request_id=requested_id FOR UPDATE;
  IF job_row.request_digest<>request_hash THEN RAISE EXCEPTION USING MESSAGE='BACKUP_REQUEST_CHANGED'; END IF;
  p_result:=jsonb_build_object('job_id',job_row.id,'state',job_row.state,'expires_at',job_row.expires_at);
 ELSE RAISE EXCEPTION USING MESSAGE='BACKUP_OPERATION_REJECTED';
 END IF;
END
$proc$;
CREATE PROCEDURE backup_control.proc_agent_command(
 p_project text,p_command text,p_token text,p_input jsonb,INOUT p_result jsonb DEFAULT NULL)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,backup_control AS $proc$
DECLARE pair_row backup_control.enrollments; device_row backup_control.devices; job_row backup_control.jobs;
 operator_id uuid; event_name text; data jsonb; expected_state text; next_state text;
BEGIN
 PERFORM backup_control.fn_require_context(p_project);
 IF jsonb_typeof(p_input) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
 IF p_command='enroll' THEN
  IF p_token IS NULL OR p_token !~ '^[0-9a-f]{64}$' OR p_input->>'device_token' IS NULL
  OR p_input->>'device_token' !~ '^[0-9a-f]{64}$' OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k<>'device_token') THEN RAISE EXCEPTION USING MESSAGE='BACKUP_DEVICE_REJECTED'; END IF;
  SELECT * INTO pair_row FROM backup_control.enrollments WHERE ticket_hash=sha256(convert_to(p_token,'UTF8')) AND consumed_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE;
  IF pair_row.user_id IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_ENROLLMENT_REJECTED'; END IF;
  PERFORM backup_control.fn_require_operator(p_project,pair_row.user_id,'devices');
  INSERT INTO backup_control.devices(user_id,label,token_hash) VALUES(pair_row.user_id,pair_row.label,sha256(convert_to(p_input->>'device_token','UTF8'))) RETURNING * INTO device_row;
  UPDATE backup_control.enrollments SET consumed_at=clock_timestamp() WHERE ticket_hash=pair_row.ticket_hash;
  p_result:=jsonb_build_object('device_id',device_row.id,'label',device_row.label);
 ELSE
  IF p_input->>'device_id' IS NULL OR p_input->>'job_id' IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
  operator_id:=backup_control.fn_require_device(p_project,(p_input->>'device_id')::uuid,p_token);
  SELECT * INTO job_row FROM backup_control.jobs WHERE id=(p_input->>'job_id')::uuid AND device_id=(p_input->>'device_id')::uuid AND user_id=operator_id FOR UPDATE;
  IF job_row.id IS NULL THEN RAISE EXCEPTION USING MESSAGE='BACKUP_JOB_REJECTED'; END IF;
  IF p_command='claim' THEN
   IF NOT (SELECT capture_enabled FROM backup_control.binding) THEN RAISE EXCEPTION USING MESSAGE='BACKUP_CAPTURE_DISABLED'; END IF;
   IF EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('device_id','job_id')) THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
   IF job_row.state<>'pending' OR job_row.claimed_at IS NOT NULL OR job_row.expires_at<=clock_timestamp() THEN RAISE EXCEPTION USING MESSAGE='BACKUP_PERMIT_EXPIRED_OR_USED'; END IF;
   UPDATE backup_control.jobs SET state='running',claimed_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=job_row.id;
   INSERT INTO backup_control.events(job_id,event) VALUES(job_row.id,'started');
   p_result:=jsonb_build_object('job_id',job_row.id,'action',job_row.action,'database_id',job_row.database_id,'package_id',job_row.package_id,'package_sha256',job_row.package_sha256,'request_digest',job_row.request_digest);
  ELSIF p_command='status' THEN
   IF EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('device_id','job_id')) THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
   p_result:=jsonb_build_object('job_id',job_row.id,'action',job_row.action,'database_id',job_row.database_id,'package_id',job_row.package_id,'package_sha256',job_row.package_sha256,'request_digest',job_row.request_digest,'state',job_row.state);
  ELSIF p_command='event' THEN
   IF EXISTS(SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('device_id','job_id','event','data')) THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
   event_name:=p_input->>'event'; data:=coalesce(p_input->'data','{}'::jsonb);
   IF jsonb_typeof(data)<>'object' OR octet_length(data::text)>4096 THEN RAISE EXCEPTION USING MESSAGE='BACKUP_INPUT_INVALID'; END IF;
   IF event_name='captured' THEN
    expected_state:='running'; next_state:='captured';
    IF EXISTS(SELECT 1 FROM jsonb_object_keys(data) k WHERE k NOT IN ('captured_at','runner_commit','backup_sha256','baseline_sha256','pack_sha256','manifest_sha256','bytes'))
    OR data->>'runner_commit' IS NULL OR data->>'runner_commit' !~ '^[0-9a-f]{40}$'
    OR data->>'bytes' IS NULL OR data->>'bytes' !~ '^[1-9][0-9]{0,14}$' OR jsonb_typeof(data->'bytes')<>'number'
    OR data->>'captured_at' IS NULL OR data->>'captured_at' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$'
    OR NOT (data ?& ARRAY['backup_sha256','baseline_sha256','pack_sha256','manifest_sha256'])
    OR EXISTS(SELECT 1 FROM jsonb_each_text(data) e WHERE e.key IN ('backup_sha256','baseline_sha256','pack_sha256','manifest_sha256') AND (e.value IS NULL OR e.value !~ '^[0-9a-f]{64}$'))
    THEN RAISE EXCEPTION USING MESSAGE='BACKUP_RESULT_INVALID'; END IF;
   ELSIF event_name='awaiting_vault' THEN expected_state:='captured'; next_state:='awaiting_vault';
   ELSIF event_name='verified' THEN expected_state:='awaiting_vault'; next_state:='verified';
   ELSIF event_name='completed' THEN expected_state:='verified'; next_state:='completed';
   ELSIF event_name='failed' THEN
    expected_state:=job_row.state; next_state:='failed';
    IF job_row.state IN ('pending','completed','failed') OR data->>'code' IS NULL OR data->>'code' NOT IN ('CAPTURE_FAILED','PACK_FAILED','VAULT_COPY_FAILED','EXPORT_FAILED','CLEANUP_FAILED','LOCAL_STATE_INVALID','OPERATOR_CANCELLED')
    OR EXISTS(SELECT 1 FROM jsonb_object_keys(data) k WHERE k<>'code') THEN RAISE EXCEPTION USING MESSAGE='BACKUP_RESULT_INVALID'; END IF;
   ELSE RAISE EXCEPTION USING MESSAGE='BACKUP_OPERATION_REJECTED';
   END IF;
   IF job_row.state<>expected_state THEN RAISE EXCEPTION USING MESSAGE='BACKUP_STATE_REJECTED'; END IF;
   IF event_name NOT IN ('captured','failed') AND data<>'{}'::jsonb THEN RAISE EXCEPTION USING MESSAGE='BACKUP_RESULT_INVALID'; END IF;
   IF event_name='captured' THEN
    INSERT INTO backup_control.sets(job_id,captured_at,runner_commit,backup_sha256,baseline_sha256,pack_sha256,manifest_sha256,bytes)
    VALUES(job_row.id,(data->>'captured_at')::timestamptz,data->>'runner_commit',data->>'backup_sha256',data->>'baseline_sha256',data->>'pack_sha256',data->>'manifest_sha256',(data->>'bytes')::bigint);
   END IF;
   INSERT INTO backup_control.events(job_id,event,details) VALUES(job_row.id,event_name,data);
   UPDATE backup_control.jobs SET state=next_state,updated_at=clock_timestamp() WHERE id=job_row.id;
   p_result:=jsonb_build_object('accepted',true,'state',next_state,'recovery_verified',false);
  ELSE RAISE EXCEPTION USING MESSAGE='BACKUP_OPERATION_REJECTED';
  END IF;
 END IF;
END
$proc$;
DO $permissions$
DECLARE routine record;
BEGIN
 FOR routine IN SELECT p.oid::regprocedure::text AS signature FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='backup_control' LOOP
  EXECUTE format('REVOKE ALL ON ROUTINE %s FROM PUBLIC,anon,authenticated,service_role,sobae_backup_control_api',routine.signature);
  EXECUTE format('ALTER ROUTINE %s OWNER TO sobae_backup_control_owner',routine.signature);
 END LOOP;
END
$permissions$;
GRANT EXECUTE ON FUNCTION backup_control.fn_overview(text,uuid) TO sobae_backup_control_api;
GRANT EXECUTE ON PROCEDURE backup_control.proc_operator_command(text,uuid,text,text,jsonb,jsonb) TO sobae_backup_control_api;
GRANT EXECUTE ON PROCEDURE backup_control.proc_agent_command(text,text,text,jsonb,jsonb) TO sobae_backup_control_api;

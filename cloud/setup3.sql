-- منهاج — المرحلة ٣ و٤: الأدوار (مدير أعلى/مدير/مدرّس)، الاعتماد بالاسم، الدخول بالبصمة/الوجه (رمز جهاز قابل للإلغاء)،
-- النسخ الاحتياطي والاستعادة، تقارير الفترات ونشاط الطاقم. إضافة فقط: لا يحذف ولا يغيّر أي بيانات موجودة.
create extension if not exists pgcrypto with schema extensions;

create table if not exists mj_staff(id text primary key, usr text not null, name text not null, role text not null check (role in ('admin','teacher')),
  hash text not null, active boolean not null default true, created bigint, scope jsonb, note text);
create unique index if not exists mj_staff_usr_uq on mj_staff(lower(usr));
create table if not exists mj_devices(id text primary key, owner text not null, owner_kind text not null check (owner_kind in ('student','staff','admin')),
  label text, tok_hash text not null, consent_at timestamptz not null default now(), created timestamptz not null default now(), last_used timestamptz, revoked boolean not null default false);
create index if not exists mj_devices_owner on mj_devices(owner);
create table if not exists mj_backups(id bigserial primary key, label text, data jsonb not null, ts timestamptz not null default now(), by text);
alter table mj_staff enable row level security; alter table mj_devices enable row level security; alter table mj_backups enable row level security;
revoke all on mj_staff, mj_devices, mj_backups from anon, authenticated;
revoke all on sequence mj_backups_id_seq from anon, authenticated;

-- ---------- التحقق من الأدوار ----------
-- صيغ بيانات الاعتماد: كلمة مرور المدير الأعلى كما هي | st:<معرّف الطاقم>:<كلمة المرور> | dv:<معرّف الجهاز>:<رمز الجهاز>
create or replace function mj_ck_rank(p_pw text, p_min int) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare r int := 0; v_usr text; v_rl text; v_sc jsonb; st mj_staff; d mj_devices; a mj_admin; pw text := coalesce(p_pw,'');
begin
  if pw like 'dv:%' then
    select * into d from mj_devices where id = split_part(pw,':',2) and not revoked and owner_kind in ('admin','staff');
    if found and d.tok_hash = encode(digest(substr(pw, length(d.id)+5),'sha256'),'hex') then
      if d.owner_kind = 'admin' then select * into a from mj_admin where id = 1; if found then v_usr := a.usr; v_rl := 'super'; r := 3; end if;
      else select * into st from mj_staff where id = d.owner and active; if found then v_usr := st.usr; v_rl := st.role; r := case st.role when 'admin' then 2 else 1 end; v_sc := st.scope; end if; end if;
      if r > 0 then update mj_devices set last_used = now() where id = d.id; end if;
    end if;
  elsif pw like 'st:%' then
    select * into st from mj_staff where id = split_part(pw,':',2) and active;
    if found and st.hash = crypt(substr(pw, length(st.id)+5), st.hash) then v_usr := st.usr; v_rl := st.role; r := case st.role when 'admin' then 2 else 1 end; v_sc := st.scope; end if;
  end if;
  if r = 0 and pw not like 'dv:%' and pw not like 'st:%' then
    select * into a from mj_admin where id = 1;
    if found and a.hash = crypt(pw, a.hash) then v_usr := a.usr; v_rl := 'super'; r := 3; end if;
  end if;
  if r = 0 then perform pg_sleep(0.6); return false; end if;
  perform set_config('mj.actor', v_usr || '|' || v_rl, true);
  perform set_config('mj.scope', coalesce(v_sc::text, ''), true);
  return r >= p_min;
end $$;
create or replace function mj_ck_admin(p_pw text) returns boolean language sql security definer set search_path = public, extensions as $$ select mj_ck_rank(p_pw, 2) $$;

create or replace function mj_stu_pw(s mj_students, p_pw text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if coalesce(p_pw,'') like 'dv:%' then
    if exists(select 1 from mj_devices d where d.id = split_part(p_pw,':',2) and not d.revoked and d.owner_kind = 'student' and d.owner = s.id
        and d.tok_hash = encode(digest(substr(p_pw, length(d.id)+5),'sha256'),'hex')) then
      update mj_devices set last_used = now() where id = split_part(p_pw,':',2); return true; end if;
    return false;
  end if;
  return s.hash = crypt(coalesce(p_pw,''), s.hash);
end $$;

create or replace function mj_ck_who(p_who text, p_pw text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  if p_who = 'admin' then return mj_ck_rank(p_pw, 3); end if;
  select * into s from mj_students where id = p_who and active;
  if not found or not mj_stu_pw(s, p_pw) then perform pg_sleep(0.6); return false; end if;
  return true;
end $$;

-- المراقب الحالي في سجل التدقيق (يحدَّد أثناء التحقق من الاعتماد)
create or replace function mj_aud(p_action text, p_target text, p_detail jsonb) returns void language plpgsql security definer set search_path = public as $$
declare a text := current_setting('mj.actor', true);
begin
  if coalesce(a,'') = '' then
    insert into mj_audit(actor, actor_role, action, target, detail) select usr, 'super', p_action, p_target, p_detail from mj_admin where id = 1;
  else
    insert into mj_audit(actor, actor_role, action, target, detail) values (split_part(a,'|',1), split_part(a,'|',2), p_action, p_target, p_detail);
  end if;
end $$;
revoke execute on function mj_aud(text,text,jsonb), mj_ck_rank(text,int), mj_stu_pw(mj_students,text) from anon, authenticated, public;

-- نطاق المدرّس (مستويات/أقسام محددة؛ فارغ = الكل)
create or replace function mj_in_scope(p_id text) returns boolean language plpgsql security definer set search_path = public as $$
declare sc jsonb := nullif(current_setting('mj.scope', true), '')::jsonb; rl text := split_part(coalesce(current_setting('mj.actor', true),''),'|',2); s mj_students;
begin
  if rl <> 'teacher' or sc is null then return true; end if;
  select * into s from mj_students where id = p_id; if not found then return false; end if;
  if jsonb_array_length(coalesce(sc->'levels','[]'::jsonb)) = 0 and jsonb_array_length(coalesce(sc->'sections','[]'::jsonb)) = 0 then return true; end if;
  return (sc->'levels') ? coalesce(s.level,'') or (sc->'sections') ? coalesce(s.section,'');
end $$;
revoke execute on function mj_in_scope(text) from anon, authenticated, public;


-- ---------- النسخ الاحتياطية ----------
create or replace function mj_export(p_full boolean) returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object('app','minhaj','version',3,'at',now(),
    'students', coalesce((select jsonb_agg(to_jsonb(s)) from mj_students s),'[]'::jsonb),
    'staff', coalesce((select jsonb_agg(to_jsonb(s)) from mj_staff s),'[]'::jsonb),
    'state', coalesce((select jsonb_agg(to_jsonb(t)) from mj_state t),'[]'::jsonb),
    'fixes', coalesce((select data from mj_fixes where id = 1),'{}'::jsonb))
    || case when p_full then jsonb_build_object(
      'activity', coalesce((select jsonb_agg(to_jsonb(a)) from (select * from mj_activity order by id desc limit 20000) a),'[]'::jsonb),
      'audit', coalesce((select jsonb_agg(to_jsonb(a)) from (select * from mj_audit order by id desc limit 20000) a),'[]'::jsonb)) else '{}'::jsonb end $$;
create or replace function mj_take_snapshot(p_label text, p_by text) returns bigint language sql security definer set search_path = public as $$
  insert into mj_backups(label, data, by) values (p_label, mj_export(false), p_by) returning id $$;
create or replace function mj_snap_if_due() returns void language plpgsql security definer set search_path = public as $$
begin
  if not exists(select 1 from mj_backups where ts > now() - interval '24 hours') then perform mj_take_snapshot('تلقائية يومية', 'system'); end if;
end $$;
revoke execute on function mj_export(boolean), mj_take_snapshot(text,text), mj_snap_if_due() from anon, authenticated, public;

create or replace function mj_admin_snapshot(p_pw text, p_label text) returns bigint language plpgsql security definer set search_path = public as $$
declare i bigint;
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  i := mj_take_snapshot(left(coalesce(nullif(trim(p_label),''),'يدوية'),80), split_part(current_setting('mj.actor'),'|',1));
  perform mj_aud('backup.create', i::text, null); return i;
end $$;
create or replace function mj_admin_backup_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'label', label, 'ts', ts, 'by', by,
    'students', jsonb_array_length(data->'students'), 'state', jsonb_array_length(data->'state')) order by id desc) from mj_backups), '[]'::jsonb);
end $$;
create or replace function mj_admin_backup_get(p_pw text, p_id bigint) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  perform mj_aud('backup.export', coalesce(p_id::text,'live'), null);
  if p_id is null then return mj_export(true); end if;
  return (select data from mj_backups where id = p_id);
end $$;
-- الاستعادة: تُنشئ لقطة «قبل الاستعادة» أولاً، ثم تُحدّث/تُضيف فقط (لا حذف) ولا تمسّ سجل التدقيق ولا سجل النشاط
create or replace function mj_admin_restore(p_pw text, p_id bigint, p_data jsonb) returns jsonb language plpgsql security definer set search_path = public as $$
declare d jsonb := coalesce(p_data, (select data from mj_backups where id = p_id)); ns int; nt int; nf int := 0; pre bigint;
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  if d is null or d->>'app' <> 'minhaj' or jsonb_typeof(d->'students') <> 'array' then return jsonb_build_object('error','bad'); end if;
  pre := mj_take_snapshot('قبل الاستعادة', split_part(current_setting('mj.actor'),'|',1));
  insert into mj_students select * from jsonb_populate_recordset(null::mj_students, d->'students')
    on conflict (id) do update set name=excluded.name, usr=excluded.usr, hash=excluded.hash, secs=excluded.secs, surahs=excluded.surahs, books=excluded.books,
      created=excluded.created, sid=excluded.sid, level=excluded.level, section=excluded.section, active=excluded.active, photo=excluded.photo, note=excluded.note;
  get diagnostics ns = row_count;
  if jsonb_typeof(d->'staff') = 'array' then
    insert into mj_staff select * from jsonb_populate_recordset(null::mj_staff, d->'staff')
      on conflict (id) do update set usr=excluded.usr, name=excluded.name, role=excluded.role, hash=excluded.hash, active=excluded.active, created=excluded.created, scope=excluded.scope, note=excluded.note;
  end if;
  if jsonb_typeof(d->'state') = 'array' then
    insert into mj_state select * from jsonb_populate_recordset(null::mj_state, d->'state') on conflict (who) do update set data=excluded.data, updated=excluded.updated;
    get diagnostics nt = row_count;
  end if;
  if jsonb_typeof(d->'fixes') = 'object' then insert into mj_fixes(id,data) values (1, d->'fixes') on conflict (id) do update set data = excluded.data; nf := 1; end if;
  perform mj_aud('backup.restore', coalesce(p_id::text,'file'), jsonb_build_object('students', ns, 'state', nt, 'pre', pre));
  return jsonb_build_object('students', ns, 'state', nt, 'pre', pre);
exception when others then return jsonb_build_object('error', sqlerrm);
end $$;


-- ---------- الطاقم (مدير / مدرّس) ----------
create or replace function mj_login_staff(p_user text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare st mj_staff; cred text;
begin
  select * into st from mj_staff where lower(usr) = lower(coalesce(p_user,'')) and active limit 1;
  if not found then perform pg_sleep(0.6); return null; end if;
  cred := case when coalesce(p_pw,'') like 'dv:%' then p_pw else 'st:' || st.id || ':' || coalesce(p_pw,'') end;
  if not mj_ck_rank(cred, 1) or split_part(current_setting('mj.actor'),'|',1) <> st.usr then return null; end if;
  perform mj_aud('staff.login', st.id, null);
  return jsonb_build_object('id', st.id, 'user', st.usr, 'name', st.name, 'role', st.role, 'scope', st.scope);
end $$;
create or replace function mj_whoami(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,1) then return null; end if;
  return jsonb_build_object('role', split_part(current_setting('mj.actor'),'|',2), 'user', split_part(current_setting('mj.actor'),'|',1), 'scope', nullif(current_setting('mj.scope'),'')::jsonb);
end $$;
create or replace function mj_staff_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'user', usr, 'name', name, 'role', role, 'active', active, 'created', created, 'scope', scope, 'note', note,
    'last_login', (select max(ts) from mj_audit a where a.actor = mj_staff.usr and a.action = 'staff.login')) order by created nulls last, name) from mj_staff), '[]'::jsonb);
end $$;
create or replace function mj_staff_save(p_pw text, p_staff jsonb, p_spw text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id text := nullif(trim(coalesce(p_staff->>'id','')),''); v_usr text := trim(coalesce(p_staff->>'user','')); v_nm text := trim(coalesce(p_staff->>'name',''));
  v_rl text := coalesce(p_staff->>'role','teacher'); old mj_staff;
begin
  if not mj_ck_rank(p_pw,3) then return 'denied'; end if;
  if v_usr = '' or v_nm = '' or v_rl not in ('admin','teacher') then return 'invalid'; end if;
  if exists(select 1 from mj_students where lower(usr) = lower(v_usr)) or exists(select 1 from mj_admin where lower(usr) = lower(v_usr))
     or exists(select 1 from mj_staff where lower(usr) = lower(v_usr) and id is distinct from v_id) then return 'dup'; end if;
  select * into old from mj_staff where id = v_id;
  if found then
    update mj_staff set usr = v_usr, name = v_nm, role = v_rl, active = coalesce((p_staff->>'active')::boolean, active),
      scope = case when p_staff ? 'scope' then nullif(p_staff->'scope','null'::jsonb) else scope end, note = case when p_staff ? 'note' then p_staff->>'note' else note end where id = v_id;
    if length(coalesce(p_spw,'')) >= 6 then update mj_staff set hash = crypt(p_spw, gen_salt('bf',8)) where id = v_id; end if;
    perform mj_aud('staff.update', v_id, jsonb_build_object('name', v_nm, 'role', v_rl));
  else
    if length(coalesce(p_spw,'')) < 6 then return 'nopw'; end if;
    v_id := 's' || encode(gen_random_bytes(6),'hex');
    insert into mj_staff(id, usr, name, role, hash, active, created, scope, note) values (v_id, v_usr, v_nm, v_rl, crypt(p_spw, gen_salt('bf',8)), coalesce((p_staff->>'active')::boolean, true),
      (extract(epoch from now())*1000)::bigint, nullif(p_staff->'scope','null'::jsonb), p_staff->>'note');
    perform mj_aud('staff.create', v_id, jsonb_build_object('name', v_nm, 'role', v_rl));
  end if;
  return 'ok';
end $$;
create or replace function mj_staff_delete(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return false; end if;
  insert into mj_archive(kind, data) select 'staff', to_jsonb(s) from mj_staff s where id = p_id;
  update mj_devices set revoked = true where owner = p_id and owner_kind = 'staff';
  perform mj_aud('staff.delete', p_id, (select jsonb_build_object('name', name, 'role', role) from mj_staff where id = p_id));
  delete from mj_staff where id = p_id; return true;
end $$;

-- اعتماد المدرّس/المدير بالاسم: قراءة، حفظ، مراجعة، إتمام مقرر، تجاوز مستوى، نجاح اختبار، مساعدة
create or replace function mj_staff_approve(p_pw text, p_id text, p_kind text, p_item text, p_note text) returns boolean language plpgsql security definer set search_path = public as $$
declare a text;
begin
  if not mj_ck_rank(p_pw,1) then return false; end if;
  if p_kind not in ('read','memorized','reviewed','completed','level_passed','exam_passed','helped') or not exists(select 1 from mj_students where id = p_id) or not mj_in_scope(p_id) then return false; end if;
  a := current_setting('mj.actor');
  insert into mj_activity(student_id, kind, page, detail) values (p_id, 'approved', p_kind,
    jsonb_build_object('item', left(coalesce(p_item,''),120), 'note', left(coalesce(p_note,''),300), 'by', split_part(a,'|',1), 'role', split_part(a,'|',2)));
  perform mj_aud('approve', p_id, jsonb_build_object('kind', p_kind, 'item', left(coalesce(p_item,''),120)));
  return true;
end $$;


-- ---------- الدخول بالبصمة/الوجه: رمز جهاز عشوائي قابل للإلغاء (لا تُخزَّن أي بيانات بيومترية) ----------
create or replace function mj_dev_auth(p_owner text, p_pw text, p_dv boolean) returns text language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  if coalesce(p_pw,'') like 'dv:%' and not p_dv then return null; end if;
  if p_owner = 'admin' then if p_pw like 'st:%' then return null; end if; return case when mj_ck_rank(p_pw,3) then 'admin' end; end if;
  if p_owner like 'st:%' then
    if p_pw like 'dv:%' then if mj_ck_rank(p_pw,1) and exists(select 1 from mj_staff where id = substr(p_owner,4) and usr = split_part(current_setting('mj.actor'),'|',1)) then return 'staff'; end if; return null; end if;
    if p_pw like 'st:' || substr(p_owner,4) || ':%' and mj_ck_rank(p_pw,1) then return 'staff'; end if; return null;
  end if;
  select * into s from mj_students where id = p_owner and active;
  if found and mj_stu_pw(s, p_pw) then return 'student'; end if;
  return null;
end $$;
revoke execute on function mj_dev_auth(text,text,boolean) from anon, authenticated, public;

create or replace function mj_dev_register(p_owner text, p_pw text, p_label text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare k text := mj_dev_auth(p_owner, p_pw, false); did text; tok text;
begin
  if k is null then perform pg_sleep(0.6); return null; end if;
  did := 'd' || encode(gen_random_bytes(8),'hex'); tok := encode(gen_random_bytes(24),'hex');
  insert into mj_devices(id, owner, owner_kind, label, tok_hash) values (did, case when k = 'staff' then substr(p_owner,4) when k = 'admin' then 'admin' else p_owner end, k, left(coalesce(p_label,''),60), encode(digest(tok,'sha256'),'hex'));
  if k = 'student' then insert into mj_activity(student_id, kind, detail) values (p_owner, 'biometric_on', jsonb_build_object('label', left(coalesce(p_label,''),60)));
  else perform mj_aud('biometric.enable', p_owner, jsonb_build_object('label', left(coalesce(p_label,''),60))); end if;
  return jsonb_build_object('dev', did, 'tok', tok);
end $$;
create or replace function mj_dev_revoke_self(p_owner text, p_pw text, p_dev text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare k text := mj_dev_auth(p_owner, p_pw, true);
begin
  if k is null then return false; end if;
  update mj_devices set revoked = true where id = p_dev and owner = case when k = 'staff' then substr(p_owner,4) else p_owner end;
  if k = 'student' then insert into mj_activity(student_id, kind) values (p_owner, 'biometric_off'); else perform mj_aud('biometric.disable', p_owner, null); end if;
  return true;
end $$;
create or replace function mj_dev_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,2) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', d.id, 'owner', d.owner, 'kind', d.owner_kind, 'label', d.label, 'consent', d.consent_at, 'last_used', d.last_used, 'revoked', d.revoked,
    'name', coalesce((select name from mj_students where id = d.owner), (select name from mj_staff where id = d.owner), 'المدير الأعلى'),
    'sid', (select sid from mj_students where id = d.owner)) order by d.created desc) from mj_devices d where d.owner_kind <> 'student' or mj_in_scope(d.owner)), '[]'::jsonb);
end $$;
create or replace function mj_dev_revoke(p_pw text, p_dev text, p_owner text) returns integer language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not mj_ck_rank(p_pw,2) then return -1; end if;
  update mj_devices set revoked = true where not revoked and ((p_dev is not null and id = p_dev) or (p_dev is null and p_owner is not null and owner = p_owner)) and (owner_kind = 'student' or current_setting('mj.actor') like '%|super');
  get diagnostics n = row_count;
  perform mj_aud('biometric.revoke', coalesce(p_dev, p_owner), jsonb_build_object('n', n)); return n;
end $$;


-- ---------- إعادة تعريف دوال سابقة بالأدوار والنطاق ----------

create or replace function mj_login_student(p_id text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  select * into s from mj_students where id = p_id or lower(usr) = lower(p_id) or sid = upper(p_id) limit 1;
  if not found then perform pg_sleep(0.6); return null; end if;
  if not mj_stu_pw(s, p_pw) then perform pg_sleep(0.6); return null; end if;
  if not s.active then return jsonb_build_object('blocked', true); end if;
  insert into mj_activity(student_id, kind, detail) values (s.id, 'login', case when p_pw like 'dv:%' then '{"method":"biometric"}'::jsonb end);
  return jsonb_build_object('id', s.id, 'name', s.name, 'user', s.usr, 'secs', s.secs, 'surahs', s.surahs, 'books', s.books,
    'sid', s.sid, 'level', s.level, 'section', s.section, 'photo', s.photo, 'created', s.created);
end $$;

create or replace function mj_login_admin(p_user text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare a mj_admin;
begin
  select * into a from mj_admin where id = 1;
  if not found or (coalesce(p_pw,'') not like 'dv:%' and lower(a.usr) <> lower(coalesce(p_user,''))) or coalesce(p_pw,'') like 'st:%' or not mj_ck_rank(p_pw, 3) then perform pg_sleep(0.6); return null; end if;
  perform mj_aud('admin.login', null, case when p_pw like 'dv:%' then '{"method":"biometric"}'::jsonb end);
  perform mj_snap_if_due();
  return jsonb_build_object('user', a.usr, 'name', coalesce(a.name, a.usr));
end $$;

-- ---------- إدارة الطلاب (المدير الرئيسي) ----------
create or replace function mj_admin_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
declare wk text := to_char(current_date - 7, 'YYYY-MM-DD'); td text := to_char(current_date, 'YYYY-MM-DD');
begin
  if not mj_ck_rank(p_pw,1) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
      'id', s.id, 'name', s.name, 'user', s.usr, 'secs', s.secs, 'surahs', s.surahs, 'books', s.books, 'created', s.created,
      'sid', s.sid, 'level', s.level, 'section', s.section, 'active', s.active, 'photo', s.photo, 'note', s.note,
      'mem', (select count(*) from jsonb_object_keys(coalesce(t.data->'mem','{}'::jsonb))),
      'mins', coalesce((select round(sum(coalesce((v.value->>'secs')::numeric,0)) / 60) from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v), 0),
      'last', (select max(k) from jsonb_object_keys(coalesce(t.data->'days','{}'::jsonb)) k),
      'week_mins', coalesce((select round(sum(coalesce((v.value->>'secs')::numeric,0)) / 60) from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v where v.key >= wk), 0),
      'today_mins', coalesce((select round(sum(coalesce((v.value->>'secs')::numeric,0)) / 60) from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v where v.key = td), 0),
      'exams', coalesce(jsonb_array_length(case when jsonb_typeof(t.data->'exams') = 'array' then t.data->'exams' else '[]'::jsonb end), 0),
      'finished', (select count(*) from jsonb_object_keys(case when jsonb_typeof(t.data->'finished') = 'object' then t.data->'finished' else '{}'::jsonb end)),
      'last_login', (select max(a.ts) from mj_activity a where a.student_id = s.id and a.kind = 'login'),
      'logins', (select count(*) from mj_activity a where a.student_id = s.id and a.kind = 'login'),
      'synced', t.updated) order by s.created nulls last, s.name)
    from mj_students s left join mj_state t on t.who = s.id where mj_in_scope(s.id)), '[]'::jsonb);
end $$;

create or replace function mj_admin_dashboard(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
declare wk text := to_char(current_date - 7, 'YYYY-MM-DD');
begin
  if not mj_ck_rank(p_pw,1) then return null; end if;
  return (select jsonb_build_object(
    'total', count(*), 'active', count(*) filter (where s.active), 'inactive', count(*) filter (where not s.active),
    'logged_today', count(*) filter (where s.active and exists(select 1 from mj_activity a where a.student_id = s.id and a.kind = 'login' and a.ts >= date_trunc('day', now()))),
    'never_logged', count(*) filter (where not exists(select 1 from mj_activity a where a.student_id = s.id and a.kind = 'login')),
    'advancing', count(*) filter (where s.active and exists(select 1 from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v where v.key >= wk and coalesce((v.value->>'secs')::numeric,0) > 0)),
    'completed', count(*) filter (where jsonb_typeof(t.data->'finished') = 'object' and t.data->'finished' <> '{}'::jsonb))
    from mj_students s left join mj_state t on t.who = s.id where mj_in_scope(s.id));
end $$;

-- ---------- قراءة السجلات والإحصائيات (للمدير فقط) ----------
create or replace function mj_admin_activity(p_pw text, p_id text, p_limit int default 150, p_before bigint default null) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,1) or not mj_in_scope(p_id) then return null; end if;
  return coalesce((select jsonb_agg(r order by r.id desc) from (select id, kind, page, detail, ts from mj_activity
    where student_id = p_id and (p_before is null or id < p_before) order by id desc limit least(greatest(p_limit,1),500)) r), '[]'::jsonb);
end $$;

create or replace function mj_admin_log(p_pw text, p_action text, p_target text, p_detail jsonb) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,1) then return false; end if;
  if p_action not in ('admin.logout','view.student','view.dashboard','view.report','export.report','view.audit','view.page') then return false; end if;
  perform mj_aud(p_action, left(p_target, 80), case when length(coalesce(p_detail::text,'')) < 1500 then p_detail else null end); return true;
end $$;

create or replace function mj_admin_state(p_pw text, p_id text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,1) or not mj_in_scope(p_id) then return null; end if;
  return (select data from mj_state where who = p_id);
end $$;

create or replace function mj_admin_audit(p_pw text, p_limit int default 150, p_before bigint default null) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  return coalesce((select jsonb_agg(r order by r.id desc) from (select id, actor, actor_role, action, target, detail, ts from mj_audit
    where (p_before is null or id < p_before) order by id desc limit least(greatest(p_limit,1),500)) r), '[]'::jsonb);
end $$;

create or replace function mj_admin_save_student(p_pw text, p_student jsonb, p_spw text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id text := p_student->>'id'; v_usr text := trim(coalesce(p_student->>'user','')); v_nm text := trim(coalesce(p_student->>'name',''));
  old mj_students; ch text[] := '{}'; v_sid text;
begin
  if not mj_ck_admin(p_pw) then return 'denied'; end if;
  if v_id is null or v_nm = '' or v_usr = '' then return 'invalid'; end if;
  if exists(select 1 from mj_students where lower(mj_students.usr) = lower(v_usr) and id <> v_id) then return 'dup'; end if;
  if exists(select 1 from mj_admin where lower(mj_admin.usr) = lower(v_usr)) or exists(select 1 from mj_staff where lower(mj_staff.usr) = lower(v_usr)) then return 'dup'; end if;
  select * into old from mj_students where id = v_id;
  if found then
    if old.name <> v_nm then ch := array_append(ch, 'name'); end if;
    if old.usr <> v_usr then ch := array_append(ch, 'user'); end if;
    if p_student ? 'level' and coalesce(old.level,'') <> coalesce(p_student->>'level','') then ch := array_append(ch, 'level'); end if;
    if p_student ? 'section' and coalesce(old.section,'') <> coalesce(p_student->>'section','') then ch := array_append(ch, 'section'); end if;
    if p_student ? 'active' and old.active <> coalesce((p_student->>'active')::boolean, true) then ch := array_append(ch, 'active'); end if;
    if p_student ? 'photo' and coalesce(old.photo,'') <> coalesce(p_student->>'photo','') then ch := array_append(ch, 'photo'); end if;
    if (p_student ? 'secs' and old.secs is distinct from (p_student->'secs')) or (p_student ? 'surahs' and old.surahs is distinct from nullif(p_student->'surahs','null'::jsonb)) or (p_student ? 'books' and old.books is distinct from nullif(p_student->'books','null'::jsonb)) then ch := array_append(ch, 'permissions'); end if;
    update mj_students set name = v_nm, usr = v_usr,
      secs = case when p_student ? 'secs' then p_student->'secs' else secs end,
      surahs = case when p_student ? 'surahs' then nullif(p_student->'surahs','null'::jsonb) else surahs end,
      books = case when p_student ? 'books' then nullif(p_student->'books','null'::jsonb) else books end,
      level = case when p_student ? 'level' then nullif(p_student->>'level','') else level end,
      section = case when p_student ? 'section' then nullif(p_student->>'section','') else section end,
      active = case when p_student ? 'active' then coalesce((p_student->>'active')::boolean, true) else active end,
      photo = case when p_student ? 'photo' then nullif(p_student->>'photo','') else photo end,
      note = case when p_student ? 'note' then nullif(p_student->>'note','') else note end where id = v_id;
    if length(coalesce(p_spw,'')) >= 6 then update mj_students set hash = crypt(p_spw, gen_salt('bf', 8)) where id = v_id; ch := array_append(ch, 'password'); end if;
    perform mj_aud('student.update', v_id, jsonb_build_object('name', v_nm, 'changed', to_jsonb(ch)));
  else
    if length(coalesce(p_spw,'')) < 6 then return 'nopw'; end if;
    v_sid := nullif(upper(trim(coalesce(p_student->>'sid',''))),'');
    if v_sid is not null and exists(select 1 from mj_students where mj_students.sid = v_sid) then return 'dupsid'; end if;
    v_sid := coalesce(v_sid, 'S' || lpad(nextval('mj_sid_seq')::text, 4, '0'));
    insert into mj_students(id, name, usr, hash, secs, surahs, books, created, sid, level, section, active, photo, note)
      values (v_id, v_nm, v_usr, crypt(p_spw, gen_salt('bf', 8)), p_student->'secs', nullif(p_student->'surahs','null'::jsonb), nullif(p_student->'books','null'::jsonb),
        coalesce((p_student->>'created')::bigint, (extract(epoch from now())*1000)::bigint), v_sid, nullif(p_student->>'level',''), nullif(p_student->>'section',''),
        coalesce((p_student->>'active')::boolean, true), nullif(p_student->>'photo',''), nullif(p_student->>'note',''));
    perform mj_aud('student.create', v_id, jsonb_build_object('name', v_nm, 'sid', v_sid));
  end if;
  return 'ok';
end $$;

create or replace function mj_admin_set_creds(p_cur text, p_user text, p_new text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_rank(p_cur,3) or p_cur like 'dv:%' or p_cur like 'st:%' or length(trim(coalesce(p_user,''))) < 1 then return false; end if;
  if exists(select 1 from mj_students where lower(usr) = lower(trim(p_user))) then return false; end if;
  update mj_admin set usr = trim(p_user), name = trim(p_user) where id = 1;
  if length(coalesce(p_new,'')) >= 6 then update mj_admin set hash = crypt(p_new, gen_salt('bf', 8)) where id = 1; end if;
  perform mj_aud('admin.creds', null, jsonb_build_object('password', length(coalesce(p_new,'')) >= 6));
  return true;
end $$;

create or replace function mj_verify_admin(p_pw text) returns boolean language sql security definer set search_path = public as $$ select mj_ck_rank(p_pw, 1) $$;

-- ---------- تقارير الفترات ونشاط الطاقم ----------
create or replace function mj_admin_period(p_pw text, p_from date, p_to date) returns jsonb language plpgsql security definer set search_path = public as $$
declare f text := to_char(p_from,'YYYY-MM-DD'); t text := to_char(p_to,'YYYY-MM-DD'); ts1 timestamptz := p_from::timestamptz; ts2 timestamptz := (p_to + 1)::timestamptz;
begin
  if not mj_ck_rank(p_pw,1) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'sid', s.sid, 'name', s.name, 'level', s.level, 'section', s.section, 'active', s.active,
    'logins', (select count(*) from mj_activity a where a.student_id = s.id and a.kind = 'login' and a.ts >= ts1 and a.ts < ts2),
    'days', (select count(distinct a.ts::date) from mj_activity a where a.student_id = s.id and a.kind = 'login' and a.ts >= ts1 and a.ts < ts2),
    'mins', coalesce((select round(sum(coalesce((v.value->>'secs')::numeric,0))/60) from jsonb_each(coalesce(t0.data->'days','{}'::jsonb)) v where v.key >= f and v.key <= t), 0),
    'memorized', (select count(*) from mj_activity a where a.student_id = s.id and a.kind = 'memorized' and a.ts >= ts1 and a.ts < ts2),
    'exams', (select count(*) from mj_activity a where a.student_id = s.id and a.kind = 'exam' and a.ts >= ts1 and a.ts < ts2),
    'approvals', (select count(*) from mj_activity a where a.student_id = s.id and a.kind = 'approved' and a.ts >= ts1 and a.ts < ts2)) order by s.created nulls last, s.name)
    from mj_students s left join mj_state t0 on t0.who = s.id where mj_in_scope(s.id)), '[]'::jsonb);
end $$;
create or replace function mj_admin_staff_report(p_pw text, p_from date, p_to date) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw,3) then return null; end if;
  return coalesce((select jsonb_agg(r order by r.actions desc) from (
    select actor, actor_role as role, count(*) as actions, count(*) filter (where action in ('admin.login','staff.login')) as logins,
      count(*) filter (where action like 'student.%') as student_ops, count(*) filter (where action = 'approve') as approvals,
      count(*) filter (where action like 'view.%') as views, count(*) filter (where action like 'export.%') as exports, max(ts) as last_action
    from mj_audit where ts >= p_from::timestamptz and ts < (p_to + 1)::timestamptz group by actor, actor_role) r), '[]'::jsonb);
end $$;

grant execute on function mj_login_staff(text,text), mj_whoami(text), mj_staff_list(text), mj_staff_save(text,jsonb,text), mj_staff_delete(text,text), mj_staff_approve(text,text,text,text,text),
  mj_dev_register(text,text,text), mj_dev_revoke_self(text,text,text), mj_dev_list(text), mj_dev_revoke(text,text,text),
  mj_admin_snapshot(text,text), mj_admin_backup_list(text), mj_admin_backup_get(text,bigint), mj_admin_restore(text,bigint,jsonb),
  mj_admin_period(text,date,date), mj_admin_staff_report(text,date,date), mj_verify_admin(text), mj_login_student(text,text), mj_login_admin(text,text),
  mj_admin_list(text), mj_admin_dashboard(text), mj_admin_activity(text,text,int,bigint), mj_admin_log(text,text,text,jsonb), mj_admin_state(text,text),
  mj_admin_audit(text,int,bigint), mj_admin_save_student(text,jsonb,text), mj_admin_set_creds(text,text,text) to anon, authenticated;
revoke execute on function mj_ck_admin(text), mj_ck_who(text,text) from anon, authenticated, public;

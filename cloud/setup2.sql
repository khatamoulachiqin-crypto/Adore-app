-- منهاج — المرحلة ٢: ملف الطالب (رقم تعريفي، صورة، مستوى، قسم، حالة)، سجل النشاط، سجل التدقيق الإداري، لوحة الإحصائيات.
-- آمن لإعادة التشغيل: لا يحذف ولا يغيّر أي بيانات موجودة (حسابات الطلاب وكلمات مرورهم وتقدّمهم تبقى كما هي).
create extension if not exists pgcrypto with schema extensions;

-- ---------- أعمدة جديدة في جدول الطلاب (إضافة فقط) ----------
alter table mj_students add column if not exists sid text;
alter table mj_students add column if not exists level text;
alter table mj_students add column if not exists section text;
alter table mj_students add column if not exists active boolean not null default true;
alter table mj_students add column if not exists photo text;
alter table mj_students add column if not exists note text;
create sequence if not exists mj_sid_seq;
-- أرقام تعريفية للطلاب الحاليين (S0001…) بترتيب تسجيلهم؛ من لديه رقم لا يُمسّ
update mj_students s set sid = 'S' || lpad((o.rn + coalesce((select max(substr(sid,2)::int) from mj_students where sid ~ '^S[0-9]+$'),0))::text, 4, '0')
  from (select id, row_number() over (order by created nulls last, name) rn from mj_students where sid is null) o where s.id = o.id;
select setval('mj_sid_seq', greatest(coalesce((select max(substr(sid,2)::int) from mj_students where sid ~ '^S[0-9]+$'),0), 1));
create unique index if not exists mj_students_sid_uq on mj_students(sid);

-- ---------- سجل النشاط وسجل التدقيق وأرشيف المحذوفات ----------
create table if not exists mj_activity(id bigserial primary key, student_id text not null, kind text not null, page text, detail jsonb, ts timestamptz not null default now());
create index if not exists mj_activity_st on mj_activity(student_id, id desc);
create table if not exists mj_audit(id bigserial primary key, actor text not null, actor_role text, action text not null, target text, detail jsonb, ts timestamptz not null default now());
create index if not exists mj_audit_ts on mj_audit(id desc);
create table if not exists mj_archive(id bigserial primary key, kind text not null, data jsonb not null, ts timestamptz not null default now());
alter table mj_activity enable row level security; alter table mj_audit enable row level security; alter table mj_archive enable row level security;
revoke all on mj_activity, mj_audit, mj_archive from anon, authenticated;
revoke all on sequence mj_sid_seq, mj_activity_id_seq, mj_audit_id_seq, mj_archive_id_seq from anon, authenticated;

-- سجل التدقيق للإضافة فقط: لا تعديل ولا حذف ولا تفريغ
create or replace function mj_audit_guard() returns trigger language plpgsql as $$ begin raise exception 'سجل التدقيق للإضافة فقط'; end $$;
drop trigger if exists mj_audit_nomod on mj_audit; create trigger mj_audit_nomod before update or delete on mj_audit for each row execute function mj_audit_guard();
drop trigger if exists mj_audit_notrunc on mj_audit; create trigger mj_audit_notrunc before truncate on mj_audit for each statement execute function mj_audit_guard();

create or replace function mj_aud(p_action text, p_target text, p_detail jsonb) returns void language sql security definer set search_path = public as $$
  insert into mj_audit(actor, actor_role, action, target, detail) select usr, 'super', p_action, p_target, p_detail from mj_admin where id = 1 $$;
revoke execute on function mj_aud(text,text,jsonb) from anon, authenticated, public;

-- ---------- عامة ----------
create or replace function mj_public() returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'students', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'photo', photo, 'sid', sid) order by created nulls last, name) from mj_students where active), '[]'::jsonb),
    'fixes', coalesce((select data from mj_fixes where id = 1), '{}'::jsonb),
    'has_admin', exists(select 1 from mj_admin)) $$;

create or replace function mj_login_student(p_id text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  select * into s from mj_students where id = p_id or lower(usr) = lower(p_id) or sid = upper(p_id) limit 1;
  if not found then perform pg_sleep(0.6); return null; end if;
  if s.hash <> crypt(coalesce(p_pw,''), s.hash) then perform pg_sleep(0.6); return null; end if;
  if not s.active then return jsonb_build_object('blocked', true); end if;
  insert into mj_activity(student_id, kind) values (s.id, 'login');
  return jsonb_build_object('id', s.id, 'name', s.name, 'user', s.usr, 'secs', s.secs, 'surahs', s.surahs, 'books', s.books,
    'sid', s.sid, 'level', s.level, 'section', s.section, 'photo', s.photo, 'created', s.created);
end $$;

create or replace function mj_login_admin(p_user text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare a mj_admin;
begin
  select * into a from mj_admin where id = 1;
  if not found or lower(a.usr) <> lower(coalesce(p_user,'')) or a.hash <> crypt(coalesce(p_pw,''), a.hash) then perform pg_sleep(0.6); return null; end if;
  perform mj_aud('admin.login', null, null);
  return jsonb_build_object('user', a.usr, 'name', coalesce(a.name, a.usr));
end $$;

-- ---------- سجل نشاط الطالب (يرسله التطبيق) ----------
create or replace function mj_log_events(p_who text, p_pw text, p_events jsonb) returns integer language plpgsql security definer set search_path = public as $$
declare e jsonb; n int := 0; k text; t timestamptz;
begin
  if p_who = 'admin' or not mj_ck_who(p_who, p_pw) or jsonb_typeof(p_events) <> 'array' then return -1; end if;
  for e in select * from jsonb_array_elements(p_events) limit 60 loop
    k := e->>'k'; if k is null or k not in ('logout','page','read','memorized','reviewed','skipped','exam','completed','passed','helped','attempts','heartbeat') then continue; end if;
    t := case when (e->>'t') ~ '^[0-9]{10,13}$' and abs(extract(epoch from now()) - (e->>'t')::numeric/1000) < 604800 then to_timestamp((e->>'t')::numeric/1000) else now() end;
    insert into mj_activity(student_id, kind, page, detail, ts) values (p_who, k, left(e->>'p', 80), case when length(coalesce((e->'d')::text,'')) < 3000 then e->'d' else null end, t);
    n := n + 1;
  end loop;
  return n;
end $$;

-- ---------- إدارة الطلاب (المدير الرئيسي) ----------
create or replace function mj_admin_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
declare wk text := to_char(current_date - 7, 'YYYY-MM-DD'); td text := to_char(current_date, 'YYYY-MM-DD');
begin
  if not mj_ck_admin(p_pw) then return null; end if;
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
    from mj_students s left join mj_state t on t.who = s.id), '[]'::jsonb);
end $$;

create or replace function mj_admin_save_student(p_pw text, p_student jsonb, p_spw text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id text := p_student->>'id'; v_usr text := trim(coalesce(p_student->>'user','')); v_nm text := trim(coalesce(p_student->>'name',''));
  old mj_students; ch text[] := '{}'; v_sid text;
begin
  if not mj_ck_admin(p_pw) then return 'denied'; end if;
  if v_id is null or v_nm = '' or v_usr = '' then return 'invalid'; end if;
  if exists(select 1 from mj_students where lower(mj_students.usr) = lower(v_usr) and id <> v_id) then return 'dup'; end if;
  if exists(select 1 from mj_admin where lower(mj_admin.usr) = lower(v_usr)) then return 'dup'; end if;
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

create or replace function mj_admin_delete_student(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  insert into mj_archive(kind, data) select 'student', to_jsonb(s) from mj_students s where id = p_id;
  insert into mj_archive(kind, data) select 'state', to_jsonb(t) from mj_state t where who = p_id;
  perform mj_aud('student.delete', p_id, (select jsonb_build_object('name', name, 'sid', sid) from mj_students where id = p_id));
  delete from mj_students where id = p_id; delete from mj_state where who = p_id; return true;
end $$;

create or replace function mj_admin_reset_state(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  insert into mj_archive(kind, data) select 'state', to_jsonb(t) from mj_state t where who = p_id;
  perform mj_aud('student.reset', p_id, null);
  delete from mj_state where who = p_id; return true;
end $$;

create or replace function mj_admin_set_creds(p_cur text, p_user text, p_new text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_admin(p_cur) or length(trim(coalesce(p_user,''))) < 1 then return false; end if;
  if exists(select 1 from mj_students where lower(usr) = lower(trim(p_user))) then return false; end if;
  update mj_admin set usr = trim(p_user), name = trim(p_user) where id = 1;
  if length(coalesce(p_new,'')) >= 6 then update mj_admin set hash = crypt(p_new, gen_salt('bf', 8)) where id = 1; end if;
  perform mj_aud('admin.creds', null, jsonb_build_object('password', length(coalesce(p_new,'')) >= 6));
  return true;
end $$;

create or replace function mj_save_fixes(p_pw text, p_data jsonb) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  insert into mj_fixes(id, data) values (1, coalesce(p_data,'{}')) on conflict (id) do update set data = excluded.data;
  perform mj_aud('fixes.save', null, jsonb_build_object('books', (select count(*) from jsonb_object_keys(coalesce(p_data,'{}')))));
  return true;
end $$;

-- ---------- قراءة السجلات والإحصائيات (للمدير فقط) ----------
create or replace function mj_admin_activity(p_pw text, p_id text, p_limit int default 150, p_before bigint default null) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return null; end if;
  return coalesce((select jsonb_agg(r order by r.id desc) from (select id, kind, page, detail, ts from mj_activity
    where student_id = p_id and (p_before is null or id < p_before) order by id desc limit least(greatest(p_limit,1),500)) r), '[]'::jsonb);
end $$;

create or replace function mj_admin_audit(p_pw text, p_limit int default 150, p_before bigint default null) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return null; end if;
  return coalesce((select jsonb_agg(r order by r.id desc) from (select id, actor, actor_role, action, target, detail, ts from mj_audit
    where (p_before is null or id < p_before) order by id desc limit least(greatest(p_limit,1),500)) r), '[]'::jsonb);
end $$;

create or replace function mj_admin_log(p_pw text, p_action text, p_target text, p_detail jsonb) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  if p_action not in ('admin.logout','view.student','view.dashboard','view.report','export.report','view.audit','view.page') then return false; end if;
  perform mj_aud(p_action, left(p_target, 80), case when length(coalesce(p_detail::text,'')) < 1500 then p_detail else null end); return true;
end $$;

create or replace function mj_admin_dashboard(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
declare wk text := to_char(current_date - 7, 'YYYY-MM-DD');
begin
  if not mj_ck_admin(p_pw) then return null; end if;
  return (select jsonb_build_object(
    'total', count(*), 'active', count(*) filter (where s.active), 'inactive', count(*) filter (where not s.active),
    'logged_today', count(*) filter (where s.active and exists(select 1 from mj_activity a where a.student_id = s.id and a.kind = 'login' and a.ts >= date_trunc('day', now()))),
    'never_logged', count(*) filter (where not exists(select 1 from mj_activity a where a.student_id = s.id and a.kind = 'login')),
    'advancing', count(*) filter (where s.active and exists(select 1 from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v where v.key >= wk and coalesce((v.value->>'secs')::numeric,0) > 0)),
    'completed', count(*) filter (where jsonb_typeof(t.data->'finished') = 'object' and t.data->'finished' <> '{}'::jsonb))
    from mj_students s left join mj_state t on t.who = s.id);
end $$;

grant execute on function mj_public(), mj_login_student(text,text), mj_login_admin(text,text), mj_log_events(text,text,jsonb), mj_admin_list(text),
  mj_admin_save_student(text,jsonb,text), mj_admin_delete_student(text,text), mj_admin_reset_state(text,text), mj_admin_set_creds(text,text,text), mj_save_fixes(text,jsonb),
  mj_admin_activity(text,text,int,bigint), mj_admin_audit(text,int,bigint), mj_admin_log(text,text,text,jsonb), mj_admin_dashboard(text) to anon, authenticated;

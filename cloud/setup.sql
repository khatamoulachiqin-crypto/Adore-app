-- منهاج: قاعدة البيانات المشتركة (الصق هذا الملف كاملاً في Supabase ← SQL Editor ← Run)
-- التحقق من كلمات المرور يتم داخل الخادم (bcrypt)، ولا يستطيع أحد قراءة الجداول مباشرة؛ الوصول فقط عبر الدوال أدناه.
create extension if not exists pgcrypto with schema extensions;

create table if not exists mj_admin   (id int primary key default 1 check (id = 1), usr text not null, name text, hash text not null);
create table if not exists mj_students(id text primary key, name text not null, usr text not null unique, hash text not null, secs jsonb, surahs jsonb, books jsonb, created bigint);
create table if not exists mj_state   (who text primary key, data jsonb not null, updated timestamptz default now());
create table if not exists mj_fixes   (id int primary key default 1 check (id = 1), data jsonb not null default '{}');
alter table mj_admin enable row level security;
alter table mj_students enable row level security;
alter table mj_state enable row level security;
alter table mj_fixes enable row level security;
revoke all on mj_admin, mj_students, mj_state, mj_fixes from anon, authenticated;

-- ---------- دوال داخلية ----------
create or replace function mj_ck_admin(p_pw text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare ok boolean;
begin
  select (hash = crypt(coalesce(p_pw,''), hash)) into ok from mj_admin where id = 1;
  if not coalesce(ok,false) then perform pg_sleep(0.6); end if;
  return coalesce(ok,false);
end $$;

create or replace function mj_ck_who(p_who text, p_pw text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare ok boolean;
begin
  if p_who = 'admin' then return mj_ck_admin(p_pw); end if;
  select (hash = crypt(coalesce(p_pw,''), hash)) into ok from mj_students where id = p_who;
  if not coalesce(ok,false) then perform pg_sleep(0.6); end if;
  return coalesce(ok,false);
end $$;

-- ---------- عامة ----------
create or replace function mj_status() returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object('has_admin', exists(select 1 from mj_admin)) $$;

create or replace function mj_bootstrap(p_user text, p_pw text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if exists(select 1 from mj_admin) or length(coalesce(p_pw,'')) < 6 or length(coalesce(p_user,'')) < 1 then return false; end if;
  insert into mj_admin(id, usr, name, hash) values (1, p_user, p_user, crypt(p_pw, gen_salt('bf', 8)));
  insert into mj_fixes(id, data) values (1, '{}') on conflict do nothing;
  return true;
end $$;

create or replace function mj_public() returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'students', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name) order by created nulls last, name) from mj_students), '[]'::jsonb),
    'fixes', coalesce((select data from mj_fixes where id = 1), '{}'::jsonb),
    'has_admin', exists(select 1 from mj_admin)) $$;

create or replace function mj_login_student(p_id text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  select * into s from mj_students where id = p_id or lower(usr) = lower(p_id) limit 1;
  if not found then perform pg_sleep(0.6); return null; end if;
  if s.hash <> crypt(coalesce(p_pw,''), s.hash) then perform pg_sleep(0.6); return null; end if;
  return jsonb_build_object('id', s.id, 'name', s.name, 'user', s.usr, 'secs', s.secs, 'surahs', s.surahs, 'books', s.books);
end $$;

create or replace function mj_login_admin(p_user text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare a mj_admin;
begin
  select * into a from mj_admin where id = 1;
  if not found or lower(a.usr) <> lower(coalesce(p_user,'')) or a.hash <> crypt(coalesce(p_pw,''), a.hash) then perform pg_sleep(0.6); return null; end if;
  return jsonb_build_object('user', a.usr, 'name', coalesce(a.name, a.usr));
end $$;

create or replace function mj_verify_admin(p_pw text) returns boolean language sql security definer set search_path = public as $$
  select mj_ck_admin(p_pw) $$;

-- ---------- حالة المستخدم (مزامنة) ----------
create or replace function mj_get_state(p_who text, p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
declare d jsonb;
begin
  if not mj_ck_who(p_who, p_pw) then return null; end if;
  select data into d from mj_state where who = p_who;
  return d;
end $$;

create or replace function mj_put_state(p_who text, p_pw text, p_data jsonb) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_who(p_who, p_pw) then return false; end if;
  insert into mj_state(who, data, updated) values (p_who, p_data, now())
    on conflict (who) do update set data = excluded.data, updated = now();
  return true;
end $$;

-- ---------- المدير ----------
create or replace function mj_admin_list(p_pw text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
      'id', s.id, 'name', s.name, 'user', s.usr, 'secs', s.secs, 'surahs', s.surahs, 'books', s.books, 'created', s.created,
      'mem', (select count(*) from jsonb_object_keys(coalesce(t.data->'mem','{}'::jsonb))),
      'mins', coalesce((select round(sum(coalesce((v.value->>'secs')::numeric,0)) / 60) from jsonb_each(coalesce(t.data->'days','{}'::jsonb)) v), 0),
      'last', (select max(k) from jsonb_object_keys(coalesce(t.data->'days','{}'::jsonb)) k),
      'exams', coalesce(jsonb_array_length(case when jsonb_typeof(t.data->'exams') = 'array' then t.data->'exams' else '[]'::jsonb end), 0),
      'synced', t.updated) order by s.created nulls last, s.name)
    from mj_students s left join mj_state t on t.who = s.id), '[]'::jsonb);
end $$;

create or replace function mj_admin_state(p_pw text, p_id text) returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return null; end if;
  return (select data from mj_state where who = p_id);
end $$;

create or replace function mj_admin_save_student(p_pw text, p_student jsonb, p_spw text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare sid text := p_student->>'id'; v_usr text := trim(coalesce(p_student->>'user','')); v_nm text := trim(coalesce(p_student->>'name',''));
begin
  if not mj_ck_admin(p_pw) then return 'denied'; end if;
  if sid is null or v_nm = '' or v_usr = '' then return 'invalid'; end if;
  if exists(select 1 from mj_students where lower(mj_students.usr) = lower(v_usr) and id <> sid) then return 'dup'; end if;
  if exists(select 1 from mj_admin where lower(mj_admin.usr) = lower(v_usr)) then return 'dup'; end if;
  if exists(select 1 from mj_students where id = sid) then
    update mj_students set name = v_nm, usr = v_usr, secs = p_student->'secs', surahs = nullif(p_student->'surahs','null'::jsonb), books = nullif(p_student->'books','null'::jsonb) where id = sid;
    if length(coalesce(p_spw,'')) >= 6 then update mj_students set hash = crypt(p_spw, gen_salt('bf', 8)) where id = sid; end if;
  else
    if length(coalesce(p_spw,'')) < 6 then return 'nopw'; end if;
    insert into mj_students(id, name, usr, hash, secs, surahs, books, created)
      values (sid, v_nm, v_usr, crypt(p_spw, gen_salt('bf', 8)), p_student->'secs', nullif(p_student->'surahs','null'::jsonb), nullif(p_student->'books','null'::jsonb), coalesce((p_student->>'created')::bigint, (extract(epoch from now())*1000)::bigint));
  end if;
  return 'ok';
end $$;

create or replace function mj_admin_delete_student(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  delete from mj_students where id = p_id; delete from mj_state where who = p_id; return true;
end $$;

create or replace function mj_admin_reset_state(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  delete from mj_state where who = p_id; return true;
end $$;

create or replace function mj_admin_set_creds(p_cur text, p_user text, p_new text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_admin(p_cur) or length(trim(coalesce(p_user,''))) < 1 then return false; end if;
  if exists(select 1 from mj_students where lower(usr) = lower(trim(p_user))) then return false; end if;
  update mj_admin set usr = trim(p_user), name = trim(p_user) where id = 1;
  if length(coalesce(p_new,'')) >= 6 then update mj_admin set hash = crypt(p_new, gen_salt('bf', 8)) where id = 1; end if;
  return true;
end $$;

create or replace function mj_save_fixes(p_pw text, p_data jsonb) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_admin(p_pw) then return false; end if;
  insert into mj_fixes(id, data) values (1, coalesce(p_data,'{}')) on conflict (id) do update set data = excluded.data; return true;
end $$;

grant execute on function mj_status(), mj_bootstrap(text,text), mj_public(), mj_login_student(text,text), mj_login_admin(text,text), mj_verify_admin(text),
  mj_get_state(text,text), mj_put_state(text,text,jsonb), mj_admin_list(text), mj_admin_state(text,text), mj_admin_save_student(text,jsonb,text),
  mj_admin_delete_student(text,text), mj_admin_reset_state(text,text), mj_admin_set_creds(text,text,text), mj_save_fixes(text,jsonb) to anon, authenticated;
revoke execute on function mj_ck_admin(text), mj_ck_who(text,text) from anon, authenticated, public;

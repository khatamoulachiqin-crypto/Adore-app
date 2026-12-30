-- منهاج — المرحلة ٦ب: «مجالس البخاري» (نظام تعليمي فرعي داخل التطبيق).
-- إضافة فقط: جداول جديدة ودوال جديدة، لا تمسّ أي جدول أو بيانات موجودة، ولا تغيّر معرّفات الطلاب.
-- شغّله مرة واحدة في Supabase ← SQL Editor بعد setup.sql … setup5.sql.
--
-- النموذج:
--   mj_maj        : وثيقة واحدة (id=1) بالمنهج: المستويات والمواد والكتب والدروس والمدرسون (يكتبها المدير فقط).
--   mj_maj_stu    : تخصيص كل طالب (المستوى والمواد والكتب والدروس المفتوحة والتكرار وشروط النجاح والملاحظات والاعتماد).
--                   المشاركة نفسها = الحقل secs.majalis في mj_students (يضبطه المدير من ملف الطالب).
--   mj_maj_files  : ملفات الدروس (PDF/صور/صوت) تُرفع بواسطة المدير، وتُقرأ لمن له الصلاحية فقط.
--   تقدّم الطالب (التكرارات وتواريخها والاختبارات والتسجيلات النصية والمراجعات) يُحفظ في حالة الطالب mj_state.data.maj
--   ويقرؤه المدير/المدرّس بدالة mj_admin_state الموجودة (ضمن نطاق المدرّس).
-- لا حذف: تُخفى العناصر ولا تُمحى.

create table if not exists mj_maj(id int primary key default 1 check (id = 1), cfg jsonb not null default '{}'::jsonb, updated timestamptz not null default now());
create table if not exists mj_maj_stu(student_id text primary key, data jsonb not null default '{}'::jsonb, updated timestamptz not null default now());
create table if not exists mj_maj_files(id text primary key, name text not null default '', kind text not null default 'file', data text not null, by_name text, created timestamptz not null default now());
alter table mj_maj enable row level security; alter table mj_maj_stu enable row level security; alter table mj_maj_files enable row level security;
revoke all on mj_maj, mj_maj_stu, mj_maj_files from anon, authenticated;
insert into mj_maj(id, cfg) values (1, '{}'::jsonb) on conflict (id) do nothing;

-- مشاركة الطالب؟ (يُقرأ من secs.majalis)
create or replace function mj_maj_on(p_id text) returns boolean language sql security definer set search_path = public as $$
  select coalesce((select secs->>'majalis' from mj_students where id = p_id and active), '') = 'true' $$;
revoke execute on function mj_maj_on(text) from anon, authenticated, public;

-- للطالب المشارك: تخصيصه + المنهج المحصور في كتبه (ودروسه المفتوحة إن كان الوضع يدوياً). غير المشارك لا يحصل على شيء.
create or replace function mj_maj_me(p_who text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students; d jsonb; c jsonb; bk jsonb; op jsonb; man boolean;
begin
  select * into s from mj_students where id = p_who and active;
  if not found or not mj_stu_pw(s, p_pw) then perform pg_sleep(0.6); return null; end if;
  if not mj_maj_on(p_who) then return jsonb_build_object('on', false); end if;
  select data into d from mj_maj_stu where student_id = p_who; d := coalesce(d, '{}'::jsonb);
  select cfg into c from mj_maj where id = 1; c := coalesce(c, '{}'::jsonb);
  bk := coalesce(d->'books', '[]'::jsonb); op := coalesce(d->'open', '[]'::jsonb); man := coalesce(d->>'mode','seq') = 'manual';
  return jsonb_build_object('on', true, 'stu', d,
    'cfg', jsonb_build_object(
      'levels', coalesce(c->'levels','[]'::jsonb),
      'teachers', coalesce(c->'teachers','[]'::jsonb),
      'subjects', coalesce((select jsonb_agg(x) from jsonb_array_elements(coalesce(c->'subjects','[]'::jsonb)) x where (d->'subjects') ? (x->>'id')), '[]'::jsonb),
      'books', coalesce((select jsonb_agg(x) from jsonb_array_elements(coalesce(c->'books','[]'::jsonb)) x where bk ? (x->>'id') and coalesce(x->>'off','') <> 'true'), '[]'::jsonb),
      'lessons', coalesce((select jsonb_agg(x) from jsonb_array_elements(coalesce(c->'lessons','[]'::jsonb)) x
          where bk ? (x->>'book') and coalesce(x->>'off','') <> 'true' and (not man or op ? (x->>'id'))), '[]'::jsonb)));
end $$;

-- للمدير/المدرّس: المنهج الكامل + كل التخصيصات (المدرّس ضمن نطاقه)
create or replace function mj_maj_admin_get(p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_rank(p_pw, 1) then return null; end if;
  return jsonb_build_object('cfg', coalesce((select cfg from mj_maj where id = 1), '{}'::jsonb),
    'stu', coalesce((select jsonb_object_agg(student_id, data) from mj_maj_stu where mj_in_scope(student_id)), '{}'::jsonb),
    'rank', case when mj_ck_rank(p_pw, 2) then 2 else 1 end);
end $$;

-- حفظ المنهج: للمدير فقط
create or replace function mj_maj_save_cfg(p_pw text, p_cfg jsonb) returns text language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_rank(p_pw, 2) then return 'denied'; end if;
  if p_cfg is null or jsonb_typeof(p_cfg) <> 'object' or length(p_cfg::text) > 4000000 then return 'invalid'; end if;
  insert into mj_maj(id, cfg) values (1, p_cfg) on conflict (id) do update set cfg = excluded.cfg, updated = now();
  perform mj_aud('maj.cfg', null, jsonb_build_object('lessons', jsonb_array_length(coalesce(p_cfg->'lessons','[]'::jsonb)), 'books', jsonb_array_length(coalesce(p_cfg->'books','[]'::jsonb))));
  return 'ok';
end $$;

-- حفظ تخصيص طالب: للمدير والمدرّس (ضمن نطاقه). لا يملك الطالب أي دالة كتابة هنا.
create or replace function mj_maj_save_stu(p_pw text, p_id text, p_data jsonb) returns text language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_rank(p_pw, 1) then return 'denied'; end if;
  if not mj_in_scope(p_id) or not exists(select 1 from mj_students where id = p_id) then return 'scope'; end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' or length(p_data::text) > 400000 then return 'invalid'; end if;
  insert into mj_maj_stu(student_id, data) values (p_id, p_data) on conflict (student_id) do update set data = excluded.data, updated = now();
  perform mj_aud('maj.stu', p_id, jsonb_build_object('level', p_data->>'level', 'mode', p_data->>'mode'));
  return 'ok';
end $$;

-- ملفات الدروس
create or replace function mj_maj_file_put(p_pw text, p_id text, p_name text, p_kind text, p_data text) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_by text;
begin
  if not mj_ck_rank(p_pw, 2) then return 'denied'; end if;
  if coalesce(p_id,'') = '' or length(coalesce(p_data,'')) < 10 or length(p_data) > 12000000 then return 'invalid'; end if;
  v_by := split_part(coalesce(current_setting('mj.actor', true), ''), '|', 1);
  insert into mj_maj_files(id, name, kind, data, by_name) values (p_id, left(coalesce(p_name,''),200), left(coalesce(p_kind,'file'),20), p_data, nullif(v_by,''))
  on conflict (id) do update set name = excluded.name, kind = excluded.kind, data = excluded.data;
  perform mj_aud('maj.file', p_id, jsonb_build_object('name', left(coalesce(p_name,''),200), 'kind', p_kind));
  return 'ok';
end $$;

create or replace function mj_maj_file_get(p_who text, p_pw text, p_id text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students; d jsonb; c jsonb; ok boolean := false; f mj_maj_files;
begin
  if coalesce(p_who,'') in ('', 'staff') then
    if not mj_ck_rank(p_pw, 1) then return null; end if; ok := true;
  else
    select * into s from mj_students where id = p_who and active;
    if not found or not mj_stu_pw(s, p_pw) or not mj_maj_on(p_who) then return null; end if;
    select data into d from mj_maj_stu where student_id = p_who; d := coalesce(d, '{}'::jsonb);
    select cfg into c from mj_maj where id = 1; c := coalesce(c, '{}'::jsonb);
    ok := exists(select 1 from jsonb_array_elements(coalesce(c->'lessons','[]'::jsonb)) x
      where (x->>'audio' = p_id or x->>'pdf' = p_id or x->>'img' = p_id) and (d->'books') ? (x->>'book')
        and (coalesce(d->>'mode','seq') <> 'manual' or (d->'open') ? (x->>'id')));
  end if;
  if not ok then return null; end if;
  select * into f from mj_maj_files where id = p_id; if not found then return null; end if;
  return jsonb_build_object('id', f.id, 'name', f.name, 'kind', f.kind, 'data', f.data);
end $$;

grant execute on function mj_maj_me(text,text), mj_maj_admin_get(text), mj_maj_save_cfg(text,jsonb), mj_maj_save_stu(text,text,jsonb),
  mj_maj_file_put(text,text,text,text,text), mj_maj_file_get(text,text,text) to anon, authenticated;

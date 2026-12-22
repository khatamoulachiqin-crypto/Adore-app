-- منهاج — المرحلة ٦: الدروس المسائية (دروس نصية يضيفها المدير/المدرّس وتظهر في لوحة الطلاب المخصَّص لهم القسم). إضافة فقط، لا يمسّ أي بيانات موجودة.
create table if not exists mj_lessons(id text primary key, title text not null, subject text not null default '', body text not null,
  by_name text, archived boolean not null default false, created timestamptz not null default now(), updated timestamptz not null default now());
create index if not exists mj_lessons_created on mj_lessons(created desc);
alter table mj_lessons enable row level security;
revoke all on mj_lessons from anon, authenticated;

-- قائمة الدروس: للموظفين (مدير/مدرّس) كلها، وللطالب فقط إن خُصِّص له القسم (secs.evening = true)
create or replace function mj_lessons_list(p_who text, p_pw text) returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare s mj_students;
begin
  if coalesce(p_who,'') in ('', 'staff') then
    if not mj_ck_rank(p_pw, 1) then return null; end if;
  else
    select * into s from mj_students where id = p_who and active;
    if not found or not mj_stu_pw(s, p_pw) then perform pg_sleep(0.6); return null; end if;
    if coalesce(s.secs->>'evening','') <> 'true' then return '[]'::jsonb; end if;
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'title', title, 'subject', subject, 'body', body, 'by', by_name, 'created', created, 'updated', updated) order by created desc)
    from mj_lessons where not archived), '[]'::jsonb);
end $$;

create or replace function mj_lesson_save(p_pw text, p_lesson jsonb) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id text := nullif(trim(coalesce(p_lesson->>'id','')),''); v_t text := trim(coalesce(p_lesson->>'title','')); v_s text := trim(coalesce(p_lesson->>'subject','')); v_b text := trim(coalesce(p_lesson->>'body',''));
  v_by text;
begin
  if not mj_ck_rank(p_pw, 1) then return 'denied'; end if;
  if v_t = '' or v_b = '' or length(v_b) > 200000 or length(v_t) > 200 or length(v_s) > 80 then return 'invalid'; end if;
  v_by := split_part(coalesce(current_setting('mj.actor', true), ''), '|', 1);
  if v_id is null then v_id := 'l' || encode(gen_random_bytes(6),'hex'); end if;
  insert into mj_lessons(id, title, subject, body, by_name) values (v_id, left(v_t,200), left(v_s,80), v_b, nullif(v_by,''))
  on conflict (id) do update set title = excluded.title, subject = excluded.subject, body = excluded.body, updated = now();
  perform mj_aud('lesson.save', v_id, jsonb_build_object('title', left(v_t,200), 'subject', left(v_s,80)));
  return v_id;
end $$;

-- إخفاء الدرس (أرشفة): لا يُمحى من القاعدة
create or replace function mj_lesson_archive(p_pw text, p_id text) returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if not mj_ck_rank(p_pw, 1) then return false; end if;
  update mj_lessons set archived = true, updated = now() where id = p_id;
  perform mj_aud('lesson.archive', p_id, null); return true;
end $$;
grant execute on function mj_lessons_list(text,text), mj_lesson_save(text,jsonb), mj_lesson_archive(text,text) to anon, authenticated;

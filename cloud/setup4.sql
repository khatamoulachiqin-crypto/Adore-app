-- منهاج — المرحلة ٥: صوت القرّاء لكل كتاب (روابط + توقيت كل بيت/درس) وأغلفة الكتب. إضافة فقط، لا يمسّ أي بيانات موجودة.
create table if not exists mj_audio(id text primary key, book text not null, reciter text not null, photo text, url text not null, marks jsonb not null default '[]'::jsonb,
  active boolean not null default true, created timestamptz not null default now(), updated timestamptz not null default now());
create index if not exists mj_audio_book on mj_audio(book);
create table if not exists mj_covers(book text primary key, url text not null, updated timestamptz not null default now());
alter table mj_audio enable row level security; alter table mj_covers enable row level security;
revoke all on mj_audio, mj_covers from anon, authenticated;

-- حاوية ملفات صوتية عامة للقراءة فقط (الرفع من لوحة Supabase بواسطة صاحب المشروع)
do $$ begin
  if exists(select 1 from information_schema.tables where table_schema = 'storage' and table_name = 'buckets') then
    insert into storage.buckets(id, name, public) values ('minhaj-audio', 'minhaj-audio', true) on conflict (id) do nothing;
  end if;
end $$;

create or replace function mj_audio_list() returns jsonb language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'tracks', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'book', book, 'reciter', reciter, 'photo', photo, 'url', url, 'marks', marks) order by created) from mj_audio where active), '[]'::jsonb),
    'covers', coalesce((select jsonb_object_agg(book, url) from mj_covers), '{}'::jsonb)) $$;

create or replace function mj_audio_save(p_pw text, p_track jsonb) returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id text := nullif(trim(coalesce(p_track->>'id','')),''); v_url text := trim(coalesce(p_track->>'url','')); v_book text := trim(coalesce(p_track->>'book','')); v_rc text := trim(coalesce(p_track->>'reciter',''));
begin
  if not mj_ck_rank(p_pw, 2) then return 'denied'; end if;
  if v_book = '' or v_rc = '' or v_url !~ '^https://' or jsonb_typeof(coalesce(p_track->'marks','[]'::jsonb)) <> 'array' or length(p_track::text) > 400000 then return 'invalid'; end if;
  if v_id is null then v_id := 'a' || encode(gen_random_bytes(6),'hex'); end if;
  insert into mj_audio(id, book, reciter, photo, url, marks, active) values (v_id, v_book, left(v_rc,60), nullif(trim(coalesce(p_track->>'photo','')),''), v_url, coalesce(p_track->'marks','[]'::jsonb), coalesce((p_track->>'active')::boolean, true))
  on conflict (id) do update set book = excluded.book, reciter = excluded.reciter, photo = excluded.photo, url = excluded.url, marks = excluded.marks, active = excluded.active, updated = now();
  perform mj_aud('audio.save', v_id, jsonb_build_object('book', v_book, 'reciter', left(v_rc,60), 'active', coalesce((p_track->>'active')::boolean, true)));
  return v_id;
end $$;

create or replace function mj_cover_save(p_pw text, p_book text, p_url text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not mj_ck_rank(p_pw, 2) or coalesce(trim(p_book),'') = '' then return false; end if;
  if coalesce(trim(p_url),'') = '' then
    insert into mj_archive(kind, data) select 'cover', to_jsonb(c) from mj_covers c where book = p_book;
    delete from mj_covers where book = p_book;
  elsif trim(p_url) ~ '^https://' or trim(p_url) ~ '^data:image/' then
    insert into mj_covers(book, url) values (p_book, trim(p_url)) on conflict (book) do update set url = excluded.url, updated = now();
  else return false; end if;
  perform mj_aud('cover.save', p_book, null); return true;
end $$;
grant execute on function mj_audio_list(), mj_audio_save(text,jsonb), mj_cover_save(text,text,text) to anon, authenticated;

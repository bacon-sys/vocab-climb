-- 單字作業遊戲（獨立山登頂賽等）資料庫
-- 架構：單字題庫（vc_sets）→ 每次指派一份作業（vc_assignments，有自己的代碼、遊戲、截止時間）→ 學生進度（vc_progress）
-- 放在 Supabase「homework-tracker new」專案，資料表與函式都用 vc_ 開頭，不影響其他遊戲。
-- 資料表全部開啟 RLS、不開放直接讀寫；網頁只能透過下面的 vc_ 函式存取。

create table if not exists public.vc_teacher (
  id int primary key default 1 check (id = 1),
  username text not null,
  password_hash text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.vc_sessions (
  token text primary key,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '30 days'
);
create table if not exists public.vc_sets (
  id bigint generated always as identity primary key,
  title text not null,
  words jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
-- 作業：指派時把題庫單字複製一份，之後改題庫不會影響已經發出去的作業
create table if not exists public.vc_assignments (
  code text primary key,
  set_id bigint references public.vc_sets(id) on delete set null,
  game text not null default 'climb',
  title text not null,
  words jsonb not null,
  goal int not null default 40,
  due_at timestamptz,
  is_open boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.vc_progress (
  code text not null references public.vc_assignments(code) on delete cascade,
  name_key text not null,
  name text not null,
  total_correct int not null default 0,
  total_wrong int not null default 0,
  plays int not null default 0,
  summits int not null default 0,
  best_ms int,
  best_tl jsonb,
  word_stats jsonb not null default '{}'::jsonb,  -- {en:[答對, 答錯, 全押答錯]}，第三格是信心市集用
  completed_at timestamptz,
  completed_by text,
  first_at timestamptz not null default now(),
  last_at timestamptz not null default now(),
  primary key (code, name_key)
);
comment on table public.vc_teacher is '登頂賽老師帳號（只有一位）；只透過 vc_ 函式存取';
comment on table public.vc_sets is '單字題庫：可以重複指派成不同遊戲的作業';
comment on table public.vc_assignments is '每次指派的作業：題庫單字、遊戲、完成條件、截止時間';
comment on table public.vc_progress is '登頂賽學生進度：以作業代碼＋姓名累計';

alter table public.vc_teacher enable row level security;
alter table public.vc_sessions enable row level security;
alter table public.vc_sets enable row level security;
alter table public.vc_assignments enable row level security;
alter table public.vc_progress enable row level security;
revoke all on public.vc_teacher, public.vc_sessions, public.vc_sets, public.vc_assignments, public.vc_progress from anon, authenticated;

-- 單字清理：只留英文、中文都有的，去掉重複，最多 300 個
create or replace function public.vc_clean_words(p jsonb) returns jsonb
language sql immutable set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('en', x.en, 'zh', x.zh) order by x.ord), '[]'::jsonb)
  from (select distinct on (lower(en)) en, zh, ord from (
          select left(regexp_replace(trim(w->>'en'), '\s+', ' ', 'g'), 40) en, left(trim(w->>'zh'), 40) zh, o ord
          from jsonb_array_elements(case when jsonb_typeof(p) = 'array' then p else '[]'::jsonb end) with ordinality t(w, o)
          where length(trim(coalesce(w->>'en', ''))) > 0 and length(trim(coalesce(w->>'zh', ''))) > 0) y
        order by lower(en), ord limit 300) x;
$$;
-- 作業是否還能記錄成績：開放中而且沒過截止時間
create or replace function public.vc_active(a public.vc_assignments) returns boolean
language sql stable set search_path = public as $$
  select a.is_open and (a.due_at is null or a.due_at > now());
$$;

-- 姓名比對：去掉空白、英文不分大小寫
create or replace function public.vc_norm(t text) returns text
language sql immutable set search_path = public as $$
  select lower(regexp_replace(coalesce(t, ''), '\s+', '', 'g'));
$$;

create or replace function public.vc_auth(p_token text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from vc_sessions where token = p_token and expires_at > now());
$$;

-- ---------- 老師帳號 ----------
create or replace function public.vc_status() returns json
language sql stable security definer set search_path = public as $$
  select json_build_object('has_teacher', exists (select 1 from vc_teacher));
$$;

create or replace function public.vc_new_session() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare tok text;
begin
  delete from vc_sessions where expires_at < now();
  tok := encode(gen_random_bytes(24), 'hex');
  insert into vc_sessions(token) values (tok);
  return tok;
end $$;

create or replace function public.vc_setup(p_user text, p_pass text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  if exists (select 1 from vc_teacher) then
    return json_build_object('ok', false, 'error', 'exists'); end if;
  if length(trim(coalesce(p_user, ''))) < 2 or length(coalesce(p_pass, '')) < 6 then
    return json_build_object('ok', false, 'error', 'short'); end if;
  insert into vc_teacher(username, password_hash) values (trim(p_user), crypt(p_pass, gen_salt('bf')));
  return json_build_object('ok', true, 'token', vc_new_session());
end $$;

create or replace function public.vc_login(p_user text, p_pass text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a vc_teacher;
begin
  select * into a from vc_teacher where username = trim(coalesce(p_user, ''));
  if a.id is null or a.password_hash <> crypt(coalesce(p_pass, ''), a.password_hash) then
    perform pg_sleep(1);
    return json_build_object('ok', false, 'error', 'wrong'); end if;
  return json_build_object('ok', true, 'token', vc_new_session());
end $$;

create or replace function public.vc_logout(p_token text) returns void
language sql security definer set search_path = public as $$
  delete from vc_sessions where token = p_token;
$$;

create or replace function public.vc_change_password(p_token text, p_old text, p_new text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a vc_teacher;
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  select * into a from vc_teacher;
  if a.password_hash <> crypt(coalesce(p_old, ''), a.password_hash) then
    return json_build_object('ok', false, 'error', 'wrong'); end if;
  if length(coalesce(p_new, '')) < 6 then return json_build_object('ok', false, 'error', 'short'); end if;
  update vc_teacher set password_hash = crypt(p_new, gen_salt('bf'));
  delete from vc_sessions where token <> p_token;
  return json_build_object('ok', true);
end $$;

-- ---------- 單字題庫（老師） ----------
create or replace function public.vc_list_sets(p_token text) returns json
language plpgsql stable security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  return json_build_object('ok', true, 'items', coalesce((
    select json_agg(x order by x.updated_at desc) from (
      select s.id, s.title, s.updated_at, jsonb_array_length(s.words) as word_count,
        (select count(*) from vc_assignments a where a.set_id = s.id) as assigned
      from vc_sets s) x), '[]'::json));
end $$;

create or replace function public.vc_get_set(p_token text, p_id bigint) returns json
language plpgsql stable security definer set search_path = public as $$
declare t vc_sets;
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  select * into t from vc_sets where id = p_id;
  if t.id is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  return json_build_object('ok', true, 'id', t.id, 'title', t.title, 'words', t.words);
end $$;

create or replace function public.vc_save_set(p_token text, p_id bigint, p_title text, p_words jsonb) returns json
language plpgsql security definer set search_path = public as $$
declare w jsonb; nid bigint;
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  if length(trim(coalesce(p_title, ''))) = 0 or length(p_title) > 60 then return json_build_object('ok', false, 'error', 'title'); end if;
  w := vc_clean_words(p_words);
  if jsonb_array_length(w) < 4 then return json_build_object('ok', false, 'error', 'count'); end if;
  if p_id is null then
    insert into vc_sets(title, words) values (trim(p_title), w) returning id into nid;
  else
    update vc_sets set title = trim(p_title), words = w, updated_at = now() where id = p_id returning id into nid;
    if nid is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  end if;
  return json_build_object('ok', true, 'id', nid, 'word_count', jsonb_array_length(w));
end $$;

create or replace function public.vc_delete_set(p_token text, p_id bigint) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  delete from vc_sets where id = p_id;
  return json_build_object('ok', found);
end $$;

-- ---------- 指派作業（老師） ----------
create or replace function public.vc_assign(p_token text, p_set bigint, p_game text, p_title text, p_goal int, p_due timestamptz) returns json
language plpgsql security definer set search_path = public as $$
declare t vc_sets; c text; chars text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  select * into t from vc_sets where id = p_set;
  if t.id is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  if coalesce(p_game, '') !~ '^[a-z]{2,20}$' then return json_build_object('ok', false, 'error', 'game'); end if;
  if length(trim(coalesce(p_title, ''))) = 0 or length(p_title) > 80 then return json_build_object('ok', false, 'error', 'title'); end if;
  if p_goal is null or p_goal < 5 or p_goal > 500 then return json_build_object('ok', false, 'error', 'goal'); end if;
  loop
    c := '';
    for i in 1..6 loop c := c || substr(chars, 1 + floor(random() * length(chars))::int, 1); end loop;
    exit when not exists (select 1 from vc_assignments where code = c);
  end loop;
  insert into vc_assignments(code, set_id, game, title, words, goal, due_at)
    values (c, t.id, p_game, trim(p_title), t.words, p_goal, p_due);
  return json_build_object('ok', true, 'code', c);
end $$;

create or replace function public.vc_list(p_token text) returns json
language plpgsql stable security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  return json_build_object('ok', true, 'now', now(), 'items', coalesce((
    select json_agg(x order by x.created_at desc) from (
      select a.code, a.title, a.game, a.goal, a.due_at, a.is_open, a.created_at, a.set_id,
        (select s.title from vc_sets s where s.id = a.set_id) as set_title,
        jsonb_array_length(a.words) as word_count,
        (select count(*) from vc_progress p where p.code = a.code) as played,
        (select count(*) from vc_progress p where p.code = a.code and p.completed_at is not null) as completed
      from vc_assignments a) x), '[]'::json));
end $$;

create or replace function public.vc_update_assignment(p_token text, p_code text, p_title text, p_goal int, p_due timestamptz, p_open boolean) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  if length(trim(coalesce(p_title, ''))) = 0 or length(p_title) > 80 then return json_build_object('ok', false, 'error', 'title'); end if;
  if p_goal is null or p_goal < 5 or p_goal > 500 then return json_build_object('ok', false, 'error', 'goal'); end if;
  update vc_assignments set title = trim(p_title), goal = p_goal, due_at = p_due, is_open = coalesce(p_open, true), updated_at = now()
    where code = upper(p_code);
  if not found then return json_build_object('ok', false, 'error', 'notfound'); end if;
  -- 目標題數改了，重新判斷誰已完成
  update vc_progress set completed_at = now(), completed_by = 'correct'
    where code = upper(p_code) and completed_at is null and total_correct >= p_goal;
  return json_build_object('ok', true);
end $$;

create or replace function public.vc_set_open(p_token text, p_code text, p_open boolean) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  update vc_assignments set is_open = p_open, updated_at = now() where code = upper(p_code);
  return json_build_object('ok', found);
end $$;

create or replace function public.vc_delete_assignment(p_token text, p_code text) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  delete from vc_assignments where code = upper(p_code);
  return json_build_object('ok', found);
end $$;

create or replace function public.vc_report(p_token text, p_code text) returns json
language plpgsql stable security definer set search_path = public as $$
declare a vc_assignments;
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  select * into a from vc_assignments where code = upper(p_code);
  if a.code is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  return json_build_object('ok', true,
    'assignment', json_build_object('code', a.code, 'title', a.title, 'game', a.game, 'words', a.words, 'goal', a.goal, 'due_at', a.due_at, 'is_open', a.is_open, 'active', vc_active(a)),
    'students', coalesce((select json_agg(json_build_object(
        'key', p.name_key, 'name', p.name, 'correct', p.total_correct, 'wrong', p.total_wrong, 'plays', p.plays,
        'summits', p.summits, 'best_ms', p.best_ms, 'words', p.word_stats, 'completed_at', p.completed_at,
        'completed_by', p.completed_by, 'first_at', p.first_at, 'last_at', p.last_at) order by p.name)
      from vc_progress p where p.code = a.code), '[]'::json));
end $$;

create or replace function public.vc_student_delete(p_token text, p_code text, p_key text) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  delete from vc_progress where code = upper(p_code) and name_key = p_key;
  return json_build_object('ok', found);
end $$;

-- 改名；新名字已經有紀錄時就把兩筆合併（打錯字時用）
create or replace function public.vc_student_rename(p_token text, p_code text, p_key text, p_new text) returns json
language plpgsql security definer set search_path = public as $$
declare s vc_progress; t vc_progress; nk text; c text := upper(p_code); merged jsonb;
begin
  if not vc_auth(p_token) then return json_build_object('ok', false, 'error', 'auth'); end if;
  nk := vc_norm(p_new);
  if nk = '' or length(trim(p_new)) > 20 then return json_build_object('ok', false, 'error', 'name'); end if;
  select * into s from vc_progress where code = c and name_key = p_key;
  if s.code is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  if nk = p_key then
    update vc_progress set name = trim(p_new) where code = c and name_key = p_key;
    return json_build_object('ok', true, 'merged', false);
  end if;
  select * into t from vc_progress where code = c and name_key = nk;
  if t.code is null then
    update vc_progress set name = trim(p_new), name_key = nk where code = c and name_key = p_key;
    return json_build_object('ok', true, 'merged', false);
  end if;
  select coalesce(jsonb_object_agg(k, jsonb_build_array(
      coalesce((t.word_stats->k->>0)::int, 0) + coalesce((s.word_stats->k->>0)::int, 0),
      coalesce((t.word_stats->k->>1)::int, 0) + coalesce((s.word_stats->k->>1)::int, 0),
      coalesce((t.word_stats->k->>2)::int, 0) + coalesce((s.word_stats->k->>2)::int, 0))), '{}'::jsonb)
    into merged
    from (select jsonb_object_keys(t.word_stats) k union select jsonb_object_keys(s.word_stats)) ks;
  update vc_progress set
    total_correct = t.total_correct + s.total_correct,
    total_wrong = t.total_wrong + s.total_wrong,
    plays = t.plays + s.plays,
    summits = t.summits + s.summits,
    best_ms = case when s.best_ms is not null and (t.best_ms is null or s.best_ms < t.best_ms) then s.best_ms else t.best_ms end,
    best_tl = case when s.best_ms is not null and (t.best_ms is null or s.best_ms < t.best_ms) then s.best_tl else t.best_tl end,
    word_stats = merged,
    completed_at = case when t.completed_at is null then s.completed_at when s.completed_at is null then t.completed_at else least(t.completed_at, s.completed_at) end,
    completed_by = coalesce(t.completed_by, s.completed_by),
    first_at = least(t.first_at, s.first_at),
    last_at = greatest(t.last_at, s.last_at),
    name = trim(p_new)
  where code = c and name_key = nk;
  delete from vc_progress where code = c and name_key = p_key;
  -- 合併後再檢查是否達成完成條件
  update vc_progress p set completed_at = now(), completed_by = case when p.summits > 0 then 'summit' else 'correct' end
    from vc_assignments a
    where p.code = c and a.code = c and p.name_key = nk and p.completed_at is null and (p.summits > 0 or p.total_correct >= a.goal);
  return json_build_object('ok', true, 'merged', true);
end $$;

-- ---------- 學生端 ----------
create or replace function public.vc_get(p_code text) returns json
language plpgsql stable security definer set search_path = public as $$
declare a vc_assignments;
begin
  select * into a from vc_assignments where code = upper(trim(coalesce(p_code, '')));
  if a.code is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  return json_build_object('ok', true, 'code', a.code, 'title', a.title, 'game', a.game, 'words', a.words, 'goal', a.goal,
    'due_at', a.due_at, 'is_open', a.is_open, 'active', vc_active(a), 'expired', a.due_at is not null and a.due_at <= now());
end $$;

create or replace function public.vc_me(p_code text, p_name text) returns json
language plpgsql stable security definer set search_path = public as $$
declare p vc_progress;
begin
  select * into p from vc_progress where code = upper(p_code) and name_key = vc_norm(p_name);
  if p.code is null then return json_build_object('ok', true, 'found', false, 'correct', 0, 'summits', 0, 'completed', false); end if;
  return json_build_object('ok', true, 'found', true, 'correct', p.total_correct, 'summits', p.summits,
    'completed', p.completed_at is not null, 'best_ms', p.best_ms, 'best_tl', p.best_tl);
end $$;

-- 影子：同一份作業裡其他同學最快的登頂紀錄
create or replace function public.vc_ghosts(p_code text, p_name text) returns json
language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(json_build_object('name', g.name, 'best_ms', g.best_ms, 'tl', g.best_tl) order by g.best_ms), '[]'::json)
  from (select name, best_ms, best_tl from vc_progress
        where code = upper(p_code) and name_key <> vc_norm(p_name) and best_ms is not null and best_tl is not null
        order by best_ms limit 5) g;
$$;

-- 上傳一段遊玩紀錄（答題增量；登頂時附上時間與路線）
create or replace function public.vc_report_run(p_code text, p_name text, p jsonb) returns json
language plpgsql security definer set search_path = public as $$
declare a vc_assignments; nk text; c int; w int; stats jsonb; summit boolean; ms int; r vc_progress;
begin
  select * into a from vc_assignments where code = upper(coalesce(p_code, ''));
  if a.code is null then return json_build_object('ok', false, 'error', 'notfound'); end if;
  if not a.is_open then return json_build_object('ok', false, 'error', 'closed'); end if;
  if a.due_at is not null and a.due_at <= now() then return json_build_object('ok', false, 'error', 'expired'); end if;
  nk := vc_norm(p_name);
  if nk = '' or length(trim(p_name)) > 20 then return json_build_object('ok', false, 'error', 'name'); end if;
  c := greatest(0, least(300, coalesce((p->>'correct')::int, 0)));
  w := greatest(0, least(300, coalesce((p->>'wrong')::int, 0)));
  summit := coalesce((p->>'summit')::boolean, false);
  ms := (p->>'ms')::int;
  if jsonb_typeof(p->'words') = 'object' then
    select coalesce(jsonb_object_agg(left(k, 40), jsonb_build_array(
        greatest(0, least(300, coalesce((v->>0)::int, 0))), greatest(0, least(300, coalesce((v->>1)::int, 0))),
        greatest(0, least(300, coalesce((v->>2)::int, 0))))), '{}'::jsonb)
      into stats from (select k, v from jsonb_each(p->'words') e(k, v) limit 300) x;
  else stats := '{}'::jsonb; end if;

  insert into vc_progress(code, name_key, name) values (a.code, nk, trim(p_name))
    on conflict (code, name_key) do update set name = excluded.name;
  select * into r from vc_progress where code = a.code and name_key = nk for update;

  update vc_progress set
    total_correct = r.total_correct + c,
    total_wrong = r.total_wrong + w,
    plays = r.plays + case when coalesce((p->>'start')::boolean, false) then 1 else 0 end,
    summits = r.summits + case when summit then 1 else 0 end,
    best_ms = case when summit and ms > 0 and (r.best_ms is null or ms < r.best_ms) then ms else r.best_ms end,
    best_tl = case when summit and ms > 0 and (r.best_ms is null or ms < r.best_ms) and jsonb_typeof(p->'tl') = 'array' and jsonb_array_length(p->'tl') <= 800 then p->'tl' else r.best_tl end,
    word_stats = (select coalesce(jsonb_object_agg(k, jsonb_build_array(
        coalesce((r.word_stats->k->>0)::int, 0) + coalesce((stats->k->>0)::int, 0),
        coalesce((r.word_stats->k->>1)::int, 0) + coalesce((stats->k->>1)::int, 0),
        coalesce((r.word_stats->k->>2)::int, 0) + coalesce((stats->k->>2)::int, 0))), '{}'::jsonb)
      from (select jsonb_object_keys(r.word_stats) k union select jsonb_object_keys(stats)) ks),
    completed_at = case when r.completed_at is null and (summit or r.summits > 0 or r.total_correct + c >= a.goal) then now() else r.completed_at end,
    completed_by = case when r.completed_at is null and (summit or r.summits > 0) then 'summit'
                        when r.completed_at is null and r.total_correct + c >= a.goal then 'correct' else r.completed_by end,
    last_at = now()
  where code = a.code and name_key = nk
  returning * into r;
  return json_build_object('ok', true, 'correct', r.total_correct, 'completed', r.completed_at is not null);
end $$;

revoke all on function public.vc_auth(text), public.vc_new_session() from public, anon, authenticated;
grant execute on function
  public.vc_status(), public.vc_setup(text, text), public.vc_login(text, text), public.vc_logout(text),
  public.vc_change_password(text, text, text), public.vc_list(text),
  public.vc_list_sets(text), public.vc_get_set(text, bigint), public.vc_save_set(text, bigint, text, jsonb), public.vc_delete_set(text, bigint),
  public.vc_assign(text, bigint, text, text, int, timestamptz), public.vc_update_assignment(text, text, text, int, timestamptz, boolean),
  public.vc_set_open(text, text, boolean),
  public.vc_delete_assignment(text, text), public.vc_report(text, text), public.vc_student_delete(text, text, text),
  public.vc_student_rename(text, text, text, text), public.vc_get(text), public.vc_me(text, text),
  public.vc_ghosts(text, text), public.vc_report_run(text, text, jsonb)
to anon, authenticated;

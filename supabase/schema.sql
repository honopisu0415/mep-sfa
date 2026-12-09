-- =====================================================================
-- MEP,SFA シフト作成ツール  データベース定義
--   Supabase の SQL Editor に全文を貼り付けて「Run」してください。
--   何度実行しても壊れないように書いてあります（作り直しではなく上書き）。
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- テーブル
-- ---------------------------------------------------------------------
create table if not exists public.app_global (
  key        text primary key,
  value      jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.stores (
  id            uuid primary key default gen_random_uuid(),
  code          text not null unique,
  name          text not null,
  manager_hash  text not null,
  staff_hash    text not null,
  settings      jsonb not null default '{}'::jsonb,
  fail_count    int not null default 0,
  locked_until  timestamptz,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

create table if not exists public.months (
  store_id   uuid not null references public.stores(id) on delete cascade,
  ym         text not null check (ym ~ '^\d{4}-\d{2}$'),
  doc        jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (store_id, ym)
);

create table if not exists public.wishes (
  store_id   uuid not null,
  ym         text not null,
  staff_id   text not null,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (store_id, ym, staff_id),
  foreign key (store_id, ym) references public.months(store_id, ym) on delete cascade
);

create table if not exists public.sessions (
  token      uuid primary key default gen_random_uuid(),
  role       text not null check (role in ('admin','manager','staff')),
  store_id   uuid references public.stores(id) on delete cascade,
  expires_at timestamptz not null
);

-- 社員はパスワードなしで入れる（店長が設定で切り替え）
alter table public.stores add column if not exists staff_open boolean not null default true;
-- 店長もパスワードなしで入れる（店長が設定で切り替え）
alter table public.stores add column if not exists manager_open boolean not null default true;

-- 個人アカウント（シフトと関係ない人も持てる）。店舗とつなぐとシフト作成に自動で入れる
create table if not exists public.users (
  id          uuid primary key default gen_random_uuid(),
  login_id    text not null unique,
  name        text not null,
  pw_hash     text not null,
  store_id    uuid references public.stores(id) on delete set null,
  store_role  text check (store_role in ('staff','manager')),
  staff_id    text,
  link_hash   text,
  fail_count  int not null default 0,
  locked_until timestamptz,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create table if not exists public.user_sessions (
  token      uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.users(id) on delete cascade,
  expires_at timestamptz not null
);
-- 個人のタスク（本人だけが読み書きできる）
create table if not exists public.tasks (
  id         uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.users(id) on delete cascade,
  title      text not null,
  note       text not null default '',
  due        date,
  priority   int not null default 2 check (priority between 1 and 3),
  done       boolean not null default false,
  done_at    timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists tasks_user_idx on public.tasks(user_id);

-- ブラウザから直接テーブルを読み書きさせない（下の関数経由のみ）
alter table public.app_global enable row level security;
alter table public.stores     enable row level security;
alter table public.months     enable row level security;
alter table public.wishes     enable row level security;
alter table public.sessions   enable row level security;
alter table public.users         enable row level security;
alter table public.user_sessions enable row level security;
alter table public.tasks         enable row level security;
revoke all on public.app_global, public.stores, public.months, public.wishes, public.sessions from anon, authenticated;
revoke all on public.users, public.user_sessions, public.tasks from anon, authenticated;

-- ---------------------------------------------------------------------
-- 内部ヘルパー
-- ---------------------------------------------------------------------
create or replace function public._hash(p text) returns text
language sql volatile set search_path = public, extensions as $$
  select extensions.crypt(p, extensions.gen_salt('bf', 8));
$$;

create or replace function public._check(p text, h text) returns boolean
language sql stable set search_path = public, extensions as $$
  select h is not null and extensions.crypt(p, h) = h;
$$;

create or replace function public._new_session(p_role text, p_store uuid) returns uuid
language plpgsql volatile set search_path = public, extensions as $$
declare t uuid;
begin
  delete from sessions where expires_at < now();
  insert into sessions(role, store_id, expires_at)
  values (p_role, p_store, now() + interval '30 days') returning token into t;
  return t;
end $$;

-- セッション確認。p_need: 'admin' | 'manager' | 'store'(店長か社員) | 'any'
create or replace function public._auth(p_token uuid, p_need text, out o_role text, out o_store uuid)
language plpgsql volatile set search_path = public, extensions as $$
begin
  select role, store_id into o_role, o_store from sessions
   where token = p_token and expires_at > now();
  if o_role is null then raise exception 'AUTH' using hint = 'ログインし直してください'; end if;
  update sessions set expires_at = now() + interval '30 days' where token = p_token;
  if p_need = 'admin' and o_role <> 'admin' then raise exception 'FORBIDDEN'; end if;
  if p_need = 'manager' and o_role <> 'manager' then raise exception 'FORBIDDEN'; end if;
  if p_need = 'store' and o_role not in ('manager','staff') then raise exception 'FORBIDDEN'; end if;
end $$;

create or replace function public._valid_code(p text) returns boolean
language sql immutable as $$ select p ~ '^[a-z0-9][a-z0-9-]{1,39}$' $$;

-- ---------------------------------------------------------------------
-- 全体管理者
-- ---------------------------------------------------------------------
create or replace function public.admin_status() returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('configured', exists(select 1 from app_global where key = 'admin'));
$$;

-- 初回だけ使える：管理者パスワードの設定
create or replace function public.admin_setup(p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  if exists(select 1 from app_global where key = 'admin') then
    return jsonb_build_object('ok', false, 'error', 'ALREADY');
  end if;
  if length(coalesce(p_password,'')) < 8 then
    return jsonb_build_object('ok', false, 'error', 'WEAK');
  end if;
  insert into app_global(key, value) values ('admin', jsonb_build_object('hash', _hash(p_password), 'fail', 0));
  return jsonb_build_object('ok', true, 'token', _new_session('admin', null));
end $$;

create or replace function public.admin_login(p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare v jsonb;
begin
  select value into v from app_global where key = 'admin';
  if v is null then return jsonb_build_object('ok', false, 'error', 'NOT_CONFIGURED'); end if;
  if (v->>'locked_until') is not null and (v->>'locked_until')::timestamptz > now() then
    return jsonb_build_object('ok', false, 'error', 'LOCKED');
  end if;
  if not _check(p_password, v->>'hash') then
    update app_global set value = case when coalesce((v->>'fail')::int,0) + 1 >= 10
        then (v - 'fail') || jsonb_build_object('fail', 0, 'locked_until', now() + interval '10 minutes')
        else v || jsonb_build_object('fail', coalesce((v->>'fail')::int,0) + 1) end
     where key = 'admin';
    return jsonb_build_object('ok', false, 'error', 'BAD_PASSWORD');
  end if;
  update app_global set value = (v - 'locked_until') || jsonb_build_object('fail', 0) where key = 'admin';
  return jsonb_build_object('ok', true, 'token', _new_session('admin', null), 'role', 'admin');
end $$;

create or replace function public.admin_set_password(p_token uuid, p_new text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  if length(coalesce(p_new,'')) < 8 then raise exception 'WEAK'; end if;
  update app_global set value = jsonb_build_object('hash', _hash(p_new), 'fail', 0) where key = 'admin';
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_list_stores(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  return coalesce((select jsonb_agg(jsonb_build_object('code', st.code, 'name', st.name, 'created_at', st.created_at,
                     'staff', coalesce(jsonb_array_length(st.settings->'staff'), 0),
                     'months', (select count(*) from months m where m.store_id = st.id),
                     'lastUpdate', greatest(st.updated_at, (select max(m.updated_at) from months m where m.store_id = st.id))) order by st.created_at)
                     from stores st), '[]'::jsonb);
end $$;

create or replace function public.admin_create_store(p_token uuid, p_code text, p_name text, p_manager_pw text, p_staff_pw text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  p_code := lower(trim(p_code));
  if not _valid_code(p_code) then raise exception 'BAD_CODE'; end if;
  if length(trim(coalesce(p_name,''))) = 0 then raise exception 'BAD_NAME'; end if;
  if length(coalesce(p_manager_pw,'')) < 6 then raise exception 'WEAK'; end if;
  if coalesce(p_staff_pw,'') <> '' and length(p_staff_pw) < 4 then raise exception 'WEAK'; end if;
  if p_manager_pw = p_staff_pw then raise exception 'SAME_PASSWORD'; end if;
  if exists(select 1 from stores where code = p_code) then raise exception 'DUPLICATE'; end if;
  insert into stores(code, name, manager_hash, staff_hash, staff_open)
  values (p_code, trim(p_name), _hash(p_manager_pw), _hash(coalesce(nullif(p_staff_pw,''), gen_random_uuid()::text)),
          coalesce(p_staff_pw,'') = '');
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_update_store(p_token uuid, p_code text, p_name text, p_manager_pw text, p_staff_pw text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores;
begin
  perform _auth(p_token, 'admin');
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then raise exception 'NOT_FOUND'; end if;
  if coalesce(p_manager_pw,'') <> '' and length(p_manager_pw) < 6 then raise exception 'WEAK'; end if;
  if coalesce(p_staff_pw,'') <> '' and length(p_staff_pw) < 4 then raise exception 'WEAK'; end if;
  update stores set
    name = coalesce(nullif(trim(p_name),''), name),
    manager_hash = case when coalesce(p_manager_pw,'') <> '' then _hash(p_manager_pw) else manager_hash end,
    staff_hash   = case when coalesce(p_staff_pw,'')   <> '' then _hash(p_staff_pw)   else staff_hash end,
    fail_count = 0, locked_until = null, updated_at = now()
  where id = s.id;
  if coalesce(p_manager_pw,'') <> '' or coalesce(p_staff_pw,'') <> '' then
    delete from sessions where store_id = s.id;
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- 全店共通データ（calendar：月ごとの休日数・祝日 / notice：お知らせ）
-- ---------------------------------------------------------------------
-- 店舗の自己登録（各店舗の店長が自分で店舗コードと店舗名を登録する）
--   app_global 'register' = { open: bool, keyHash: text|null }
-- ---------------------------------------------------------------------
create or replace function public.register_status() returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object(
    'open', coalesce((select (value->>'open')::boolean from app_global where key = 'register'), true),
    'needKey', coalesce((select value->>'keyHash' from app_global where key = 'register'), '') <> '');
$$;

create or replace function public.admin_set_register(p_token uuid, p_open boolean, p_key text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare cur jsonb; h text;
begin
  perform _auth(p_token, 'admin');
  select value into cur from app_global where key = 'register';
  h := cur->>'keyHash';
  if p_key is not null then
    if p_key = '' then h := null;
    elsif length(p_key) < 4 then raise exception 'WEAK';
    else h := _hash(p_key); end if;
  end if;
  insert into app_global(key, value, updated_at)
    values ('register', jsonb_build_object('open', coalesce(p_open, true), 'keyHash', h), now())
  on conflict (key) do update set value = excluded.value, updated_at = now();
  return register_status();
end $$;

create or replace function public.store_register(p_code text, p_name text, p_key text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare r jsonb; sid uuid;
begin
  select value into r from app_global where key = 'register';
  if not coalesce((r->>'open')::boolean, true) then raise exception 'REGISTER_CLOSED'; end if;
  if coalesce(r->>'keyHash','') <> '' and not _check(coalesce(p_key,''), r->>'keyHash') then
    raise exception 'BAD_KEY';
  end if;
  -- いたずら防止：1時間に作れる店舗数に上限
  if (select count(*) from stores where created_at > now() - interval '1 hour') >= 30 then raise exception 'TOO_MANY'; end if;
  p_code := lower(trim(p_code));
  if not _valid_code(p_code) then raise exception 'BAD_CODE'; end if;
  if length(trim(coalesce(p_name,''))) = 0 or length(trim(p_name)) > 40 then raise exception 'BAD_NAME'; end if;
  if exists(select 1 from stores where code = p_code) then raise exception 'DUPLICATE'; end if;
  insert into stores(code, name, manager_hash, staff_hash, staff_open, manager_open)
    values (p_code, trim(p_name), _hash(gen_random_uuid()::text), _hash(gen_random_uuid()::text), true, true)
  returning id into sid;
  return jsonb_build_object('ok', true, 'token', _new_session('manager', sid), 'role', 'manager',
                            'store', jsonb_build_object('code', p_code, 'name', trim(p_name)));
end $$;

-- 全体管理者：店舗の削除（店舗コードをもう一度入力して確認。その店舗の月・希望もすべて消える）
create or replace function public.admin_delete_store(p_token uuid, p_code text, p_confirm text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores;
begin
  perform _auth(p_token, 'admin');
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then raise exception 'NOT_FOUND'; end if;
  if lower(trim(coalesce(p_confirm,''))) <> s.code then raise exception 'CONFIRM'; end if;
  delete from stores where id = s.id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_save_global(p_token uuid, p_key text, p_value jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  if p_key not in ('calendar', 'notice') then raise exception 'BAD_KEY'; end if;
  insert into app_global(key, value, updated_at) values (p_key, coalesce(p_value, '{}'::jsonb), now())
  on conflict (key) do update set value = excluded.value, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.get_global(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'any');
  return jsonb_build_object(
    'calendar', coalesce((select value from app_global where key = 'calendar'), '{}'::jsonb),
    'notice',   coalesce((select value from app_global where key = 'notice'), '{}'::jsonb));
end $$;

-- ---------------------------------------------------------------------
-- 店舗ログイン（店長 or 社員）
-- ---------------------------------------------------------------------
create or replace function public.store_login(p_code text, p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores; r text;
begin
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then return jsonb_build_object('ok', false, 'error', 'BAD_LOGIN'); end if;
  if s.locked_until is not null and s.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'LOCKED');
  end if;
  if _check(p_password, s.manager_hash) then r := 'manager';
  elsif _check(p_password, s.staff_hash) then r := 'staff';
  end if;
  if r is null then
    update stores set
      fail_count = case when fail_count + 1 >= 10 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 10 then now() + interval '10 minutes' else locked_until end
    where id = s.id;
    return jsonb_build_object('ok', false, 'error', 'BAD_LOGIN');
  end if;
  update stores set fail_count = 0, locked_until = null where id = s.id;
  return jsonb_build_object('ok', true, 'token', _new_session(r, s.id), 'role', r,
                            'store', jsonb_build_object('code', s.code, 'name', s.name));
end $$;

create or replace function public.store_lookup(p_code text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare s stores;
begin
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then return jsonb_build_object('ok', false, 'error', 'NO_STORE'); end if;
  return jsonb_build_object('ok', true, 'code', s.code, 'name', s.name, 'staffOpen', s.staff_open, 'managerOpen', s.manager_open);
end $$;

create or replace function public.store_login_staff(p_code text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores;
begin
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then return jsonb_build_object('ok', false, 'error', 'NO_STORE'); end if;
  if not s.staff_open then return jsonb_build_object('ok', false, 'error', 'NEED_PASSWORD'); end if;
  return jsonb_build_object('ok', true, 'token', _new_session('staff', s.id), 'role', 'staff',
                            'store', jsonb_build_object('code', s.code, 'name', s.name));
end $$;

create or replace function public.store_login_manager(p_code text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores;
begin
  select * into s from stores where code = lower(trim(p_code));
  if s.id is null then return jsonb_build_object('ok', false, 'error', 'NO_STORE'); end if;
  if not s.manager_open then return jsonb_build_object('ok', false, 'error', 'NEED_PASSWORD'); end if;
  return jsonb_build_object('ok', true, 'token', _new_session('manager', s.id), 'role', 'manager',
                            'store', jsonb_build_object('code', s.code, 'name', s.name));
end $$;

create or replace function public.set_manager_open(p_token uuid, p_open boolean) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'manager');
  update stores set manager_open = coalesce(p_open, true), updated_at = now() where id = a.o_store;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.set_staff_open(p_token uuid, p_open boolean) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'manager');
  update stores set staff_open = coalesce(p_open, true), updated_at = now() where id = a.o_store;
  return jsonb_build_object('ok', true);
end $$;

-- みんなの希望（休み希望などの日付だけ。メモは店長だけが見られる）
create or replace function public.get_wish_board(p_token uuid, p_ym text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'store');
  return coalesce((select jsonb_object_agg(staff_id, coalesce(data->'days', '{}'::jsonb))
                     from wishes where store_id = a.o_store and ym = p_ym), '{}'::jsonb);
end $$;

create or replace function public.logout(p_token uuid) returns jsonb
language sql volatile security definer set search_path = public, extensions as $$
  delete from sessions where token = p_token;
  select jsonb_build_object('ok', true);
$$;

create or replace function public.whoami(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; s stores;
begin
  select * into a from _auth(p_token, 'any');
  if a.o_store is not null then select * into s from stores where id = a.o_store; end if;
  return jsonb_build_object('role', a.o_role,
    'store', case when s.id is null then null else jsonb_build_object('code', s.code, 'name', s.name) end);
end $$;

-- ---------------------------------------------------------------------
-- 店舗設定
-- ---------------------------------------------------------------------
create or replace function public.get_store(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; s stores;
begin
  select * into a from _auth(p_token, 'store');
  select * into s from stores where id = a.o_store;
  return jsonb_build_object('code', s.code, 'name', s.name, 'settings', s.settings, 'updated_at', s.updated_at, 'staffOpen', s.staff_open, 'managerOpen', s.manager_open);
end $$;

create or replace function public.save_store_settings(p_token uuid, p_settings jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'manager');
  if jsonb_typeof(p_settings) <> 'object' then raise exception 'BAD_SETTINGS'; end if;
  update stores set settings = p_settings, updated_at = now() where id = a.o_store;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.change_store_password(p_token uuid, p_which text, p_new text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; s stores;
begin
  select * into a from _auth(p_token, 'manager');
  select * into s from stores where id = a.o_store;
  if p_which = 'manager' then
    if length(coalesce(p_new,'')) < 6 then raise exception 'WEAK'; end if;
    if _check(p_new, s.staff_hash) then raise exception 'SAME_PASSWORD'; end if;
    update stores set manager_hash = _hash(p_new), updated_at = now() where id = s.id;
    delete from sessions where store_id = s.id and role = 'manager' and token <> p_token;
  elsif p_which = 'staff' then
    if length(coalesce(p_new,'')) < 4 then raise exception 'WEAK'; end if;
    if _check(p_new, s.manager_hash) then raise exception 'SAME_PASSWORD'; end if;
    update stores set staff_hash = _hash(p_new), updated_at = now() where id = s.id;
    delete from sessions where store_id = s.id and role = 'staff';
  else
    raise exception 'BAD_KIND';
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------------------
-- 月（シフト表）と希望
-- ---------------------------------------------------------------------
create or replace function public.list_months(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'store');
  return coalesce((select jsonb_agg(jsonb_build_object(
            'ym', ym, 'status', coalesce(doc->>'status','collecting'), 'deadline', doc->>'deadline',
            'updated_at', updated_at) order by ym desc)
          from months where store_id = a.o_store), '[]'::jsonb);
end $$;

-- 店長：表の全部＋全員の希望 / 社員：締切・状態と、確定後のシフトのみ
create or replace function public.get_month(p_token uuid, p_ym text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; m months;
begin
  select * into a from _auth(p_token, 'store');
  select * into m from months where store_id = a.o_store and ym = p_ym;
  if m.store_id is null then return null; end if;
  if a.o_role = 'manager' then
    return jsonb_build_object('ym', m.ym, 'doc', m.doc, 'updated_at', m.updated_at,
      'wishes', coalesce((select jsonb_object_agg(staff_id, jsonb_build_object('data', data, 'updated_at', updated_at))
                            from wishes where store_id = a.o_store and ym = p_ym), '{}'::jsonb));
  end if;
  return jsonb_build_object('ym', m.ym, 'updated_at', m.updated_at, 'doc', jsonb_build_object(
    'status', coalesce(m.doc->>'status','collecting'),
    'deadline', m.doc->'deadline',
    'message', m.doc->'message',
    'overrides', m.doc->'overrides',
    'staffMonth', m.doc->'staffMonth',
    'shareDraft', coalesce(m.doc->>'shareDraft','true') <> 'false',
    'draft', case when coalesce(m.doc->>'status','collecting') = 'draft' and coalesce(m.doc->>'shareDraft','true') <> 'false'
                  then m.doc->'draft' else null end,
    'final', case when m.doc->>'status' = 'final' then m.doc->'final' else null end));
end $$;

-- 社員：作成中のシフトを見て「修正のお願い」を送る（希望の中身は変えず requests だけ書き換える）
create or replace function public.save_request(p_token uuid, p_ym text, p_staff_id text, p_requests jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; m months; s stores;
begin
  select * into a from _auth(p_token, 'store');
  select * into m from months where store_id = a.o_store and ym = p_ym;
  if m.store_id is null then raise exception 'NO_MONTH'; end if;
  select * into s from stores where id = a.o_store;
  if not exists (select 1 from jsonb_array_elements(coalesce(s.settings->'staff','[]'::jsonb)) e where e->>'id' = p_staff_id) then
    raise exception 'NO_STAFF';
  end if;
  if a.o_role = 'staff' and (coalesce(m.doc->>'status','collecting') <> 'draft' or coalesce(m.doc->>'shareDraft','true') = 'false') then
    raise exception 'CLOSED';
  end if;
  if jsonb_typeof(p_requests) <> 'array' or jsonb_array_length(p_requests) > 62 then raise exception 'BAD_DATA'; end if;
  insert into wishes(store_id, ym, staff_id, data, updated_at)
    values (a.o_store, p_ym, p_staff_id, jsonb_build_object('requests', p_requests), now())
  on conflict (store_id, ym, staff_id) do update
    set data = wishes.data || jsonb_build_object('requests', p_requests), updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.save_month(p_token uuid, p_ym text, p_doc jsonb, p_expected timestamptz default null) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; cur timestamptz; t timestamptz;
begin
  select * into a from _auth(p_token, 'manager');
  if p_ym !~ '^\d{4}-\d{2}$' then raise exception 'BAD_MONTH'; end if;
  select updated_at into cur from months where store_id = a.o_store and ym = p_ym;
  if p_expected is not null and cur is not null and cur > p_expected + interval '1 millisecond' then
    raise exception 'CONFLICT' using hint = '別の端末で更新されています。読み込み直してください';
  end if;
  insert into months(store_id, ym, doc, updated_at) values (a.o_store, p_ym, coalesce(p_doc,'{}'::jsonb), now())
  on conflict (store_id, ym) do update set doc = excluded.doc, updated_at = now()
  returning updated_at into t;
  return jsonb_build_object('ok', true, 'updated_at', t);
end $$;

create or replace function public.delete_month(p_token uuid, p_ym text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'manager');
  delete from months where store_id = a.o_store and ym = p_ym;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.get_wish(p_token uuid, p_ym text, p_staff_id text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record;
begin
  select * into a from _auth(p_token, 'store');
  return (select jsonb_build_object('data', data, 'updated_at', updated_at) from wishes
           where store_id = a.o_store and ym = p_ym and staff_id = p_staff_id);
end $$;

create or replace function public.save_wish(p_token uuid, p_ym text, p_staff_id text, p_data jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a record; m months; s stores; dl date;
begin
  select * into a from _auth(p_token, 'store');
  select * into m from months where store_id = a.o_store and ym = p_ym;
  if m.store_id is null then raise exception 'NO_MONTH'; end if;
  select * into s from stores where id = a.o_store;
  if not exists (select 1 from jsonb_array_elements(coalesce(s.settings->'staff','[]'::jsonb)) e where e->>'id' = p_staff_id) then
    raise exception 'NO_STAFF';
  end if;
  if a.o_role = 'staff' then
    if coalesce(m.doc->>'status','collecting') <> 'collecting' then raise exception 'CLOSED'; end if;
    dl := nullif(m.doc->>'deadline','')::date;
    if dl is not null and (now() at time zone 'Asia/Tokyo')::date > dl then raise exception 'CLOSED'; end if;
  end if;
  if jsonb_typeof(p_data) <> 'object' then raise exception 'BAD_DATA'; end if;
  insert into wishes(store_id, ym, staff_id, data, updated_at) values (a.o_store, p_ym, p_staff_id, p_data, now())
  on conflict (store_id, ym, staff_id) do update set data = excluded.data, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

-- ---------------------------------------------------------------------
-- バックアップ（全体管理者のみ）
-- ---------------------------------------------------------------------
-- ---------------------------------------------------------------------
-- 個人アカウント
-- ---------------------------------------------------------------------
create or replace function public._valid_login(p text) returns boolean
language sql immutable as $$ select p ~ '^[a-z0-9][a-z0-9._-]{2,31}$' $$;

-- ログイン状態の確認（使うたびに180日延長）。ユーザーIDを返す
create or replace function public._uauth(p_token uuid) returns uuid
language plpgsql volatile set search_path = public, extensions as $$
declare u uuid;
begin
  select user_id into u from user_sessions where token = p_token and expires_at > now();
  if u is null then raise exception 'AUTH' using hint = 'ログインし直してください'; end if;
  update user_sessions set expires_at = now() + interval '180 days' where token = p_token;
  return u;
end $$;

create or replace function public._user_new_session(p_user uuid) returns uuid
language plpgsql volatile set search_path = public, extensions as $$
declare t uuid;
begin
  delete from user_sessions where expires_at < now();
  insert into user_sessions(user_id, expires_at) values (p_user, now() + interval '180 days') returning token into t;
  return t;
end $$;

create or replace function public._user_json(p_user uuid) returns jsonb
language sql stable set search_path = public, extensions as $$
  select jsonb_build_object('login', u.login_id, 'name', u.name,
    'store', case when s.id is null then null else jsonb_build_object('code', s.code, 'name', s.name) end,
    'role', case when s.id is null then null else u.store_role end,
    'staffId', case when s.id is null then null else u.staff_id end,
    'staffName', (select e->>'name' from jsonb_array_elements(coalesce(s.settings->'staff','[]'::jsonb)) e where e->>'id' = u.staff_id limit 1))
  from users u left join stores s on s.id = u.store_id where u.id = p_user;
$$;

create or replace function public.user_register(p_login text, p_name text, p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid;
begin
  p_login := lower(trim(coalesce(p_login,'')));
  if not _valid_login(p_login) then raise exception 'BAD_LOGIN_ID'; end if;
  if length(trim(coalesce(p_name,''))) = 0 or length(trim(p_name)) > 30 then raise exception 'BAD_NAME'; end if;
  if length(coalesce(p_password,'')) < 6 then raise exception 'WEAK'; end if;
  if (select count(*) from users where created_at > now() - interval '1 hour') >= 60 then raise exception 'TOO_MANY'; end if;
  if exists(select 1 from users where login_id = p_login) then raise exception 'LOGIN_TAKEN'; end if;
  insert into users(login_id, name, pw_hash) values (p_login, trim(p_name), _hash(p_password)) returning id into uid;
  return jsonb_build_object('ok', true, 'token', _user_new_session(uid), 'me', _user_json(uid));
end $$;

create or replace function public.user_login(p_login text, p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare u users;
begin
  select * into u from users where login_id = lower(trim(coalesce(p_login,'')));
  if u.id is null then return jsonb_build_object('ok', false, 'error', 'BAD_USER_LOGIN'); end if;
  if u.locked_until is not null and u.locked_until > now() then return jsonb_build_object('ok', false, 'error', 'LOCKED'); end if;
  if not _check(p_password, u.pw_hash) then
    update users set
      fail_count = case when fail_count + 1 >= 10 then 0 else fail_count + 1 end,
      locked_until = case when fail_count + 1 >= 10 then now() + interval '10 minutes' else locked_until end
    where id = u.id;
    return jsonb_build_object('ok', false, 'error', 'BAD_USER_LOGIN');
  end if;
  update users set fail_count = 0, locked_until = null where id = u.id;
  return jsonb_build_object('ok', true, 'token', _user_new_session(u.id), 'me', _user_json(u.id));
end $$;

create or replace function public.user_me(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin return _user_json(_uauth(p_token)); end $$;

create or replace function public.user_logout(p_token uuid) returns jsonb
language sql volatile security definer set search_path = public, extensions as $$
  delete from user_sessions where token = p_token; select jsonb_build_object('ok', true);
$$;

-- 名前・パスワードの変更（パスワードを変えるときは今のパスワードが必要。ほかの端末のログインは切れる）
create or replace function public.user_update(p_token uuid, p_name text, p_old text, p_new text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token); u users;
begin
  select * into u from users where id = uid;
  if p_name is not null then
    if length(trim(p_name)) = 0 or length(trim(p_name)) > 30 then raise exception 'BAD_NAME'; end if;
    update users set name = trim(p_name), updated_at = now() where id = uid;
  end if;
  if coalesce(p_new,'') <> '' then
    if not _check(coalesce(p_old,''), u.pw_hash) then raise exception 'BAD_PASSWORD'; end if;
    if length(p_new) < 6 then raise exception 'WEAK'; end if;
    update users set pw_hash = _hash(p_new), updated_at = now() where id = uid;
    delete from user_sessions where user_id = uid and token <> p_token;
  end if;
  return _user_json(uid);
end $$;

-- 店舗とつなぐときに名前を選ぶための一覧（社員のログイン画面で見えるのと同じ範囲）
create or replace function public.user_store_staff(p_token uuid, p_code text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s stores;
begin
  perform _uauth(p_token);
  select * into s from stores where code = lower(trim(coalesce(p_code,'')));
  if s.id is null then raise exception 'NO_STORE'; end if;
  return jsonb_build_object('code', s.code, 'name', s.name, 'staffOpen', s.staff_open, 'managerOpen', s.manager_open,
    'staff', coalesce((select jsonb_agg(jsonb_build_object('id', e->>'id', 'name', e->>'name'))
                       from jsonb_array_elements(coalesce(s.settings->'staff','[]'::jsonb)) e where coalesce((e->>'active')::boolean, true)), '[]'::jsonb));
end $$;

-- アカウントを店舗につなぐ（社員なら自分の名前も選ぶ）。パスワードが必要な店舗はここで1回だけ入力
create or replace function public.user_link_store(p_token uuid, p_code text, p_role text, p_staff_id text, p_password text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token); s stores; h text;
begin
  select * into s from stores where code = lower(trim(coalesce(p_code,'')));
  if s.id is null then raise exception 'NO_STORE'; end if;
  if p_role not in ('staff','manager') then raise exception 'BAD_DATA'; end if;
  if p_role = 'staff' then
    if not exists (select 1 from jsonb_array_elements(coalesce(s.settings->'staff','[]'::jsonb)) e where e->>'id' = p_staff_id) then raise exception 'NO_STAFF'; end if;
    h := s.staff_hash;
    if not s.staff_open and not _check(coalesce(p_password,''), s.staff_hash) then raise exception 'BAD_PASSWORD'; end if;
  else
    h := s.manager_hash;
    if not s.manager_open and not _check(coalesce(p_password,''), s.manager_hash) then raise exception 'BAD_PASSWORD'; end if;
  end if;
  update users set store_id = s.id, store_role = p_role, staff_id = case when p_role = 'staff' then p_staff_id else null end,
                   link_hash = h, updated_at = now() where id = uid;
  return _user_json(uid);
end $$;

create or replace function public.user_unlink_store(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token);
begin
  update users set store_id = null, store_role = null, staff_id = null, link_hash = null, updated_at = now() where id = uid;
  return _user_json(uid);
end $$;

-- つないだ店舗のシフト作成に入るためのログイン（パスワードなしの店舗、またはつないだあとパスワードが変わっていない店舗）
create or replace function public.user_store_session(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token); u users; s stores; open_ boolean; h text;
begin
  select * into u from users where id = uid;
  if u.store_id is null then return jsonb_build_object('ok', false, 'error', 'NOT_LINKED'); end if;
  select * into s from stores where id = u.store_id;
  if u.store_role = 'manager' then open_ := s.manager_open; h := s.manager_hash; else open_ := s.staff_open; h := s.staff_hash; end if;
  if not open_ and coalesce(u.link_hash,'') <> h then return jsonb_build_object('ok', false, 'error', 'NEED_RELINK'); end if;
  return jsonb_build_object('ok', true, 'token', _new_session(u.store_role, s.id), 'role', u.store_role, 'staffId', u.staff_id,
                            'store', jsonb_build_object('code', s.code, 'name', s.name));
end $$;

-- タスク
create or replace function public.task_list(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'title', title, 'note', note, 'due', due, 'priority', priority,
            'done', done, 'doneAt', done_at, 'createdAt', created_at, 'updatedAt', updated_at) order by done, due nulls last, priority, created_at)
          from tasks where user_id = uid), '[]'::jsonb);
end $$;

create or replace function public.task_save(p_token uuid, p_task jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token); tid uuid; t text; pr int; d date; dn boolean;
begin
  t := trim(coalesce(p_task->>'title',''));
  if length(t) = 0 or length(t) > 200 then raise exception 'BAD_TITLE'; end if;
  if length(coalesce(p_task->>'note','')) > 4000 then raise exception 'BAD_DATA'; end if;
  pr := coalesce(nullif(p_task->>'priority','')::int, 2); if pr not between 1 and 3 then pr := 2; end if;
  d := nullif(p_task->>'due','')::date;
  dn := coalesce((p_task->>'done')::boolean, false);
  if coalesce(p_task->>'id','') <> '' then
    update tasks set title = t, note = coalesce(p_task->>'note',''), due = d, priority = pr,
                     done_at = case when dn and not done then now() when not dn then null else done_at end, done = dn, updated_at = now()
     where id = (p_task->>'id')::uuid and user_id = uid returning id into tid;
    if tid is null then raise exception 'NOT_FOUND'; end if;
  else
    if (select count(*) from tasks where user_id = uid) >= 3000 then raise exception 'TOO_MANY'; end if;
    insert into tasks(user_id, title, note, due, priority, done, done_at) values (uid, t, coalesce(p_task->>'note',''), d, pr, dn, case when dn then now() end)
    returning id into tid;
  end if;
  return (select jsonb_build_object('id', id, 'title', title, 'note', note, 'due', due, 'priority', priority, 'done', done, 'doneAt', done_at,
            'createdAt', created_at, 'updatedAt', updated_at) from tasks where id = tid);
end $$;

create or replace function public.task_delete(p_token uuid, p_id uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token);
begin
  delete from tasks where id = p_id and user_id = uid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.task_clear_done(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid := _uauth(p_token); n int;
begin
  delete from tasks where user_id = uid and done; get diagnostics n = row_count;
  return jsonb_build_object('ok', true, 'deleted', n);
end $$;

-- 全体管理者：アカウントの一覧・パスワード再設定・削除（タスクの中身は見ない）
create or replace function public.admin_list_users(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  return coalesce((select jsonb_agg(jsonb_build_object('login', u.login_id, 'name', u.name, 'created_at', u.created_at,
            'store', s.name, 'storeCode', s.code, 'role', case when s.id is null then null else u.store_role end,
            'tasks', (select count(*) from tasks t where t.user_id = u.id)) order by u.created_at)
          from users u left join stores s on s.id = u.store_id), '[]'::jsonb);
end $$;

create or replace function public.admin_reset_user_password(p_token uuid, p_login text, p_new text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid;
begin
  perform _auth(p_token, 'admin');
  if length(coalesce(p_new,'')) < 6 then raise exception 'WEAK'; end if;
  update users set pw_hash = _hash(p_new), fail_count = 0, locked_until = null, updated_at = now() where login_id = lower(trim(p_login)) returning id into uid;
  if uid is null then raise exception 'NOT_FOUND'; end if;
  delete from user_sessions where user_id = uid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_delete_user(p_token uuid, p_login text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare uid uuid;
begin
  perform _auth(p_token, 'admin');
  delete from users where login_id = lower(trim(p_login)) returning id into uid;
  if uid is null then raise exception 'NOT_FOUND'; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.admin_backup_info(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  perform _auth(p_token, 'admin');
  return jsonb_build_object(
    'last', (select value->>'at' from app_global where key = 'lastBackup'),
    'stores', (select count(*) from stores), 'months', (select count(*) from months), 'wishes', (select count(*) from wishes),
    'users', (select count(*) from users), 'tasks', (select count(*) from tasks));
end $$;

create or replace function public.admin_export(p_token uuid) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare r jsonb;
begin
  perform _auth(p_token, 'admin');
  r := jsonb_build_object(
    'app', 'mepsfa-shift', 'version', 1, 'exported_at', now(),
    'global', coalesce((select jsonb_object_agg(key, value) from app_global where key in ('calendar','notice')), '{}'::jsonb),
    'stores', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'code', code, 'name', name, 'manager_hash', manager_hash,
                 'staff_hash', staff_hash, 'staff_open', staff_open, 'manager_open', manager_open, 'settings', settings) order by created_at) from stores), '[]'::jsonb),
    'months', coalesce((select jsonb_agg(jsonb_build_object('store_id', store_id, 'ym', ym, 'doc', doc) order by store_id, ym) from months), '[]'::jsonb),
    'wishes', coalesce((select jsonb_agg(jsonb_build_object('store_id', store_id, 'ym', ym, 'staff_id', staff_id, 'data', data)) from wishes), '[]'::jsonb),
    'users', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'login_id', login_id, 'name', name, 'pw_hash', pw_hash, 'store_id', store_id,
                 'store_role', store_role, 'staff_id', staff_id, 'link_hash', link_hash, 'created_at', created_at)) from users), '[]'::jsonb),
    'tasks', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'user_id', user_id, 'title', title, 'note', note, 'due', due, 'priority', priority,
                 'done', done, 'done_at', done_at, 'created_at', created_at)) from tasks), '[]'::jsonb));
  insert into app_global(key, value, updated_at) values ('lastBackup', jsonb_build_object('at', now()), now())
  on conflict (key) do update set value = excluded.value, updated_at = now();
  return r;
end $$;

-- 復元：バックアップの内容で上書き・追加する（バックアップにないデータは消さない）。全部成功するか、何も変わらないかのどちらか
create or replace function public.admin_restore(p_token uuid, p_data jsonb) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare e jsonb; n_s int := 0; n_m int := 0; n_w int := 0; n_u int := 0; n_t int := 0;
begin
  perform _auth(p_token, 'admin');
  if coalesce(p_data->>'app','') <> 'mepsfa-shift' then raise exception 'BAD_BACKUP'; end if;
  insert into app_global(key, value, updated_at)
    select key, value, now() from jsonb_each(coalesce(p_data->'global','{}'::jsonb)) where key in ('calendar','notice')
  on conflict (key) do update set value = excluded.value, updated_at = now();
  for e in select * from jsonb_array_elements(coalesce(p_data->'stores','[]'::jsonb)) loop
    insert into stores(id, code, name, manager_hash, staff_hash, staff_open, manager_open, settings, updated_at)
    values ((e->>'id')::uuid, e->>'code', e->>'name', e->>'manager_hash', e->>'staff_hash',
            coalesce((e->>'staff_open')::boolean, true), coalesce((e->>'manager_open')::boolean, true), coalesce(e->'settings','{}'::jsonb), now())
    on conflict (id) do update set code = excluded.code, name = excluded.name, manager_hash = excluded.manager_hash,
      staff_hash = excluded.staff_hash, staff_open = excluded.staff_open, manager_open = excluded.manager_open, settings = excluded.settings, updated_at = now();
    n_s := n_s + 1;
  end loop;
  for e in select * from jsonb_array_elements(coalesce(p_data->'months','[]'::jsonb)) loop
    insert into months(store_id, ym, doc, updated_at) values ((e->>'store_id')::uuid, e->>'ym', coalesce(e->'doc','{}'::jsonb), now())
    on conflict (store_id, ym) do update set doc = excluded.doc, updated_at = now();
    n_m := n_m + 1;
  end loop;
  for e in select * from jsonb_array_elements(coalesce(p_data->'wishes','[]'::jsonb)) loop
    insert into wishes(store_id, ym, staff_id, data, updated_at) values ((e->>'store_id')::uuid, e->>'ym', e->>'staff_id', coalesce(e->'data','{}'::jsonb), now())
    on conflict (store_id, ym, staff_id) do update set data = excluded.data, updated_at = now();
    n_w := n_w + 1;
  end loop;
  for e in select * from jsonb_array_elements(coalesce(p_data->'users','[]'::jsonb)) loop
    insert into users(id, login_id, name, pw_hash, store_id, store_role, staff_id, link_hash, created_at, updated_at)
    values ((e->>'id')::uuid, e->>'login_id', e->>'name', e->>'pw_hash',
            case when exists(select 1 from stores where id = (e->>'store_id')::uuid) then (e->>'store_id')::uuid end,
            e->>'store_role', e->>'staff_id', e->>'link_hash', coalesce((e->>'created_at')::timestamptz, now()), now())
    on conflict (id) do update set login_id = excluded.login_id, name = excluded.name, pw_hash = excluded.pw_hash, store_id = excluded.store_id,
      store_role = excluded.store_role, staff_id = excluded.staff_id, link_hash = excluded.link_hash, updated_at = now();
    n_u := n_u + 1;
  end loop;
  for e in select * from jsonb_array_elements(coalesce(p_data->'tasks','[]'::jsonb)) loop
    insert into tasks(id, user_id, title, note, due, priority, done, done_at, created_at, updated_at)
    values ((e->>'id')::uuid, (e->>'user_id')::uuid, e->>'title', coalesce(e->>'note',''), nullif(e->>'due','')::date, coalesce((e->>'priority')::int, 2),
            coalesce((e->>'done')::boolean, false), nullif(e->>'done_at','')::timestamptz, coalesce((e->>'created_at')::timestamptz, now()), now())
    on conflict (id) do update set title = excluded.title, note = excluded.note, due = excluded.due, priority = excluded.priority,
      done = excluded.done, done_at = excluded.done_at, updated_at = now();
    n_t := n_t + 1;
  end loop;
  return jsonb_build_object('ok', true, 'stores', n_s, 'months', n_m, 'wishes', n_w, 'users', n_u, 'tasks', n_t);
end $$;

-- ---------------------------------------------------------------------
-- 公開する関数（ブラウザから呼べるのはこれだけ）
-- ---------------------------------------------------------------------
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.admin_status(), public.admin_setup(text), public.admin_login(text),
  public.admin_set_password(uuid, text), public.admin_list_stores(uuid),
  public.admin_create_store(uuid, text, text, text, text), public.admin_update_store(uuid, text, text, text, text),
  public.admin_save_global(uuid, text, jsonb), public.get_global(uuid),
  public.store_login(text, text), public.logout(uuid), public.whoami(uuid),
  public.store_lookup(text), public.store_login_staff(text), public.set_staff_open(uuid, boolean),
  public.store_login_manager(text), public.set_manager_open(uuid, boolean),
  public.get_wish_board(uuid, text),
  public.admin_backup_info(uuid), public.admin_export(uuid), public.admin_restore(uuid, jsonb),
  public.get_store(uuid), public.save_store_settings(uuid, jsonb), public.change_store_password(uuid, text, text),
  public.list_months(uuid), public.get_month(uuid, text), public.save_month(uuid, text, jsonb, timestamptz),
  public.delete_month(uuid, text), public.get_wish(uuid, text, text), public.save_wish(uuid, text, text, jsonb),
  public.save_request(uuid, text, text, jsonb),
  public.register_status(), public.admin_set_register(uuid, boolean, text), public.store_register(text, text, text),
  public.admin_delete_store(uuid, text, text),
  public.user_register(text, text, text), public.user_login(text, text), public.user_me(uuid), public.user_logout(uuid),
  public.user_update(uuid, text, text, text), public.user_store_staff(uuid, text), public.user_link_store(uuid, text, text, text, text),
  public.user_unlink_store(uuid), public.user_store_session(uuid),
  public.task_list(uuid), public.task_save(uuid, jsonb), public.task_delete(uuid, uuid), public.task_clear_done(uuid),
  public.admin_list_users(uuid), public.admin_reset_user_password(uuid, text, text), public.admin_delete_user(uuid, text)
to anon, authenticated;

notify pgrst, 'reload schema';

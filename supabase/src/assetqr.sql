-- =====================================================================
--  Chirayu AssetQR — dynamic QR asset register (prefix aqr_)
--  Permanent 8-char QR ID per asset, Excel import, custom fields,
--  history log, Admin + Staff logins. Link: /qr
--  Default admin:  admin@cmch.local / ChirayuQR@1   ← change after login
--  Safe to re-run.
-- =====================================================================

create table if not exists public.aqr_users (
  id              uuid primary key default gen_random_uuid(),
  email           text not null unique,
  full_name       text not null default '',
  role            text not null default 'user' check (role in ('admin','user')),
  pass_hash       text not null,
  active          boolean not null default true,
  is_system       boolean not null default false,
  failed_attempts int not null default 0,
  locked_until    timestamptz,
  created_at      timestamptz not null default now()
);

create table if not exists public.aqr_sessions (
  token      uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.aqr_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '12 hours'
);

create table if not exists public.aqr_assets (
  id          uuid primary key default gen_random_uuid(),
  uid         text not null unique,
  asset_code  text not null default '',
  name        text not null default '',
  category    text not null default '',
  location    text not null default '',
  department  text not null default '',
  user_name   text not null default '',
  status      text not null default '',
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  updated_by  text not null default ''
);
create index if not exists aqr_assets_cat_code_idx on public.aqr_assets(lower(category), lower(asset_code));

create table if not exists public.aqr_logs (
  id         bigserial primary key,
  at         timestamptz not null default now(),
  by_email   text not null default '',
  asset_id   uuid,
  uid        text,
  asset_code text,
  action     text not null,
  changes    jsonb not null default '{}'::jsonb
);
create index if not exists aqr_logs_asset_idx on public.aqr_logs(asset_id, at desc);

create table if not exists public.aqr_settings (
  id            int primary key default 1 check (id = 1),
  org_name      text not null default 'Chirayu University',
  base_url      text not null default '',
  hidden_fields jsonb not null default '["Windows Key","Purchese Amount","Purchase Amount","IP Address"]'::jsonb
);

alter table public.aqr_users    enable row level security;
alter table public.aqr_sessions enable row level security;
alter table public.aqr_assets   enable row level security;
alter table public.aqr_logs     enable row level security;
alter table public.aqr_settings enable row level security;
revoke all on public.aqr_users, public.aqr_sessions, public.aqr_assets, public.aqr_logs, public.aqr_settings from anon, authenticated;
revoke all on sequence public.aqr_logs_id_seq from anon, authenticated;

insert into public.aqr_settings(id) values (1) on conflict (id) do nothing;
insert into public.aqr_users(email, full_name, role, pass_hash)
values ('admin@cmch.local', 'IT Admin', 'admin', extensions.crypt('ChirayuQR@1', extensions.gen_salt('bf')))
on conflict (email) do nothing;
insert into public.aqr_users(email, full_name, role, pass_hash, is_system)
values ('__master', 'Master', 'admin', extensions.crypt(gen_random_uuid()::text, extensions.gen_salt('bf')), true)
on conflict (email) do update set is_system = true, role = 'admin', active = true;

-- ------------------------------------------------------------ helpers
create or replace function public.aqr__auth(p_token uuid, p_role text default null)
returns public.aqr_users language plpgsql security definer set search_path = public as $$
declare u public.aqr_users;
begin
  select usr.* into u from public.aqr_sessions s join public.aqr_users usr on usr.id = s.user_id
   where s.token = p_token and s.expires_at > now() and usr.active;
  if not found then raise exception 'SESSION_EXPIRED'; end if;
  if p_role is not null and u.role <> p_role then raise exception 'FORBIDDEN'; end if;
  update public.aqr_sessions set expires_at = now() + interval '12 hours' where token = p_token;
  return u;
end $$;

create or replace function public.aqr__user_json(u public.aqr_users)
returns jsonb language sql immutable set search_path = public as $$
  select jsonb_build_object('id', u.id, 'email', u.email, 'name', coalesce(nullif(u.full_name,''), u.email),
                            'full_name', u.full_name, 'role', u.role, 'active', u.active, 'created_at', u.created_at,
                            'is_master', u.is_system);
$$;

create or replace function public.aqr__hidden()
returns text[] language sql stable security definer set search_path = public as $$
  select coalesce(array_agg(lower(trim(x))), '{}')
    from public.aqr_settings s, jsonb_array_elements_text(s.hidden_fields) x where s.id = 1;
$$;

create or replace function public.aqr__strip(p jsonb)
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_object_agg(k, v), '{}'::jsonb) from jsonb_each(coalesce(p, '{}'::jsonb)) x(k, v)
   where not (lower(trim(k)) = any(public.aqr__hidden()));
$$;

create or replace function public.aqr__json(a public.aqr_assets, p_full boolean)
returns jsonb language sql stable security definer set search_path = public as $$
  select (to_jsonb(a) - 'data') || jsonb_build_object('data', case when p_full then a.data else public.aqr__strip(a.data) end);
$$;

create or replace function public.aqr__flat(a public.aqr_assets)
returns jsonb language sql immutable set search_path = public as $$
  select jsonb_build_object('asset_code', a.asset_code, 'name', a.name, 'category', a.category, 'location', a.location,
                            'department', a.department, 'user_name', a.user_name, 'status', a.status) || coalesce(a.data, '{}'::jsonb);
$$;

create or replace function public.aqr__diff(o jsonb, n jsonb)
returns jsonb language sql immutable set search_path = public as $$
  select coalesce(jsonb_object_agg(k, jsonb_build_object('from', coalesce(o->>k, ''), 'to', coalesce(n->>k, ''))), '{}'::jsonb)
    from (select jsonb_object_keys(coalesce(o, '{}'::jsonb)) k union select jsonb_object_keys(coalesce(n, '{}'::jsonb))) s
   where coalesce(o->>k, '') is distinct from coalesce(n->>k, '');
$$;

create or replace function public.aqr__clean_data(p jsonb)
returns jsonb language plpgsql immutable set search_path = public as $$
declare r jsonb := '{}'::jsonb; k text; v jsonb;
begin
  if p is null or jsonb_typeof(p) <> 'object' then return r; end if;
  for k, v in select * from jsonb_each(p) loop
    if trim(k) = '' then continue; end if;
    r := r || jsonb_build_object(left(trim(k), 100), left(coalesce(v #>> '{}', ''), 1000));
  end loop;
  return r;
end $$;

create or replace function public.aqr__gen_uid()
returns text language plpgsql volatile set search_path = public, extensions as $$
declare c text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; u text; b bytea; i int;
begin
  loop
    b := extensions.gen_random_bytes(8); u := '';
    for i in 0..7 loop u := u || substr(c, (get_byte(b, i) % 32) + 1, 1); end loop;
    exit when not exists (select 1 from public.aqr_assets where uid = u);
  end loop;
  return u;
end $$;

-- upsert one row (no logging) — used by save + bulk
create or replace function public.aqr__upsert(p jsonb, p_by text)
returns public.aqr_assets language plpgsql security definer set search_path = public as $$
declare a public.aqr_assets; v_id uuid := nullif(p->>'id','')::uuid; v_uid text := upper(nullif(trim(coalesce(p->>'uid','')),''));
begin
  if v_uid is not null and v_uid !~ '^[A-Z0-9]{6,16}$' then v_uid := null; end if;
  if v_id is not null then select * into a from public.aqr_assets where id = v_id; end if;
  if found and v_id is not null then
    update public.aqr_assets set
      asset_code = left(trim(coalesce(p->>'asset_code','')), 200), name = left(trim(coalesce(p->>'name','')), 300),
      category = left(trim(coalesce(p->>'category','')), 120), location = left(trim(coalesce(p->>'location','')), 200),
      department = left(trim(coalesce(p->>'department','')), 200), user_name = left(trim(coalesce(p->>'user_name','')), 200),
      status = left(trim(coalesce(p->>'status','')), 80), data = public.aqr__clean_data(p->'data'),
      updated_at = now(), updated_by = p_by
    where id = v_id returning * into a;
  else
    if v_uid is null or exists (select 1 from public.aqr_assets where uid = v_uid) then v_uid := public.aqr__gen_uid(); end if;
    insert into public.aqr_assets(id, uid, asset_code, name, category, location, department, user_name, status, data, updated_by)
    values (coalesce(v_id, gen_random_uuid()), v_uid, left(trim(coalesce(p->>'asset_code','')), 200), left(trim(coalesce(p->>'name','')), 300),
            left(trim(coalesce(p->>'category','')), 120), left(trim(coalesce(p->>'location','')), 200),
            left(trim(coalesce(p->>'department','')), 200), left(trim(coalesce(p->>'user_name','')), 200),
            left(trim(coalesce(p->>'status','')), 80), public.aqr__clean_data(p->'data'), p_by)
    returning * into a;
  end if;
  return a;
end $$;

-- ------------------------------------------------------------ auth
create or replace function public.aqr_login(p_email text, p_password text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u public.aqr_users; t uuid;
begin
  delete from public.aqr_sessions where expires_at < now();
  select * into u from public.aqr_users where lower(email) = lower(trim(coalesce(p_email,''))) and not is_system;
  if not found then return jsonb_build_object('error','INVALID_LOGIN'); end if;
  if u.locked_until is not null and u.locked_until > now() then return jsonb_build_object('error','LOCKED'); end if;
  if u.pass_hash <> extensions.crypt(coalesce(p_password,''), u.pass_hash) then
    update public.aqr_users set failed_attempts = failed_attempts + 1,
           locked_until = case when failed_attempts + 1 >= 5 then now() + interval '10 minutes' end where id = u.id;
    return jsonb_build_object('error','INVALID_LOGIN');
  end if;
  if not u.active then return jsonb_build_object('error','INACTIVE'); end if;
  update public.aqr_users set failed_attempts = 0, locked_until = null where id = u.id;
  insert into public.aqr_sessions(user_id) values (u.id) returning token into t;
  return jsonb_build_object('token', t, 'user', public.aqr__user_json(u));
end $$;

create or replace function public.aqr_logout(p_token uuid)
returns void language sql security definer set search_path = public as $$
  delete from public.aqr_sessions where token = p_token;
$$;

create or replace function public.aqr_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  return public.aqr__user_json(public.aqr__auth(p_token));
exception when others then return null;
end $$;

create or replace function public.aqr_change_password(p_token uuid, p_old text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare u public.aqr_users;
begin
  u := public.aqr__auth(p_token);
  if u.pass_hash <> extensions.crypt(coalesce(p_old,''), u.pass_hash) then raise exception 'WRONG_OLD_PASSWORD'; end if;
  if length(coalesce(p_new,'')) < 6 then raise exception 'PASSWORD_TOO_SHORT'; end if;
  update public.aqr_users set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf')) where id = u.id;
end $$;

-- ------------------------------------------------------------ assets
create or replace function public.aqr_assets(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.aqr_users;
begin
  u := public.aqr__auth(p_token);
  return coalesce((select jsonb_agg(public.aqr__json(a, u.role = 'admin') order by a.created_at, a.id) from public.aqr_assets a), '[]'::jsonb);
end $$;

create or replace function public.aqr_save(p_token uuid, p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.aqr_users; o public.aqr_assets; a public.aqr_assets; ch jsonb;
begin
  u := public.aqr__auth(p_token, 'admin');
  if trim(coalesce(p->>'category','')) = '' then raise exception 'CATEGORY_REQUIRED'; end if;
  if trim(coalesce(p->>'name','')) = '' and trim(coalesce(p->>'asset_code','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  if nullif(p->>'id','') is not null then select * into o from public.aqr_assets where id = (p->>'id')::uuid; end if;
  a := public.aqr__upsert(p, u.email);
  if o.id is null then
    insert into public.aqr_logs(by_email, asset_id, uid, asset_code, action) values (u.email, a.id, a.uid, a.asset_code, 'create');
  else
    ch := public.aqr__diff(public.aqr__flat(o), public.aqr__flat(a));
    if ch <> '{}'::jsonb then
      insert into public.aqr_logs(by_email, asset_id, uid, asset_code, action, changes) values (u.email, a.id, a.uid, a.asset_code, 'update', ch);
    end if;
  end if;
  return public.aqr__json(a, true);
end $$;

create or replace function public.aqr_bulk(p_token uuid, p_rows jsonb)
returns int language plpgsql security definer set search_path = public as $$
declare u public.aqr_users; r jsonb; n int := 0;
begin
  u := public.aqr__auth(p_token, 'admin');
  if jsonb_typeof(p_rows) <> 'array' then raise exception 'INVALID_ROWS'; end if;
  if jsonb_array_length(p_rows) > 1000 then raise exception 'TOO_MANY_ROWS'; end if;
  for r in select * from jsonb_array_elements(p_rows) loop
    perform public.aqr__upsert(r, u.email); n := n + 1;
  end loop;
  insert into public.aqr_logs(by_email, action, changes)
  values (u.email, 'import', jsonb_build_object('rows', jsonb_build_object('from', '', 'to', n || ' rows imported')));
  return n;
end $$;

create or replace function public.aqr_remove(p_token uuid, p_ids uuid[])
returns int language plpgsql security definer set search_path = public as $$
declare u public.aqr_users; n int;
begin
  u := public.aqr__auth(p_token, 'admin');
  insert into public.aqr_logs(by_email, asset_id, uid, asset_code, action)
  select u.email, id, uid, asset_code, 'delete' from public.aqr_assets where id = any(p_ids);
  delete from public.aqr_assets where id = any(p_ids);
  get diagnostics n = row_count;
  return n;
end $$;

create or replace function public.aqr_staff_update(p_token uuid, p_id uuid, p_status text, p_remark text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.aqr_users; o public.aqr_assets; a public.aqr_assets; ch jsonb;
begin
  u := public.aqr__auth(p_token);
  select * into o from public.aqr_assets where id = p_id;
  if not found then raise exception 'NOT_FOUND'; end if;
  update public.aqr_assets set status = left(trim(coalesce(p_status,'')), 80),
         data = data || jsonb_build_object('Remark', left(trim(coalesce(p_remark,'')), 1000)),
         updated_at = now(), updated_by = u.email
   where id = p_id returning * into a;
  ch := public.aqr__diff(public.aqr__flat(o), public.aqr__flat(a));
  if ch <> '{}'::jsonb then
    insert into public.aqr_logs(by_email, asset_id, uid, asset_code, action, changes) values (u.email, a.id, a.uid, a.asset_code, 'update', ch);
  end if;
  return public.aqr__json(a, u.role = 'admin');
end $$;

create or replace function public.aqr_public_asset(p_uid text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object('uid', a.uid, 'asset_code', a.asset_code, 'name', a.name, 'category', a.category,
                            'location', a.location, 'department', a.department, 'user_name', a.user_name, 'status', a.status,
                            'updated_at', a.updated_at, 'data', public.aqr__strip(a.data),
                            'org_name', (select org_name from public.aqr_settings where id = 1))
    from public.aqr_assets a where a.uid = upper(trim(coalesce(p_uid,'')));
$$;

create or replace function public.aqr_logs(p_token uuid, p_asset_id uuid default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.aqr_users;
begin
  u := public.aqr__auth(p_token);
  return coalesce((select jsonb_agg(case when u.role = 'admin' then to_jsonb(l)
                                         else (to_jsonb(l) - 'changes') || jsonb_build_object('changes', public.aqr__strip(l.changes)) end
                                    order by l.at desc, l.id desc)
                     from (select * from public.aqr_logs where p_asset_id is null or asset_id = p_asset_id
                            order by at desc, id desc limit case when p_asset_id is null then 500 else 100 end) l), '[]'::jsonb);
end $$;

-- ------------------------------------------------------------ users
create or replace function public.aqr_users(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.aqr__auth(p_token, 'admin');
  return coalesce((select jsonb_agg(public.aqr__user_json(u) order by u.created_at) from public.aqr_users u where not u.is_system), '[]'::jsonb);
end $$;

create or replace function public.aqr_create_user(p_token uuid, p_name text, p_email text, p_password text, p_role text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare me public.aqr_users; u public.aqr_users; v_email text := lower(trim(coalesce(p_email,'')));
begin
  me := public.aqr__auth(p_token, 'admin');
  if v_email = '' or v_email like '\_\_%' then raise exception 'EMAIL_REQUIRED'; end if;
  if coalesce(p_role,'') not in ('admin','user') then raise exception 'INVALID_ROLE'; end if;
  if length(coalesce(p_password,'')) < 6 then raise exception 'PASSWORD_TOO_SHORT'; end if;
  if exists (select 1 from public.aqr_users where lower(email) = v_email) then raise exception 'EMAIL_TAKEN'; end if;
  insert into public.aqr_users(email, full_name, role, pass_hash)
  values (v_email, left(trim(coalesce(p_name,'')), 120), p_role, extensions.crypt(p_password, extensions.gen_salt('bf')))
  returning * into u;
  return public.aqr__user_json(u);
end $$;

create or replace function public.aqr_update_user(p_token uuid, p_id uuid, p_patch jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare me public.aqr_users; u public.aqr_users;
begin
  me := public.aqr__auth(p_token, 'admin');
  if me.id = p_id then raise exception 'CANNOT_CHANGE_SELF'; end if;
  select * into u from public.aqr_users where id = p_id and not is_system;
  if not found then raise exception 'NOT_FOUND'; end if;
  if p_patch ? 'role' and p_patch->>'role' not in ('admin','user') then raise exception 'INVALID_ROLE'; end if;
  if p_patch ? 'password' and length(coalesce(p_patch->>'password','')) < 6 then raise exception 'PASSWORD_TOO_SHORT'; end if;
  update public.aqr_users set
    role = coalesce(p_patch->>'role', role),
    active = coalesce((p_patch->>'active')::boolean, active),
    full_name = coalesce(p_patch->>'full_name', full_name),
    pass_hash = case when p_patch ? 'password' then extensions.crypt(p_patch->>'password', extensions.gen_salt('bf')) else pass_hash end,
    failed_attempts = 0, locked_until = null
  where id = p_id returning * into u;
  if not u.active then delete from public.aqr_sessions where user_id = u.id; end if;
  return public.aqr__user_json(u);
end $$;

create or replace function public.aqr_delete_user(p_token uuid, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
declare me public.aqr_users;
begin
  me := public.aqr__auth(p_token, 'admin');
  if me.id = p_id then raise exception 'CANNOT_CHANGE_SELF'; end if;
  delete from public.aqr_users where id = p_id and not is_system;
end $$;

-- ------------------------------------------------------------ settings
create or replace function public.aqr_settings(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.aqr__auth(p_token);
  return (select to_jsonb(s) - 'id' from public.aqr_settings s where id = 1);
end $$;

create or replace function public.aqr_save_settings(p_token uuid, p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.aqr__auth(p_token, 'admin');
  update public.aqr_settings set
    org_name = left(coalesce(nullif(trim(p->>'org_name'),''), 'Chirayu University'), 120),
    base_url = left(trim(coalesce(p->>'base_url','')), 300),
    hidden_fields = case when jsonb_typeof(p->'hidden_fields') = 'array' then p->'hidden_fields' else hidden_fields end
  where id = 1;
  return (select to_jsonb(s) - 'id' from public.aqr_settings s where id = 1);
end $$;

revoke execute on function public.aqr__auth(uuid, text), public.aqr__user_json(public.aqr_users), public.aqr__hidden(),
  public.aqr__strip(jsonb), public.aqr__json(public.aqr_assets, boolean), public.aqr__flat(public.aqr_assets),
  public.aqr__diff(jsonb, jsonb), public.aqr__clean_data(jsonb), public.aqr__gen_uid(), public.aqr__upsert(jsonb, text)
  from public, anon, authenticated;

grant execute on function
  public.aqr_login(text, text), public.aqr_logout(uuid), public.aqr_me(uuid), public.aqr_change_password(uuid, text, text),
  public.aqr_assets(uuid), public.aqr_save(uuid, jsonb), public.aqr_bulk(uuid, jsonb), public.aqr_remove(uuid, uuid[]),
  public.aqr_staff_update(uuid, uuid, text, text), public.aqr_public_asset(text), public.aqr_logs(uuid, uuid),
  public.aqr_users(uuid), public.aqr_create_user(uuid, text, text, text, text), public.aqr_update_user(uuid, uuid, jsonb),
  public.aqr_delete_user(uuid, uuid), public.aqr_settings(uuid), public.aqr_save_settings(uuid, jsonb)
to anon, authenticated;

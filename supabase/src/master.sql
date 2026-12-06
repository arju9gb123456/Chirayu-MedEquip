-- =====================================================================
--  Chirayu Platform — MASTER panel
--  One master login controls every module (Biomedical + IT).
--  Default master:  master / Master@123   ← change it right after first login
--  Safe to re-run.
-- =====================================================================

create table if not exists public.app_masters (
  id              uuid primary key default gen_random_uuid(),
  name            text not null,
  username        text not null unique,
  pin_hash        text not null,
  active          boolean not null default true,
  failed_attempts int not null default 0,
  locked_until    timestamptz,
  created_at      timestamptz not null default now()
);

create table if not exists public.app_master_sessions (
  token      uuid primary key default gen_random_uuid(),
  master_id  uuid not null references public.app_masters(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '12 hours'
);

alter table public.app_masters         enable row level security;
alter table public.app_master_sessions enable row level security;
revoke all on public.app_masters, public.app_master_sessions from anon, authenticated;

insert into public.app_masters(name, username, pin_hash)
values ('Master Admin', 'master', extensions.crypt('Master@123', extensions.gen_salt('bf')))
on conflict (username) do nothing;

-- ------------------------------------------------------------ helpers
create or replace function public.app__master_auth(p_token uuid)
returns public.app_masters language plpgsql security definer set search_path = public as $$
declare m public.app_masters;
begin
  select am.* into m from public.app_master_sessions s join public.app_masters am on am.id = s.master_id
   where s.token = p_token and s.expires_at > now() and am.active;
  if not found then raise exception 'SESSION_EXPIRED'; end if;
  update public.app_master_sessions set expires_at = now() + interval '12 hours' where token = p_token;
  return m;
end $$;

create or replace function public.app__master_json(m public.app_masters)
returns jsonb language sql immutable set search_path = public as $$
  select jsonb_build_object('id', m.id, 'name', m.name, 'username', m.username, 'active', m.active,
                            'created_at', m.created_at);
$$;

-- ------------------------------------------------------------ auth
create or replace function public.app_master_login(p_username text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare m public.app_masters; t uuid;
begin
  delete from public.app_master_sessions where expires_at < now();
  select * into m from public.app_masters where lower(username) = lower(trim(coalesce(p_username,'')));
  if not found or not m.active then return jsonb_build_object('error','INVALID_LOGIN'); end if;
  if m.locked_until is not null and m.locked_until > now() then return jsonb_build_object('error','LOCKED'); end if;
  if m.pin_hash <> extensions.crypt(coalesce(p_pin,''), m.pin_hash) then
    update public.app_masters
       set failed_attempts = failed_attempts + 1,
           locked_until = case when failed_attempts + 1 >= 5 then now() + interval '15 minutes' end
     where id = m.id;
    return jsonb_build_object('error','INVALID_LOGIN');
  end if;
  update public.app_masters set failed_attempts = 0, locked_until = null where id = m.id;
  insert into public.app_master_sessions(master_id) values (m.id) returning token into t;
  return jsonb_build_object('token', t, 'master', public.app__master_json(m));
end $$;

create or replace function public.app_master_logout(p_token uuid)
returns void language sql security definer set search_path = public as $$
  delete from public.app_master_sessions where token = p_token;
$$;

create or replace function public.app_master_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  return public.app__master_json(public.app__master_auth(p_token));
exception when others then
  return null;
end $$;

create or replace function public.app_master_change_pin(p_token uuid, p_old text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare m public.app_masters;
begin
  m := public.app__master_auth(p_token);
  if m.pin_hash <> extensions.crypt(coalesce(p_old,''), m.pin_hash) then raise exception 'WRONG_OLD_PIN'; end if;
  if length(coalesce(p_new,'')) < 6 then raise exception 'PIN_TOO_SHORT'; end if;
  update public.app_masters set pin_hash = extensions.crypt(p_new, extensions.gen_salt('bf')) where id = m.id;
end $$;

-- ------------------------------------------------------------ masters CRUD
create or replace function public.app_master_list(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.app__master_auth(p_token);
  return coalesce((select jsonb_agg(public.app__master_json(m) order by m.created_at) from public.app_masters m), '[]'::jsonb);
end $$;

create or replace function public.app_master_save(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare me public.app_masters; m public.app_masters; v_id uuid := nullif(p_data->>'id','')::uuid;
        v_user text := lower(trim(coalesce(p_data->>'username',''))); v_pin text := coalesce(p_data->>'pin','');
        v_active boolean := coalesce((p_data->>'active')::boolean, true);
begin
  me := public.app__master_auth(p_token);
  if trim(coalesce(p_data->>'name','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  if v_user = '' then raise exception 'USERNAME_REQUIRED'; end if;
  if exists (select 1 from public.app_masters where lower(username) = v_user and (v_id is null or id <> v_id)) then
    raise exception 'USERNAME_TAKEN';
  end if;
  if v_pin <> '' and length(v_pin) < 6 then raise exception 'PIN_TOO_SHORT'; end if;
  if v_id is null then
    if v_pin = '' then raise exception 'PIN_REQUIRED'; end if;
    insert into public.app_masters(name, username, pin_hash, active)
    values (trim(p_data->>'name'), v_user, extensions.crypt(v_pin, extensions.gen_salt('bf')), v_active)
    returning * into m;
  else
    if v_id = me.id and not v_active then raise exception 'CANNOT_DISABLE_SELF'; end if;
    update public.app_masters set name = trim(p_data->>'name'), username = v_user, active = v_active,
           pin_hash = case when v_pin <> '' then extensions.crypt(v_pin, extensions.gen_salt('bf')) else pin_hash end,
           failed_attempts = 0, locked_until = null
     where id = v_id returning * into m;
    if not found then raise exception 'NOT_FOUND'; end if;
    if not v_active then delete from public.app_master_sessions where master_id = m.id; end if;
  end if;
  return public.app__master_json(m);
end $$;

create or replace function public.app_master_delete(p_token uuid, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
declare me public.app_masters;
begin
  me := public.app__master_auth(p_token);
  if me.id = p_id then raise exception 'CANNOT_DELETE_SELF'; end if;
  delete from public.app_masters where id = p_id;
end $$;

-- ------------------------------------------------------------ overview
create or replace function public.app_master_overview(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.app__master_auth(p_token);
  return jsonb_build_object(
{OVERVIEW}
  );
end $$;

-- opens a module as the hidden Master admin → returns a normal module session token
create or replace function public.app_master_open(p_token uuid, p_module text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare m public.app_masters; t uuid; v_uid uuid;
begin
  m := public.app__master_auth(p_token);
{OPEN}
  raise exception 'INVALID_MODULE';
end $$;

revoke execute on function public.app__master_auth(uuid) from public, anon, authenticated;
revoke execute on function public.app__master_json(public.app_masters) from public, anon, authenticated;

grant execute on function
  public.app_master_login(text, text), public.app_master_logout(uuid), public.app_master_me(uuid),
  public.app_master_change_pin(uuid, text, text), public.app_master_list(uuid),
  public.app_master_save(uuid, jsonb), public.app_master_delete(uuid, uuid),
  public.app_master_overview(uuid), public.app_master_open(uuid, text)
to anon, authenticated;

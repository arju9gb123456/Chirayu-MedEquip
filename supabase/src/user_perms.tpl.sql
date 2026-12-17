-- =====================================================================
--  Chirayu Platform — "User" role with admin-controlled permissions
--  for prefix "{P}_"
--   * roles: admin (full access) · technician (My Jobs) · user (data entry)
--   * a user can do only what the admin ticked in users.perms
--   * the server checks every permission; hiding buttons is only cosmetic
--  Safe to re-run.
-- =====================================================================

alter table public.{P}_users add column if not exists perms jsonb not null default '{}'::jsonb;
alter table public.{P}_users add column if not exists last_login_at timestamptz;
alter table public.{P}_users add column if not exists last_seen_at  timestamptz;
alter table public.{P}_users drop constraint if exists {P}_users_role_check;
alter table public.{P}_users add constraint {P}_users_role_check
  check (role in ('admin','technician','user'));

-- every permission an admin can tick for a user
create or replace function public.{P}__perm_keys()
returns text[] language sql immutable as $$
  select array['equip_view','equip_add','equip_edit','equip_delete','doc_add','doc_delete','qr_print',
               'complaint_view','complaint_edit','complaint_close','complaint_delete',
               'nabh_view','pm_add','cal_add','condemn_add','record_delete','checklist_edit','audit_view',
               'tech_view','settings'];
$$;

create or replace function public.{P}__clean_perms(p jsonb)
returns jsonb language sql immutable set search_path = public as $$
  select coalesce(jsonb_object_agg(k, true), '{}'::jsonb)
    from unnest(public.{P}__perm_keys()) k
   where p is not null and jsonb_typeof(p) = 'object' and (p->>k) = 'true';
$$;

create or replace function public.{P}__user_json(u public.{P}_users)
returns jsonb language sql immutable set search_path = public as $$
  select jsonb_build_object('id',u.id,'role',u.role,'name',u.name,'post',u.post,
                            'mobile',u.mobile,'username',u.username,'active',u.active,
                            'created_at',u.created_at,
                            'last_login_at',u.last_login_at,'last_seen_at',u.last_seen_at,
                            'perms', case when u.role = 'user' then u.perms else '{}'::jsonb end);
$$;

-- admin can do everything; a user only what is ticked. p_perm may be 'a|b' (any of)
create or replace function public.{P}__can(u public.{P}_users, p_perm text)
returns boolean language sql stable set search_path = public as $$
  select u.role = 'admin'
      or (u.role = 'user' and exists (select 1 from unnest(string_to_array(p_perm, '|')) k
                                       where (u.perms->>trim(k)) = 'true'));
$$;

-- p_role: null = any login · 'admin'/'technician'/'user' = exact role
--         'hub' = admin or user · anything else = permission key(s)
create or replace function public.{P}__auth(p_token uuid, p_role text default null)
returns public.{P}_users
language plpgsql security definer set search_path = public, extensions as $$
declare u public.{P}_users;
begin
  select usr.* into u
    from public.{P}_sessions s join public.{P}_users usr on usr.id = s.user_id
   where s.token = p_token and s.expires_at > now() and usr.active;
  if not found then raise exception 'SESSION_EXPIRED'; end if;
  if p_role is null then
    null;
  elsif p_role in ('admin','technician','user') then
    if u.role <> p_role then raise exception 'FORBIDDEN'; end if;
  elsif p_role = 'hub' then
    if u.role not in ('admin','user') then raise exception 'FORBIDDEN'; end if;
  elsif not public.{P}__can(u, p_role) then
    raise exception 'FORBIDDEN';
  end if;
  update public.{P}_sessions set expires_at = now() + interval '12 hours' where token = p_token;
  if u.last_seen_at is null or u.last_seen_at < now() - interval '2 minutes' then
    update public.{P}_users set last_seen_at = now() where id = u.id;      -- not audited (skipped field)
  end if;
  perform set_config('{P}.user', u.name, true);
  perform set_config('{P}.role', u.role, true);
  perform set_config('{P}.uid', u.id::text, true);
  perform set_config('{P}.uname', u.username, true);
  return u;
end $$;

revoke execute on function public.{P}__perm_keys() from public, anon, authenticated;
revoke execute on function public.{P}__clean_perms(jsonb) from public, anon, authenticated;
revoke execute on function public.{P}__user_json(public.{P}_users) from public, anon, authenticated;
revoke execute on function public.{P}__can(public.{P}_users, text) from public, anon, authenticated;
revoke execute on function public.{P}__auth(uuid, text) from public, anon, authenticated;

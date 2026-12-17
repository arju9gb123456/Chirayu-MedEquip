-- =====================================================================
--  Chirayu Platform — Activity log for prefix "{P}_"
--   * every add / edit / delete with WHO (user id + login ID), WHEN and
--     WHAT changed (old → new) — written by a trigger, cannot be edited
--   * login, logout and failed login attempts
--   * filtered list (by person, record type, action, dates, text) + summary
--  Safe to re-run.
-- =====================================================================

alter table public.{P}_audit add column if not exists user_id  uuid;
alter table public.{P}_audit add column if not exists username text not null default '';
create index if not exists {P}_audit_user_idx on public.{P}_audit(user_id, id desc);
create index if not exists {P}_audit_entity_idx on public.{P}_audit(entity, id desc);

-- login / logout / failed login (u may be null for an unknown login ID)
create or replace function public.{P}__log_session(u public.{P}_users, p_action text, p_summary text)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into public.{P}_audit(user_id, username, user_name, user_role, action, entity, entity_id, summary, changes)
  values (u.id, coalesce(u.username, ''), coalesce(u.name, 'Unknown'), coalesce(u.role, 'unknown'),
          p_action, 'session', coalesce(u.id::text, ''), left(coalesce(p_summary, ''), 200), '{}'::jsonb);
end $$;

create or replace function public.{P}_logout(p_token uuid)
returns void language plpgsql security definer set search_path = public as $$
declare u public.{P}_users;
begin
  select usr.* into u from public.{P}_sessions s join public.{P}_users usr on usr.id = s.user_id where s.token = p_token;
  if found and not u.is_system then perform public.{P}__log_session(u, 'logout', 'Logged out'); end if;
  delete from public.{P}_sessions where token = p_token;
end $$;

-- data changes: same as before + user id / login ID of the person
create or replace function public.{P}__audit_trg()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  skip text[] := array['img_front','img_back','img_label','data','photo','signature','pin_hash',
                       'edit_log','updated_at','failed_attempts','locked_until','last_login_at','last_seen_at'];
  o jsonb; n jsonb; ch jsonb := '{}'::jsonb; k text; v_id text; v_sum text; v_ent text;
begin
  if tg_op <> 'INSERT' then o := to_jsonb(old) - skip; end if;
  if tg_op <> 'DELETE' then n := to_jsonb(new) - skip; end if;
  if tg_op = 'UPDATE' then
    for k in select jsonb_object_keys(n) loop
      if (n -> k) is distinct from (o -> k) then
        ch := ch || jsonb_build_object(k, jsonb_build_array(o -> k, n -> k));
      end if;
    end loop;
    if ch = '{}'::jsonb then return null; end if;
  elsif tg_op = 'INSERT' then
    ch := n;
  else
    ch := o;
  end if;
  v_ent := replace(tg_table_name, '{P}_', '');
  v_id  := coalesce(n->>'id', o->>'id', n->>'key', o->>'key', n->>'category', o->>'category', '');
  v_sum := coalesce(n->>'code', o->>'code', n->>'name', o->>'name', n->>'file_name', o->>'file_name',
                    n->>'equipment_id', o->>'equipment_id', v_id);
  insert into public.{P}_audit(user_id, username, user_name, user_role, action, entity, entity_id, summary, changes)
  values (nullif(current_setting('{P}.uid', true), '')::uuid,
          coalesce(current_setting('{P}.uname', true), ''),
          coalesce(nullif(current_setting('{P}.user', true), ''), 'Public'),
          coalesce(nullif(current_setting('{P}.role', true), ''), 'public'),
          lower(tg_op), v_ent, v_id, left(v_sum, 200), ch);
  return null;
end $$;

-- p_f: { user_id, entity, action, from, to (ISO timestamps), q }
create or replace function public.{P}_activity_list(p_token uuid, p_f jsonb default '{}'::jsonb,
                                                    p_before bigint default null, p_limit int default 200)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_user uuid := nullif(p_f->>'user_id','')::uuid;
        v_name text;
        v_ent  text := nullif(p_f->>'entity','');
        v_act  text := nullif(p_f->>'action','');
        v_from timestamptz := nullif(p_f->>'from','')::timestamptz;
        v_to   timestamptz := nullif(p_f->>'to','')::timestamptz;
        v_q    text := nullif(lower(trim(coalesce(p_f->>'q',''))),'');
begin
  perform public.{P}__auth(p_token, 'audit_view');
  if v_user is not null then select name into v_name from public.{P}_users where id = v_user; end if;
  return coalesce((select jsonb_agg(to_jsonb(a) order by a.id desc) from (
      select * from public.{P}_audit
       where (p_before is null or id < p_before)
         and (v_user is null or user_id = v_user or (user_id is null and user_name = v_name))
         and (v_ent  is null or entity = v_ent)
         and (v_act  is null or action = v_act or (v_act = 'save' and action in ('insert','update')))
         and (v_from is null or at >= v_from)
         and (v_to   is null or at <  v_to)
         and (v_q    is null or strpos(lower(user_name || ' ' || username || ' ' || summary || ' ' || entity_id || ' ' || changes::text), v_q) > 0)
       order by id desc limit least(greatest(coalesce(p_limit, 200), 1), 1000)) a), '[]'::jsonb);
end $$;

-- summary since p_since (client sends local midnight): totals + per person
create or replace function public.{P}_activity_stats(p_token uuid, p_since timestamptz)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.{P}__auth(p_token, 'audit_view');
  return jsonb_build_object(
    'changes',      (select count(*) from public.{P}_audit where at >= p_since and entity <> 'session'),
    'logins',       (select count(*) from public.{P}_audit where at >= p_since and action = 'login'),
    'failed',       (select count(*) from public.{P}_audit where at >= p_since and action = 'login_failed'),
    'deletes',      (select count(*) from public.{P}_audit where at >= p_since and action = 'delete'),
    'active_users', (select count(distinct coalesce(user_id::text, user_name)) from public.{P}_audit
                      where at >= p_since and user_role not in ('public','unknown')),
    'people', coalesce((select jsonb_agg(x order by x.last_at desc) from (
        select max(user_id::text) as user_id, user_name, max(user_role) as user_role,
               count(*) filter (where entity <> 'session') as changes,
               count(*) filter (where action = 'login') as logins,
               count(*) filter (where action = 'delete') as deletes,
               max(at) as last_at
          from public.{P}_audit
         where at >= p_since and user_role not in ('public','unknown')
         group by coalesce(user_id::text, user_name), user_name) x), '[]'::jsonb));
end $$;

revoke execute on function public.{P}__log_session(public.{P}_users, text, text) from public, anon, authenticated;
revoke execute on function public.{P}__audit_trg() from public, anon, authenticated;
grant execute on function
  public.{P}_logout(uuid), public.{P}_activity_list(uuid, jsonb, bigint, int), public.{P}_activity_stats(uuid, timestamptz)
to anon, authenticated;

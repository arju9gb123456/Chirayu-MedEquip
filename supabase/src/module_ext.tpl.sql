-- =====================================================================
--  Chirayu Platform — module extension for prefix "{P}_"
--   * extra jsonb on equipment (IT details: asset tag, IP, user, keys …)
--   * private fields never leave the server on the public QR page
--   * hidden system "Master" user (used only by the Master panel)
--   * label / ST-18 print settings
--  Safe to re-run.
-- =====================================================================

alter table public.{P}_equipment add column if not exists extra jsonb not null default '{}'::jsonb;
alter table public.{P}_users     add column if not exists is_system boolean not null default false;

insert into public.{P}_settings(key, value) values
  ('private_fields',  '["windows_key","purchase_amount","ip_address","mac_address","password","remarks_private"]'),
  ('label_layout',    '"{LABEL_LAYOUT}"'),
  ('label_barcode',   '{LABEL_BARCODE}'),
  ('label_header',    '"{LABEL_HEADER}"'),
  ('label_show_name', 'true'),
  ('label_skip',      '0'),
  ('label_off_x',     '0'),
  ('label_off_y',     '0')
on conflict (key) do nothing;

-- hidden master user (random PIN — nobody can log in with it directly)
insert into public.{P}_users(role, name, post, username, pin_hash, is_system)
values ('admin', 'Master', 'Master Admin', '__master',
        extensions.crypt(gen_random_uuid()::text, extensions.gen_salt('bf')), true)
on conflict (username) do update set is_system = true, role = 'admin', active = true;

-- ------------------------------------------------------------ helpers
create or replace function public.{P}__admin_count(p_exclude uuid default null)
returns int language sql stable security definer set search_path = public as $$
  select count(*)::int from public.{P}_users
   where role = 'admin' and active and not is_system and (p_exclude is null or id <> p_exclude);
$$;

create or replace function public.{P}__public_extra(p jsonb)
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_object_agg(k, v), '{}'::jsonb)
    from jsonb_each(coalesce(p, '{}'::jsonb)) x(k, v)
   where not exists (
     select 1 from jsonb_array_elements_text(
       coalesce((select value from public.{P}_settings where key = 'private_fields'), '[]'::jsonb)) pf
      where lower(pf) = lower(x.k));
$$;

create or replace function public.{P}__clean_extra(p jsonb)
returns jsonb language plpgsql immutable set search_path = public as $$
declare r jsonb := '{}'::jsonb; k text; v jsonb;
begin
  if p is null or jsonb_typeof(p) <> 'object' then return '{}'::jsonb; end if;
  for k, v in select * from jsonb_each(p) loop
    k := left(regexp_replace(lower(trim(k)), '[^a-z0-9_]+', '_', 'g'), 60);
    if k = '' or v is null or jsonb_typeof(v) = 'null' then continue; end if;
    if jsonb_typeof(v) <> 'string' then v := to_jsonb(v #>> '{}'); end if;
    if trim(v #>> '{}') = '' then continue; end if;
    r := r || jsonb_build_object(k, left(trim(v #>> '{}'), 500));
  end loop;
  if length(r::text) > 20000 then raise exception 'EXTRA_TOO_LARGE'; end if;
  return r;
end $$;

-- ------------------------------------------------------------ auth
create or replace function public.{P}_login(p_username text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u public.{P}_users; t uuid; uname text := lower(trim(coalesce(p_username,'')));
begin
  delete from public.{P}_sessions where expires_at < now();
  select * into u from public.{P}_users
   where not is_system
     and (lower(username) = uname or (role = 'technician' and mobile = trim(p_username)))
   order by (lower(username) = uname) desc limit 1;
  if not found or not u.active then
    perform public.{P}__log_session(u, 'login_failed', case when not found then 'Unknown login ID: ' || left(trim(coalesce(p_username,'')), 60) else 'Account disabled' end);
    return jsonb_build_object('error','INVALID_LOGIN');
  end if;
  if u.locked_until is not null and u.locked_until > now() then
    perform public.{P}__log_session(u, 'login_failed', 'Account locked (too many wrong PINs)');
    return jsonb_build_object('error','LOCKED');
  end if;
  if u.pin_hash <> extensions.crypt(coalesce(p_pin,''), u.pin_hash) then
    update public.{P}_users
       set failed_attempts = failed_attempts + 1,
           locked_until = case when failed_attempts + 1 >= 5 then now() + interval '10 minutes' end
     where id = u.id;
    perform public.{P}__log_session(u, 'login_failed', 'Wrong PIN (attempt ' || (u.failed_attempts + 1) || ' of 5)');
    return jsonb_build_object('error','INVALID_LOGIN');
  end if;
  update public.{P}_users set failed_attempts = 0, locked_until = null, last_login_at = now(), last_seen_at = now()
   where id = u.id returning * into u;
  perform public.{P}__log_session(u, 'login', 'Logged in');
  insert into public.{P}_sessions(user_id) values (u.id) returning token into t;
  return jsonb_build_object('token', t, 'user', public.{P}__user_json(u));
end $$;

create or replace function public.{P}_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.{P}_users;
begin
  u := public.{P}__auth(p_token);
  return public.{P}__user_json(u) || jsonb_build_object('is_master', u.is_system);
exception when others then
  return null;
end $$;

-- ------------------------------------------------------------ public
create or replace function public.{P}_get_equipment(p_id text)
returns jsonb language sql stable security definer set search_path = public as $$
  select (to_jsonb(e) - 'extra') || jsonb_build_object('extra', public.{P}__public_extra(e.extra))
    from public.{P}_equipment e where e.id = trim(p_id);
$$;

-- ------------------------------------------------------------ admin
create or replace function public.{P}_admin_data(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.{P}_users; v_cmp boolean;
begin
  u := public.{P}__auth(p_token, 'hub');
  v_cmp := public.{P}__can(u, 'complaint_view');
  return jsonb_build_object(
    'equipment', coalesce((select jsonb_agg((to_jsonb(e) - 'img_front' - 'img_back' - 'img_label')
                                            || jsonb_build_object('doc_count',
                                                 (select count(*) from public.{P}_documents d where d.equipment_id = e.id))
                                            order by e.created_at desc)
                             from public.{P}_equipment e), '[]'::jsonb),
    'complaints', coalesce((select jsonb_agg(public.{P}__complaint_json(c) order by c.opened_at desc)
                              from (select * from public.{P}_complaints where v_cmp
                                     order by opened_at desc limit 5000) c),
                           '[]'::jsonb),
    'users', coalesce((select jsonb_agg(public.{P}__user_json(x) order by x.role, x.name)
                         from public.{P}_users x
                        where not x.is_system
                          and (u.role = 'admin' or x.role = 'technician' or x.id = u.id)), '[]'::jsonb),
    'settings', coalesce((select jsonb_object_agg(key, value) from public.{P}_settings), '{}'::jsonb)
  );
end $$;

-- duplicate guard: same serial number (or same asset tag) cannot be registered twice
create or replace function public.{P}__serial_key(p text)
returns text language sql immutable as $$
  select case when k in ('', 'na', 'nil', 'none', 'null', '0', 'unknown', 'notavailable', 'nserial', 'noserial')
              then '' else k end
    from (select lower(regexp_replace(coalesce(p, ''), '[^A-Za-z0-9]', '', 'g')) as k) x
$$;

create or replace function public.{P}_save_equipment(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.{P}_users; e public.{P}_equipment; v_id text := nullif(trim(coalesce(p_data->>'id','')),'');
        v_has_extra boolean := p_data ? 'extra'; v_extra jsonb := public.{P}__clean_extra(p_data->'extra');
        v_key text; v_tag text; v_dup public.{P}_equipment;
begin
  u := public.{P}__auth(p_token, 'equip_add|equip_edit');
  if trim(coalesce(p_data->>'name','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  v_key := public.{P}__serial_key(p_data->>'serial');
  if v_key <> '' then
    select * into v_dup from public.{P}_equipment
     where public.{P}__serial_key(serial) = v_key and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_SERIAL:%|%', v_dup.id, v_dup.name; end if;
  end if;
  v_tag := public.{P}__serial_key(case when v_has_extra then v_extra->>'asset_tag' end);
  if v_tag <> '' then
    select * into v_dup from public.{P}_equipment
     where public.{P}__serial_key(extra->>'asset_tag') = v_tag and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_ASSET_TAG:%|%', v_dup.id, v_dup.name; end if;
  end if;
  if v_id is not null and exists (select 1 from public.{P}_equipment where id = v_id) then
    if not public.{P}__can(u, 'equip_edit') then raise exception 'FORBIDDEN'; end if;
    update public.{P}_equipment set
      name = trim(p_data->>'name'),
      category = coalesce(p_data->>'category',''), manufacturer = coalesce(p_data->>'manufacturer',''),
      model = coalesce(p_data->>'model',''), serial = coalesce(p_data->>'serial',''),
      department = coalesce(p_data->>'department',''), location = coalesce(p_data->>'location',''),
      status = coalesce(nullif(p_data->>'status',''),'Operational'),
      contract_type = coalesce(p_data->>'contract_type',''),
      contract_from = nullif(p_data->>'contract_from','')::date,
      contract_to = nullif(p_data->>'contract_to','')::date,
      criticality = coalesce(nullif(p_data->>'criticality',''),'Critical'),
      consumables = coalesce(p_data->>'consumables',''),
      last_maint = nullif(p_data->>'last_maint','')::date,
      next_maint = nullif(p_data->>'next_maint','')::date,
      calibration_done = nullif(p_data->>'calibration_done','')::date,
      next_calibration = nullif(p_data->>'next_calibration','')::date,
      img_front = coalesce(p_data->>'img_front',''), img_back = coalesce(p_data->>'img_back',''),
      img_label = coalesce(p_data->>'img_label',''),
      extra = case when v_has_extra then v_extra else extra end,
      updated_at = now()
    where id = v_id returning * into e;
  else
    if not public.{P}__can(u, 'equip_add') then raise exception 'FORBIDDEN'; end if;
    insert into public.{P}_equipment(name, category, manufacturer, model, serial, department, location,
      status, contract_type, contract_from, contract_to, criticality, consumables, last_maint, next_maint,
      calibration_done, next_calibration, img_front, img_back, img_label, extra)
    values (trim(p_data->>'name'), coalesce(p_data->>'category',''), coalesce(p_data->>'manufacturer',''),
      coalesce(p_data->>'model',''), coalesce(p_data->>'serial',''), coalesce(p_data->>'department',''),
      coalesce(p_data->>'location',''), coalesce(nullif(p_data->>'status',''),'Operational'),
      coalesce(p_data->>'contract_type',''), nullif(p_data->>'contract_from','')::date,
      nullif(p_data->>'contract_to','')::date, coalesce(nullif(p_data->>'criticality',''),'Critical'),
      coalesce(p_data->>'consumables',''), nullif(p_data->>'last_maint','')::date,
      nullif(p_data->>'next_maint','')::date, nullif(p_data->>'calibration_done','')::date,
      nullif(p_data->>'next_calibration','')::date, coalesce(p_data->>'img_front',''),
      coalesce(p_data->>'img_back',''), coalesce(p_data->>'img_label',''), v_extra)
    returning * into e;
  end if;
  return to_jsonb(e) - 'img_front' - 'img_back' - 'img_label';
end $$;

create or replace function public.{P}_save_user(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare me public.{P}_users; u public.{P}_users; v_id uuid := nullif(p_data->>'id','')::uuid;
        v_role text := coalesce(nullif(p_data->>'role',''),'technician');
        v_mobile text := trim(coalesce(p_data->>'mobile',''));
        v_username text; v_pin text := coalesce(p_data->>'pin','');
        v_active boolean := coalesce((p_data->>'active')::boolean, true);
begin
  me := public.{P}__auth(p_token, 'admin');
  if v_role not in ('admin','technician','user') then raise exception 'INVALID_ROLE'; end if;
  if trim(coalesce(p_data->>'name','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  if v_role = 'technician' then
    if v_mobile !~ '^\d{10}$' then raise exception 'INVALID_MOBILE'; end if;
    v_username := v_mobile;
  else
    v_username := lower(trim(coalesce(p_data->>'username','')));
    if v_username = '' then raise exception 'USERNAME_REQUIRED'; end if;
  end if;
  if v_username like '\_\_%' then raise exception 'USERNAME_TAKEN'; end if;
  if exists (select 1 from public.{P}_users where lower(username) = lower(v_username)
             and (v_id is null or id <> v_id)) then
    raise exception 'USERNAME_TAKEN';
  end if;
  if v_pin <> '' and length(v_pin) < 4 then raise exception 'PIN_TOO_SHORT'; end if;

  if v_id is null then
    if v_pin = '' then raise exception 'PIN_REQUIRED'; end if;
    insert into public.{P}_users(role, name, post, mobile, username, pin_hash, active, perms)
    values (v_role, trim(p_data->>'name'), coalesce(p_data->>'post',''), v_mobile, v_username,
            extensions.crypt(v_pin, extensions.gen_salt('bf')), v_active,
            case when v_role = 'user' then public.{P}__clean_perms(p_data->'perms') else '{}'::jsonb end)
    returning * into u;
  else
    select * into u from public.{P}_users where id = v_id and not is_system;
    if not found then raise exception 'NOT_FOUND'; end if;
    if u.role = 'admin' and u.active and (v_role <> 'admin' or not v_active)
       and public.{P}__admin_count(u.id) < 3 then
      raise exception 'MIN_3_ADMINS';
    end if;
    update public.{P}_users set
      role = v_role, name = trim(p_data->>'name'), post = coalesce(p_data->>'post',''),
      mobile = v_mobile, username = v_username, active = v_active,
      perms = case when v_role <> 'user' then '{}'::jsonb
                   when p_data ? 'perms' then public.{P}__clean_perms(p_data->'perms') else perms end,
      pin_hash = case when v_pin <> '' then extensions.crypt(v_pin, extensions.gen_salt('bf')) else pin_hash end,
      failed_attempts = 0, locked_until = null
    where id = v_id returning * into u;
    if not v_active then delete from public.{P}_sessions where user_id = u.id; end if;
  end if;
  return public.{P}__user_json(u);
end $$;

create or replace function public.{P}_delete_user(p_token uuid, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
declare me public.{P}_users; u public.{P}_users;
begin
  me := public.{P}__auth(p_token, 'admin');
  if me.id = p_id then raise exception 'CANNOT_DELETE_SELF'; end if;
  select * into u from public.{P}_users where id = p_id and not is_system;
  if not found then return; end if;
  if u.role = 'admin' and u.active and public.{P}__admin_count(u.id) < 3 then
    raise exception 'MIN_3_ADMINS';
  end if;
  delete from public.{P}_users where id = p_id;
end $$;

create or replace function public.{P}_save_settings(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare k text; v jsonb;
begin
  perform public.{P}__auth(p_token, 'settings');
  for k, v in select * from jsonb_each(p_data) loop
    if k in ('tat_critical','tat_noncritical','remind_days_maint','remind_days_cal',
             'remind_days_contract','public_base_url','popup_on_login','poll_minutes',
             'qr_label_size','qr_per_row','qr_show_location',
             'pm_interval_days','cal_interval_days','escalation_name','escalation_mobile',
             'escalation_after_hours',
             'private_fields','label_layout','label_barcode','label_header','label_show_name',
             'label_skip','label_off_x','label_off_y') then
      if k = 'private_fields' and jsonb_typeof(v) <> 'array' then continue; end if;
      insert into public.{P}_settings(key, value) values (k, v)
      on conflict (key) do update set value = excluded.value;
    end if;
  end loop;
  return (select jsonb_object_agg(key, value) from public.{P}_settings);
end $$;

revoke execute on function public.{P}__public_extra(jsonb) from public, anon, authenticated;
revoke execute on function public.{P}__clean_extra(jsonb) from public, anon, authenticated;
revoke execute on function public.{P}__admin_count(uuid) from public, anon, authenticated;

grant execute on function
  public.{P}_login(text, text), public.{P}_me(uuid), public.{P}_get_equipment(text),
  public.{P}_admin_data(uuid), public.{P}_save_equipment(uuid, jsonb),
  public.{P}_save_user(uuid, jsonb), public.{P}_delete_user(uuid, uuid),
  public.{P}_save_settings(uuid, jsonb)
to anon, authenticated;

-- =====================================================================
--  Duplicate equipment block (Biomedical + IT)
--  Same serial number (or same IT asset tag) ab dobara register nahi hoga.
--  Supabase -> SQL Editor -> poora paste -> Run. Safe to re-run; data nahi badlega.
-- =====================================================================

create or replace function public.meq__serial_key(p text)
returns text language sql immutable as $$
  select case when k in ('', 'na', 'nil', 'none', 'null', '0', 'unknown', 'notavailable', 'nserial', 'noserial')
              then '' else k end
    from (select lower(regexp_replace(coalesce(p, ''), '[^A-Za-z0-9]', '', 'g')) as k) x
$$;

create or replace function public.meq_save_equipment(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.meq_users; e public.meq_equipment; v_id text := nullif(trim(coalesce(p_data->>'id','')),'');
        v_has_extra boolean := p_data ? 'extra'; v_extra jsonb := public.meq__clean_extra(p_data->'extra');
        v_key text; v_tag text; v_dup public.meq_equipment;
begin
  u := public.meq__auth(p_token, 'equip_add|equip_edit');
  if trim(coalesce(p_data->>'name','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  v_key := public.meq__serial_key(p_data->>'serial');
  if v_key <> '' then
    select * into v_dup from public.meq_equipment
     where public.meq__serial_key(serial) = v_key and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_SERIAL:%|%', v_dup.id, v_dup.name; end if;
  end if;
  v_tag := public.meq__serial_key(case when v_has_extra then v_extra->>'asset_tag' end);
  if v_tag <> '' then
    select * into v_dup from public.meq_equipment
     where public.meq__serial_key(extra->>'asset_tag') = v_tag and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_ASSET_TAG:%|%', v_dup.id, v_dup.name; end if;
  end if;
  if v_id is not null and exists (select 1 from public.meq_equipment where id = v_id) then
    if not public.meq__can(u, 'equip_edit') then raise exception 'FORBIDDEN'; end if;
    update public.meq_equipment set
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
    if not public.meq__can(u, 'equip_add') then raise exception 'FORBIDDEN'; end if;
    insert into public.meq_equipment(name, category, manufacturer, model, serial, department, location,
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

create or replace function public.mit__serial_key(p text)
returns text language sql immutable as $$
  select case when k in ('', 'na', 'nil', 'none', 'null', '0', 'unknown', 'notavailable', 'nserial', 'noserial')
              then '' else k end
    from (select lower(regexp_replace(coalesce(p, ''), '[^A-Za-z0-9]', '', 'g')) as k) x
$$;

create or replace function public.mit_save_equipment(p_token uuid, p_data jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare u public.mit_users; e public.mit_equipment; v_id text := nullif(trim(coalesce(p_data->>'id','')),'');
        v_has_extra boolean := p_data ? 'extra'; v_extra jsonb := public.mit__clean_extra(p_data->'extra');
        v_key text; v_tag text; v_dup public.mit_equipment;
begin
  u := public.mit__auth(p_token, 'equip_add|equip_edit');
  if trim(coalesce(p_data->>'name','')) = '' then raise exception 'NAME_REQUIRED'; end if;
  v_key := public.mit__serial_key(p_data->>'serial');
  if v_key <> '' then
    select * into v_dup from public.mit_equipment
     where public.mit__serial_key(serial) = v_key and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_SERIAL:%|%', v_dup.id, v_dup.name; end if;
  end if;
  v_tag := public.mit__serial_key(case when v_has_extra then v_extra->>'asset_tag' end);
  if v_tag <> '' then
    select * into v_dup from public.mit_equipment
     where public.mit__serial_key(extra->>'asset_tag') = v_tag and id is distinct from v_id
     order by created_at limit 1;
    if found then raise exception 'DUPLICATE_ASSET_TAG:%|%', v_dup.id, v_dup.name; end if;
  end if;
  if v_id is not null and exists (select 1 from public.mit_equipment where id = v_id) then
    if not public.mit__can(u, 'equip_edit') then raise exception 'FORBIDDEN'; end if;
    update public.mit_equipment set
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
    if not public.mit__can(u, 'equip_add') then raise exception 'FORBIDDEN'; end if;
    insert into public.mit_equipment(name, category, manufacturer, model, serial, department, location,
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


-- check: kitni machines ka serial already duplicate hai (sirf dekhne ke liye)
select 'biomedical' as module, public.meq__serial_key(serial) as serial_key, string_agg('#'||id||' '||name, ', ' order by id) as machines
  from public.meq_equipment where public.meq__serial_key(serial) <> '' group by 2 having count(*) > 1
union all
select 'it', public.mit__serial_key(serial), string_agg('#'||id||' '||name, ', ' order by id)
  from public.mit_equipment where public.mit__serial_key(serial) <> '' group by 2 having count(*) > 1;

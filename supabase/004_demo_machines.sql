-- =====================================================================
--  Chirayu MedEquip / BioTrack — 4 demo machines (dikhane ke liye)
--  Supabase Dashboard → SQL Editor → poora paste karo → Run
--  Safe to re-run: same serial wali machine pehle se hai toh skip ho jayegi.
--  Hatane ke liye (demo ke baad):
--    delete from public.meq_equipment where serial like 'DEMO-%';
-- =====================================================================

insert into public.meq_equipment
  (name, category, manufacturer, model, serial, department, location, status,
   contract_type, contract_from, contract_to, criticality, consumables,
   last_maint, next_maint, calibration_done, next_calibration)
select v.* from (values
  ('Mindray Patient Monitor', 'Monitoring', 'Mindray', 'BeneView T8', 'DEMO-MR-T8-001',
   'ICU / Critical Care', 'ICU Bed 07', 'Operational',
   'AMC', current_date - 200, current_date + 165, 'Critical', 'SpO2 probe, ECG leads, NIBP cuff',
   current_date - 85, current_date + 5, current_date - 300, current_date + 65),

  ('Fresenius Dialysis Machine', 'Therapeutic', 'Fresenius Medical Care', '4008S', 'DEMO-FMC-4008-002',
   'Dialysis', 'Dialysis Unit, Station 2', 'In Maintenance',
   'CMC', current_date - 340, current_date + 25, 'Critical', 'Dialyzer, bloodlines, bicarb cartridge',
   current_date - 60, current_date + 30, current_date - 355, current_date + 10),

  ('Sysmex Hematology Analyzer', 'Laboratory', 'Sysmex', 'XN-1000', 'DEMO-SYS-XN-003',
   'Central Lab', 'Central Lab, Hematology Section', 'Operational',
   'Under Warranty', current_date - 120, current_date + 610, 'Non-Critical', 'Reagent packs, control blood',
   current_date - 30, current_date + 60, current_date - 120, current_date + 245),

  ('Tuttnauer Steam Autoclave', 'Sterilization', 'Tuttnauer', '3870 ELV', 'DEMO-TUT-3870-004',
   'CSSD', 'CSSD Room 2', 'Out of Service',
   'AMC', current_date - 380, current_date - 15, 'Non-Critical', 'Door gasket, indicator tapes',
   current_date - 100, current_date - 10, current_date - 380, current_date - 15)
) as v(name, category, manufacturer, model, serial, department, location, status,
       contract_type, contract_from, contract_to, criticality, consumables,
       last_maint, next_maint, calibration_done, next_calibration)
where not exists (select 1 from public.meq_equipment e where e.serial = v.serial);

-- naye IDs dekhne ke liye:
select id, name, department, status from public.meq_equipment where serial like 'DEMO-%' order by id;

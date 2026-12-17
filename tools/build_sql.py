#!/usr/bin/env python3
"""Builds supabase/PLATFORM_SETUP.sql (Biomedical + IT + Master) from:
  supabase/setup.sql                 – base module (prefix meq_)
  supabase/src/module_ext.tpl.sql    – per-module extension ({P} = prefix)
  supabase/src/user_perms.tpl.sql    – "User" role + permissions ({P} = prefix)
  supabase/src/activity.tpl.sql      – activity log: logins, who changed what ({P} = prefix)
  supabase/src/master.sql            – master panel
Run:  python3 tools/build_sql.py
"""
import json, pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
SB = ROOT / 'supabase'
base = (SB / 'setup.sql').read_text()
ext = (SB / 'src' / 'module_ext.tpl.sql').read_text()
master = (SB / 'src' / 'master.sql').read_text()
assetqr = (SB / 'src' / 'assetqr.sql').read_text()
perms = (SB / 'src' / 'user_perms.tpl.sql').read_text()
activity = (SB / 'src' / 'activity.tpl.sql').read_text()

IT_PM = {
    'Default': ['Physical inspection: body, cables and ports free from damage', 'Dust cleaning with blower done',
                'Power cable, plug and UPS connection checked', 'Device powers on and works normally',
                'Asset QR / barcode sticker present and readable'],
    'Desktop / PC': ['Physical inspection: CPU, monitor, keyboard, mouse and cables', 'Internal dust cleaning, CPU fan and SMPS fan working',
                     'Windows updates installed and Windows activated', 'Antivirus installed, updated and full scan done',
                     'Hard disk / SSD health and free space checked', 'Network, internet and HIS / software login working',
                     'Temp files cleaned, unwanted software removed', 'User data backup checked', 'Asset QR / barcode sticker present'],
    'Laptop': ['Physical inspection: body, hinges, screen and keyboard', 'Battery health and charger checked', 'Touchpad, keyboard, webcam and audio working',
               'Windows updates installed and Windows activated', 'Antivirus updated and scan done', 'Disk health and free space checked',
               'Wi-Fi / LAN working', 'Asset QR / barcode sticker present'],
    'Monitor': ['Display free from lines, dead pixels and flicker', 'Power and VGA / HDMI cable checked', 'Screen cleaned', 'Brightness and buttons working'],
    'Printer': ['Rollers and paper path cleaned', 'Toner / ink / drum level checked', 'Test page printed — quality OK', 'Paper jam sensor and trays working',
                'USB / network connectivity checked', 'Driver working on connected PCs'],
    'Scanner / MFP': ['Glass and ADF rollers cleaned', 'Scan / copy / print test done', 'Toner / drum level checked', 'Scan-to-PC / email / network working', 'Paper path and trays checked'],
    'UPS': ['Backup time tested on load', 'Battery voltage and terminals checked (no corrosion / swelling)', 'Load percentage within limit',
            'Alarms and indicators working', 'Input / output wiring and earthing checked', 'Dust cleaning and ventilation OK'],
    'CCTV Camera': ['Lens / dome cleaned', 'Live view clear on NVR / DVR', 'Night vision / IR working', 'Angle and focus correct',
                    'Cable, connector and PoE / power checked', 'Date and time correct on camera'],
    'NVR / DVR': ['All channels recording', 'HDD health and free space checked', 'Recording retention days as per policy', 'Date and time synced',
                  'Remote / mobile view working', 'Footage backup / export tested', 'Default password changed', 'Ventilation and UPS power OK'],
    'Network Switch': ['Port and LED status checked', 'Patch cords and cable labels checked', 'Dust cleaning and cooling fan OK', 'Uplink / internet tested',
                       'Firmware version checked', 'Rack, power and earthing OK'],
    'Router / Firewall': ['Internet / failover link tested', 'Firmware updated', 'Configuration backup taken', 'Logs and alerts reviewed', 'Admin password policy checked'],
    'Wi-Fi Access Point': ['Signal coverage tested in area', 'SSID and password policy checked', 'Firmware updated', 'PoE / power and mounting checked'],
    'Server': ['Event logs reviewed', 'RAID / disk health checked', 'Backup completed and restore tested', 'OS and security patches installed',
               'CPU, RAM and disk usage within limit', 'Antivirus / endpoint protection updated', 'UPS auto-shutdown configured',
               'Server room temperature and AC OK'],
    'Biometric Device': ['Fingerprint / face sensor cleaned', 'Attendance data sync working', 'Date and time correct', 'Network and power checked'],
    'IP Phone / EPABX': ['Dial tone and incoming / outgoing call test', 'Extension and handset checked', 'EPABX configuration backup taken', 'Power and cabling checked'],
    'Projector / Display': ['Lamp hours / brightness checked', 'Air filter cleaned', 'HDMI / VGA input tested', 'Remote and mounting checked'],
}


def sql_str(s):
    return "'" + s.replace("'", "''") + "'"


def it_base(sql):
    s = sql.replace('meq_', 'mit_')
    s = s.replace("'CMP-'", "'ITC-'")
    s = re.sub(r"\('admin','Admin (\d)','Administrator','admin\1', extensions\.crypt\('Chirayu@\1'",
               r"('admin','IT Admin \1','IT Administrator','itadmin\1', extensions.crypt('ChirayuIT@\1'", s)
    assert "'itadmin1'" in s and "'itadmin3'" in s, 'IT admin seed not replaced'
    # IT PM checklists instead of biomedical ones
    pm_rows = ',\n'.join(' (%s, %s)' % (sql_str(k), sql_str(json.dumps(v, ensure_ascii=False))) for k, v in IT_PM.items())
    s, n = re.subn(r"insert into public\.mit_pm_templates\(category, items\) values\n.*?\non conflict \(category\) do nothing;",
                   lambda m: 'insert into public.mit_pm_templates(category, items) values\n' + pm_rows + '\non conflict (category) do nothing;',
                   s, flags=re.S)
    assert n == 1, 'PM seed block not found'
    s = s.replace('Chirayu MedEquip', 'Chirayu IT Helpdesk')
    return s


def mod_ext(prefix, layout, barcode, header):
    return (ext.replace('{P}', prefix).replace('{LABEL_LAYOUT}', layout)
               .replace('{LABEL_BARCODE}', barcode).replace('{LABEL_HEADER}', header)
            + '\n' + perms.replace('{P}', prefix) + '\n' + activity.replace('{P}', prefix))


MODULES = [('bme', 'meq'), ('it', 'mit')]


def overview():
    parts = []
    for key, p in MODULES:
        parts.append(f"""    '{key}', jsonb_build_object(
      'equipment',   (select count(*) from public.{p}_equipment),
      'operational', (select count(*) from public.{p}_equipment where status = 'Operational'),
      'down',        (select count(*) from public.{p}_equipment where status in ('In Maintenance','Out of Service')),
      'open',        (select count(*) from public.{p}_complaints where status <> 'Closed'),
      'overdue',     (select count(*) from public.{p}_complaints where status <> 'Closed'
                                                and opened_at + tat_hours * interval '1 hour' < now()),
      'closed',      (select count(*) from public.{p}_complaints where status = 'Closed'),
      'today',       (select count(*) from public.{p}_complaints where opened_at > now() - interval '24 hours'),
      'admins',      (select count(*) from public.{p}_users where role = 'admin' and active and not is_system),
      'technicians', (select count(*) from public.{p}_users where role = 'technician' and active),
      'users',       (select count(*) from public.{p}_users where role = 'user' and active),
      'last_complaint', (select max(opened_at) from public.{p}_complaints))""")
    parts.append("""    'aqr', jsonb_build_object(
      'assets',     (select count(*) from public.aqr_assets),
      'working',    (select count(*) from public.aqr_assets where status ~* '(work|active|ok|good|running)' and status !~* 'not'),
      'issues',     (select count(*) from public.aqr_assets where status ~* '(not|dead|fault|scrap|damage|condemn|repair|mainten|service|pending|lost)'),
      'categories', (select count(distinct category) from public.aqr_assets),
      'updated_7d', (select count(*) from public.aqr_assets where updated_at > now() - interval '7 days'),
      'admins',     (select count(*) from public.aqr_users where role = 'admin' and active and not is_system),
      'staff',      (select count(*) from public.aqr_users where role = 'user' and active),
      'last_change', (select max(at) from public.aqr_logs))""")
    return ',\n'.join(parts)


def open_blocks():
    out = []
    for key, p in MODULES:
        out.append(f"""  if p_module = '{key}' then
    select id into v_uid from public.{p}_users where username = '__master' and is_system;
    if v_uid is null then raise exception 'MASTER_USER_MISSING'; end if;
    delete from public.{p}_sessions where user_id = v_uid and expires_at < now();
    insert into public.{p}_sessions(user_id) values (v_uid) returning token into t;
    return jsonb_build_object('token', t, 'module', p_module);
  end if;""")
    out.append("""  if p_module = 'aqr' then
    select id into v_uid from public.aqr_users where email = '__master' and is_system;
    if v_uid is null then raise exception 'MASTER_USER_MISSING'; end if;
    delete from public.aqr_sessions where user_id = v_uid and expires_at < now();
    insert into public.aqr_sessions(user_id) values (v_uid) returning token into t;
    return jsonb_build_object('token', t, 'module', p_module);
  end if;""")
    return '\n'.join(out)


HEADER = """-- =====================================================================
--  CHIRAYU PLATFORM — complete database setup (ONE file)
--    1. Biomedical  (Chirayu MedEquip)   tables  meq_*   link  /biomedical
--    2. IT          (Chirayu IT Helpdesk) tables  mit_*   link  /it
--    3. AssetQR (dynamic QR register)     tables  aqr_*   link  /qr
--    4. Master panel                      tables  app_*   link  /master
--
--  Supabase → SQL Editor → New query → paste everything → Run.
--  Safe to re-run any time (nothing is deleted, existing data stays).
--
--  Default logins — CHANGE THEM after first login:
--    Biomedical : admin1 / Chirayu@1      admin2 / Chirayu@2      admin3 / Chirayu@3
--    IT         : itadmin1 / ChirayuIT@1  itadmin2 / ChirayuIT@2  itadmin3 / ChirayuIT@3
--    AssetQR    : admin@cmch.local / ChirayuQR@1
--    Master     : master / Master@123
--
--  GENERATED by tools/build_sql.py — edit the sources, not this file.
-- =====================================================================
"""

out = [HEADER,
       '\n-- #####################################################################\n-- 1. BIOMEDICAL MODULE (meq_)\n-- #####################################################################\n',
       base, mod_ext('meq', 'cards', 'false', 'CHIRAYU MEDICAL COLLEGE & HOSPITAL'),
       '\n-- #####################################################################\n-- 2. IT MODULE (mit_)\n-- #####################################################################\n',
       it_base(base), mod_ext('mit', 'st18', 'true', 'CHIRAYU UNIVERSITY'),
       '\n-- #####################################################################\n-- 3. ASSETQR MODULE (aqr_)\n-- #####################################################################\n',
       assetqr,
       '\n-- #####################################################################\n-- 4. MASTER PANEL (app_)\n-- #####################################################################\n',
       master.replace('{OVERVIEW}', overview()).replace('{OPEN}', open_blocks()),
       "\nnotify pgrst, 'reload schema';\n"]
target = SB / 'PLATFORM_SETUP.sql'
target.write_text('\n'.join(out))
txt = target.read_text()
assert '{P}' not in txt and '{OVERVIEW}' not in txt and '{OPEN}' not in txt and '{LABEL' not in txt
print('wrote', target.relative_to(ROOT), len(txt.splitlines()), 'lines')

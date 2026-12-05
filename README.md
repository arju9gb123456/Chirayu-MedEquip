# Chirayu MedEquip

Biomedical Equipment Management System for **Chirayu Medical College & Hospital, Bhopal**.

QR-based equipment verification, public complaint portal, TAT tracking, technician assignment, reminders, printable reports and QR labels — in a single `index.html`.

## Features
- **Public:** equipment lookup by 6-digit ID or QR scan, complaint registration, complaint tracking by mobile number
- **Admin:** dashboard, equipment register (with photos and documents — invoice, AMC/CMC contract, warranty, calibration certificate, service report — multi-file drag & drop queue per equipment, plus Bulk Upload that auto-matches files to equipment by the 6-digit ID in the file name), complaints (assign / edit / TAT / close / reopen), complaint history, separate Technicians & Admins management (minimum 3 admins), QR label printing, Excel export, section-wise printing, settings
- **Technician:** login with mobile number + PIN, assigned jobs, work notes
- **NABH & PM tab (v6):** PM checklists per equipment category (editable) filled by admin or technician with finger signature → signed PM report print + PM register; calibration records with **mandatory certificate upload** + calibration register; condemnation workflow (proposal → committee approve/reject → equipment marked Condemned → condemned register); uptime / downtime / MTBF / MTTR report; tamper-proof **audit log** of every add / edit / delete
- **Complaints (v6):** reporter can attach a photo; spare parts used + cost on close; 1–5 star rating by the reporter (rating link sent on WhatsApp); one-click WhatsApp messages to technician / reporter; escalation to HOD / management when a complaint stays open past TAT + N hours (Settings → NABH & Escalation)
- **Excel import:** add hundreds of machines at once from an .xlsx / .csv (template with a Guide sheet, or your own sheet — common headers like *Equipment Name, Make, Serial No, Dept, AMC To* are recognised), preview with errors / duplicate-serial check, update existing machines by exporting, editing and importing back (ID column), result report and one-click QR printing for the new machines. No database change needed.
- **Reminders:** pop-ups for overdue TAT, unassigned complaints, PM / calibration / contract due dates
- **Help button:** staff can report an issue straight to the developer's WhatsApp (page, user and device details attached automatically); "About BioTrack" tab with team details and the brochure ([BioTrack_Brochure.pdf](BioTrack_Brochure.pdf))
- Mobile-friendly, works offline in demo mode

## Go live
1. **Supabase:** open SQL Editor → paste `supabase/setup.sql` → Run (safe to re-run; tables use the `meq_` prefix; already includes the documents module). Existing installs only need `supabase/002_documents.sql`. Demo ke liye 4 sample machines chahiye toh `supabase/004_demo_machines.sql` bhi run karo.
2. In `index.html`, fill `SUPABASE_URL` and `SUPABASE_ANON_KEY` in `MEQ_CONFIG` at the top.
3. Deploy this repo on **Vercel** (framework: *Other*, no build command).
4. Log in → **Settings → QR & Public Link** → paste the Vercel URL → print QR labels.
5. **Change the default admin PINs immediately:** `admin1 / Chirayu@1`, `admin2 / Chirayu@2`, `admin3 / Chirayu@3`.

The WhatsApp number for issue reports is `SUPPORT_WHATSAPP` in `MEQ_CONFIG`.

Without Supabase keys the app runs in **demo mode** (data stored in the browser only).

## Security
All tables have Row Level Security enabled with no public policies; every read/write goes through `SECURITY DEFINER` RPC functions that validate a session token. PINs are bcrypt-hashed; 5 wrong attempts lock an account for 10 minutes.

---
Made by Arjun Ahirwar

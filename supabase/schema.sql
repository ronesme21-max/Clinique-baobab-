create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text not null check (char_length(btrim(full_name)) between 2 and 120),
  phone text check (phone is null or char_length(phone) <= 30),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

revoke all on public.profiles from anon, authenticated;
grant select, update on public.profiles to authenticated;

drop policy if exists "Profiles are viewable by owner" on public.profiles;
create policy "Profiles are viewable by owner"
  on public.profiles for select
  to authenticated
  using ((select auth.uid()) = id);

drop policy if exists "Profiles are editable by owner" on public.profiles;
create policy "Profiles are editable by owner"
  on public.profiles for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, phone)
  values (
    new.id,
    coalesce(nullif(btrim(new.raw_user_meta_data ->> 'full_name'), ''), 'Patient'),
    nullif(btrim(new.raw_user_meta_data ->> 'phone'), '')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.create_profile_for_new_user();

create or replace function public.set_profile_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
  before update on public.profiles
  for each row execute function public.set_profile_updated_at();

create table if not exists public.appointment_requests (
  id bigint generated always as identity primary key,
  full_name text not null check (char_length(btrim(full_name)) between 2 and 120),
  phone text not null check (char_length(btrim(phone)) between 1 and 30),
  email text check (email is null or char_length(email) <= 254),
  service text not null check (service in ('Médecine générale', 'Soins dentaires', 'Prévention et suivi')),
  preferred_date date not null,
  preferred_time text not null check (preferred_time in ('Matin', 'Après-midi')),
  created_at timestamptz not null default now()
);

alter table public.appointment_requests enable row level security;

revoke all on public.appointment_requests from public, anon, authenticated;
grant insert on public.appointment_requests to authenticated;

drop policy if exists "Anyone can submit an appointment request" on public.appointment_requests;
create policy "Anyone can submit an appointment request"
  on public.appointment_requests for insert
  to anon, authenticated
  with check (true);

alter table public.profiles
  add column if not exists role text not null default 'client';

alter table public.profiles
  drop constraint if exists profiles_role_check;
alter table public.profiles
  add constraint profiles_role_check
  check (role in ('client', 'practitioner', 'director', 'data_protection_officer'));

revoke update on public.profiles from authenticated;
grant update (full_name, phone) on public.profiles to authenticated;

create or replace function public.current_user_has_role(required_role text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles
    where id = (select auth.uid())
      and role = required_role
  );
$$;

revoke all on function public.current_user_has_role(text) from public, anon;
grant execute on function public.current_user_has_role(text) to authenticated;

drop policy if exists "Directors can view profiles for account administration" on public.profiles;
create policy "Directors can view profiles for account administration"
  on public.profiles for select
  to authenticated
  using ((select public.current_user_has_role('director')));

create or replace function public.set_user_role(target_user_id uuid, new_role text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new_role not in ('client', 'practitioner', 'director', 'data_protection_officer') then
    raise exception 'Invalid role';
  end if;

  if target_user_id = (select auth.uid()) then
    raise exception 'You cannot change your own role';
  end if;

  if not exists (
    select 1
    from public.profiles
    where id = (select auth.uid())
      and role = 'director'
  ) then
    raise exception 'Only a director can assign roles';
  end if;

  update public.profiles
  set role = new_role
  where id = target_user_id;

  if not found then
    raise exception 'User profile not found';
  end if;
end;
$$;

revoke all on function public.set_user_role(uuid, text) from public, anon;
grant execute on function public.set_user_role(uuid, text) to authenticated;

alter table public.appointment_requests
  add column if not exists user_id uuid references auth.users (id) on delete set null,
  add column if not exists requested_at timestamptz,
  add column if not exists confirmed_at timestamptz,
  add column if not exists assigned_practitioner_id uuid references public.profiles (id) on delete set null,
  add column if not exists status text not null default 'pending',
  add column if not exists reminder_sent_at timestamptz;

alter table public.appointment_requests
  drop constraint if exists appointment_requests_preferred_time_check,
  drop constraint if exists appointment_requests_service_check,
  drop constraint if exists appointment_requests_status_check,
  drop constraint if exists appointment_requests_confirmation_check;
alter table public.appointment_requests
  add constraint appointment_requests_preferred_time_check
    check (preferred_time in ('Matin', 'Après-midi') or preferred_time ~ '^(?:[01][0-9]|2[0-3]):[0-5][0-9]$'),
  add constraint appointment_requests_service_check
    check (service in (
      'Médecine générale',
      'Soins dentaires',
      'Prévention et suivi',
      'Consultation de médecine générale',
      'Consultation de pédiatrie',
      'Consultation de gynécologie',
      'Consultation de cardiologie',
      'Suivi du diabète',
      'Certificat médical',
      'Consultation dentaire',
      'Détartrage',
      'Soin d’une carie',
      'Extraction d’une dent'
    )),
  add constraint appointment_requests_status_check
    check (status in ('pending', 'confirmed', 'declined', 'completed', 'no_show', 'cancelled')),
  add constraint appointment_requests_confirmation_check
    check (status <> 'confirmed' or confirmed_at is not null);

drop policy if exists "Anyone can submit an appointment request" on public.appointment_requests;

drop policy if exists "Clients and assigned staff can view appointment requests" on public.appointment_requests;
create policy "Clients and assigned staff can view appointment requests"
  on public.appointment_requests for select
  to authenticated
  using (
    user_id = (select auth.uid())
    or assigned_practitioner_id = (select auth.uid())
    or exists (
      select 1
      from public.profiles
      where id = (select auth.uid())
        and role = 'director'
    )
  );

drop policy if exists "Directors and assigned practitioners can update appointment requests" on public.appointment_requests;
create policy "Directors and assigned practitioners can update appointment requests"
  on public.appointment_requests for update
  to authenticated
  using (
    assigned_practitioner_id = (select auth.uid())
    or exists (
      select 1
      from public.profiles
      where id = (select auth.uid())
        and role = 'director'
    )
  )
  with check (
    (
      assigned_practitioner_id = (select auth.uid())
      or exists (
        select 1
        from public.profiles
        where id = (select auth.uid())
          and role = 'director'
      )
    )
    and (
      assigned_practitioner_id is null
      or exists (
        select 1
        from public.profiles practitioner
        where practitioner.id = assigned_practitioner_id
          and practitioner.role = 'practitioner'
      )
    )
  );

revoke all on public.appointment_requests from public, anon, authenticated;
grant insert on public.appointment_requests to anon, authenticated;
grant select on public.appointment_requests to authenticated;
grant update (status, confirmed_at, assigned_practitioner_id, requested_at) on public.appointment_requests to authenticated;

create table if not exists public.patient_consents (
  id bigint generated always as identity primary key,
  patient_id uuid not null references public.profiles (id) on delete cascade,
  policy_version text not null check (char_length(btrim(policy_version)) between 1 and 40),
  consented_at timestamptz not null default now(),
  withdrawn_at timestamptz
);

alter table public.patient_consents enable row level security;
revoke all on public.patient_consents from public, anon, authenticated;
grant select on public.patient_consents to authenticated;
grant insert (patient_id, policy_version) on public.patient_consents to authenticated;

drop policy if exists "Patients can view their own consent history" on public.patient_consents;
create policy "Patients can view their own consent history"
  on public.patient_consents for select
  to authenticated
  using (patient_id = (select auth.uid()));

drop policy if exists "Patients can record their own consent" on public.patient_consents;
create policy "Patients can record their own consent"
  on public.patient_consents for insert
  to authenticated
  with check (patient_id = (select auth.uid()));

create or replace function public.withdraw_patient_consent(consent_id bigint)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.patient_consents
  set withdrawn_at = now()
  where id = consent_id
    and patient_id = (select auth.uid())
    and withdrawn_at is null;

  if not found then
    raise exception 'Active consent not found for this patient';
  end if;
end;
$$;

revoke all on function public.withdraw_patient_consent(bigint) from public, anon;
grant execute on function public.withdraw_patient_consent(bigint) to authenticated;

create table if not exists public.medical_records (
  id bigint generated always as identity primary key,
  appointment_request_id bigint not null unique references public.appointment_requests (id) on delete restrict,
  patient_id uuid not null references public.profiles (id) on delete restrict,
  practitioner_id uuid not null references public.profiles (id) on delete restrict,
  note text not null check (char_length(btrim(note)) between 1 and 20000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.medical_records enable row level security;
revoke all on public.medical_records from public, anon, authenticated;

create table if not exists public.medical_record_access_log (
  id bigint generated always as identity primary key,
  medical_record_id bigint not null references public.medical_records (id) on delete restrict,
  patient_id uuid not null references public.profiles (id) on delete restrict,
  actor_id uuid not null references public.profiles (id) on delete restrict,
  accessed_at timestamptz not null default now()
);

alter table public.medical_record_access_log
  add column if not exists patient_id uuid references public.profiles (id) on delete restrict;
update public.medical_record_access_log access_log
set patient_id = medical_record.patient_id
from public.medical_records medical_record
where access_log.medical_record_id = medical_record.id
  and access_log.patient_id is null;
alter table public.medical_record_access_log
  alter column patient_id set not null;

alter table public.medical_record_access_log enable row level security;
revoke all on public.medical_record_access_log from public, anon, authenticated;
grant select on public.medical_record_access_log to authenticated;

drop policy if exists "Data protection officers can read the access log" on public.medical_record_access_log;
create policy "Data protection officers can read the access log"
  on public.medical_record_access_log for select
  to authenticated
  using (
    exists (
      select 1
      from public.profiles
      where id = (select auth.uid())
        and role = 'data_protection_officer'
    )
  );

create or replace function public.get_medical_record_access_log()
returns table (
  medical_record_id bigint,
  patient_name text,
  actor_name text,
  accessed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not (select public.current_user_has_role('data_protection_officer')) then
    raise exception 'Only data protection officers can read the medical record access log';
  end if;

  return query
  select
    access_log.medical_record_id,
    patient.full_name,
    actor.full_name,
    access_log.accessed_at
  from public.medical_record_access_log access_log
  join public.profiles patient on patient.id = access_log.patient_id
  join public.profiles actor on actor.id = access_log.actor_id
  order by access_log.accessed_at desc
  limit 100;
end;
$$;

revoke all on function public.get_medical_record_access_log() from public, anon;
grant execute on function public.get_medical_record_access_log() to authenticated;

create or replace function public.prevent_medical_access_log_changes()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'Medical record access log entries are immutable';
end;
$$;

drop trigger if exists medical_record_access_log_immutable on public.medical_record_access_log;
create trigger medical_record_access_log_immutable
  before update or delete on public.medical_record_access_log
  for each row execute function public.prevent_medical_access_log_changes();

create or replace function public.save_medical_note(target_appointment_id bigint, note_text text)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  saved_record_id bigint;
  appointment_patient_id uuid;
begin
  if (select auth.uid()) is null then
    raise exception 'Authentication required';
  end if;

  if not exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'practitioner'
  ) then
    raise exception 'Only practitioners can write medical notes';
  end if;

  select user_id into appointment_patient_id
  from public.appointment_requests
  where id = target_appointment_id
    and assigned_practitioner_id = (select auth.uid())
    and status = 'completed'
  for update;

  if appointment_patient_id is null then
    raise exception 'Completed appointment assigned to this practitioner not found';
  end if;

  if not exists (
    select 1 from public.patient_consents
    where patient_id = appointment_patient_id
      and withdrawn_at is null
  ) then
    raise exception 'Active patient consent is required before recording health data';
  end if;

  insert into public.medical_records (appointment_request_id, patient_id, practitioner_id, note)
  values (target_appointment_id, appointment_patient_id, (select auth.uid()), note_text)
  on conflict (appointment_request_id) do update
  set note = excluded.note,
      updated_at = now()
  where public.medical_records.practitioner_id = (select auth.uid())
  returning id into saved_record_id;

  if saved_record_id is null then
    raise exception 'Medical note belongs to another practitioner';
  end if;

  return saved_record_id;
end;
$$;

revoke all on function public.save_medical_note(bigint, text) from public, anon;
grant execute on function public.save_medical_note(bigint, text) to authenticated;

create or replace function public.read_medical_record(target_record_id bigint)
returns table (
  id bigint,
  appointment_request_id bigint,
  patient_id uuid,
  note text,
  created_at timestamptz,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1
    from public.medical_records mr
    join public.profiles p on p.id = (select auth.uid())
    where mr.id = target_record_id
      and mr.practitioner_id = (select auth.uid())
      and p.role = 'practitioner'
  ) then
    raise exception 'Medical record is not assigned to this practitioner';
  end if;

  insert into public.medical_record_access_log (medical_record_id, patient_id, actor_id)
  select mr.id, mr.patient_id, (select auth.uid())
  from public.medical_records mr
  where mr.id = target_record_id;

  return query
  select mr.id, mr.appointment_request_id, mr.patient_id, mr.note, mr.created_at, mr.updated_at
  from public.medical_records mr
  where mr.id = target_record_id;
end;
$$;

revoke all on function public.read_medical_record(bigint) from public, anon;
grant execute on function public.read_medical_record(bigint) to authenticated;

create or replace function public.read_medical_record_for_appointment(target_appointment_id bigint)
returns table (
  id bigint,
  appointment_request_id bigint,
  patient_id uuid,
  note text,
  created_at timestamptz,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  record_id bigint;
begin
  select mr.id into record_id
  from public.medical_records mr
  join public.profiles p on p.id = (select auth.uid())
  where mr.appointment_request_id = target_appointment_id
    and mr.practitioner_id = (select auth.uid())
    and p.role = 'practitioner';

  if record_id is null then
    raise exception 'Medical record is not assigned to this practitioner';
  end if;

  insert into public.medical_record_access_log (medical_record_id, patient_id, actor_id)
  select mr.id, mr.patient_id, (select auth.uid())
  from public.medical_records mr
  where mr.id = record_id;

  return query
  select mr.id, mr.appointment_request_id, mr.patient_id, mr.note, mr.created_at, mr.updated_at
  from public.medical_records mr
  where mr.id = record_id;
end;
$$;

revoke all on function public.read_medical_record_for_appointment(bigint) from public, anon;
grant execute on function public.read_medical_record_for_appointment(bigint) to authenticated;

create or replace function public.get_weekly_appointment_metrics()
returns table (
  service text,
  appointments_count bigint,
  no_show_count bigint,
  no_show_percentage numeric
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'director'
  ) then
    raise exception 'Only the director can read clinic metrics';
  end if;

  return query
  select
    ar.service,
    count(*) as appointments_count,
    count(*) filter (where ar.status = 'no_show') as no_show_count,
    round(
      100.0 * count(*) filter (where ar.status = 'no_show') / nullif(count(*), 0),
      1
    ) as no_show_percentage
  from public.appointment_requests ar
  where ar.preferred_date >= date_trunc('week', now())::date
    and ar.preferred_date < (date_trunc('week', now()) + interval '1 week')::date
    and ar.status in ('confirmed', 'completed', 'no_show')
  group by ar.service
  order by ar.service;
end;
$$;

revoke all on function public.get_weekly_appointment_metrics() from public, anon;
grant execute on function public.get_weekly_appointment_metrics() to authenticated;

create table if not exists public.service_catalog (
  id text primary key,
  name text not null unique,
  department text not null check (department in ('médecine', 'dentaire')),
  duration_minutes integer not null check (duration_minutes > 0),
  price_fcfa integer not null check (price_fcfa >= 0),
  active boolean not null default true
);

alter table public.service_catalog enable row level security;
revoke all on public.service_catalog from public, anon, authenticated;
grant select on public.service_catalog to anon, authenticated;

drop policy if exists "Anyone can view active services" on public.service_catalog;
create policy "Anyone can view active services"
  on public.service_catalog for select
  to anon, authenticated
  using (active);

insert into public.service_catalog (id, name, department, duration_minutes, price_fcfa)
values
  ('medecine-generale', 'Consultation de médecine générale', 'médecine', 20, 10000),
  ('pediatrie', 'Consultation de pédiatrie', 'médecine', 20, 12000),
  ('gynecologie', 'Consultation de gynécologie', 'médecine', 30, 15000),
  ('cardiologie', 'Consultation de cardiologie', 'médecine', 30, 20000),
  ('suivi-diabete', 'Suivi du diabète', 'médecine', 20, 12000),
  ('certificat-medical', 'Certificat médical', 'médecine', 10, 5000),
  ('consultation-dentaire', 'Consultation dentaire', 'dentaire', 20, 8000),
  ('detartrage', 'Détartrage', 'dentaire', 30, 15000),
  ('soin-carie', 'Soin d’une carie', 'dentaire', 30, 25000),
  ('extraction-dent', 'Extraction d’une dent', 'dentaire', 30, 20000)
on conflict (id) do update
set name = excluded.name,
    department = excluded.department,
    duration_minutes = excluded.duration_minutes,
    price_fcfa = excluded.price_fcfa;

create table if not exists public.practitioner_directory (
  id text primary key,
  full_name text not null,
  specialty text not null,
  department text not null check (department in ('médecine', 'dentaire')),
  user_id uuid unique references public.profiles (id) on delete set null,
  active boolean not null default true
);

alter table public.practitioner_directory enable row level security;
revoke all on public.practitioner_directory from public, anon, authenticated;
grant select on public.practitioner_directory to anon, authenticated;

drop policy if exists "Anyone can view active practitioners" on public.practitioner_directory;
create policy "Anyone can view active practitioners"
  on public.practitioner_directory for select
  to anon, authenticated
  using (active);

insert into public.practitioner_directory (id, full_name, specialty, department)
values
  ('moussa-sarr', 'Dr Moussa Sarr', 'Médecine générale', 'médecine'),
  ('aissatou-ba', 'Dr Aïssatou Ba', 'Médecine générale', 'médecine'),
  ('cheikh-mbaye', 'Dr Cheikh Mbaye', 'Médecine générale', 'médecine'),
  ('ndeye-thiam', 'Dr Ndèye Thiam', 'Médecine générale', 'médecine'),
  ('mariama-sow', 'Dr Mariama Sow', 'Pédiatrie', 'médecine'),
  ('ousmane-gueye', 'Dr Ousmane Gueye', 'Pédiatrie', 'médecine'),
  ('khady-faye', 'Dr Khady Faye', 'Gynécologie', 'médecine'),
  ('abdoulaye-cisse', 'Dr Abdoulaye Cissé', 'Cardiologie', 'médecine'),
  ('fatou-diallo', 'Dr Fatou Diallo', 'Service dentaire', 'dentaire'),
  ('mamadou-kane', 'Dr Mamadou Kane', 'Service dentaire', 'dentaire'),
  ('rokhaya-seck', 'Dr Rokhaya Seck', 'Service dentaire', 'dentaire'),
  ('ibrahima-ndour', 'Dr Ibrahima Ndour', 'Service dentaire', 'dentaire')
on conflict (id) do update
set full_name = excluded.full_name,
    specialty = excluded.specialty,
    department = excluded.department;

create or replace function public.assign_practitioner_account(directory_id text, target_user_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not (select public.current_user_has_role('director')) then
    raise exception 'Only a director can assign practitioner accounts';
  end if;

  if not exists (
    select 1
    from public.profiles
    where id = target_user_id and role = 'practitioner'
  ) then
    raise exception 'The selected account must have the practitioner role';
  end if;

  update public.practitioner_directory
  set user_id = target_user_id
  where id = directory_id;

  if not found then
    raise exception 'Practitioner directory entry not found';
  end if;
end;
$$;

revoke all on function public.assign_practitioner_account(text, uuid) from public, anon;
grant execute on function public.assign_practitioner_account(text, uuid) to authenticated;

alter table public.appointment_requests
  add column if not exists practitioner_directory_id text references public.practitioner_directory (id),
  add column if not exists slot_id bigint,
  add column if not exists deposit_due_fcfa integer not null default 0,
  add column if not exists deposit_paid boolean not null default false,
  add column if not exists deposit_expires_at timestamptz,
  add column if not exists payment_reference text,
  add column if not exists refund_status text not null default 'not_applicable';

alter table public.appointment_requests
  drop constraint if exists appointment_requests_confirmation_check,
  drop constraint if exists appointment_requests_refund_status_check;
alter table public.appointment_requests
  add constraint appointment_requests_confirmation_check
    check (status <> 'confirmed' or (confirmed_at is not null and deposit_paid)),
  add constraint appointment_requests_refund_status_check
    check (refund_status in ('not_applicable', 'pending', 'processed'));

create table if not exists public.appointment_slots (
  id bigint generated always as identity primary key,
  practitioner_directory_id text not null references public.practitioner_directory (id) on delete restrict,
  starts_at timestamptz not null,
  ends_at timestamptz not null,
  status text not null default 'open' check (status in ('open', 'closed', 'booked')),
  created_by uuid not null references public.profiles (id) on delete restrict,
  created_at timestamptz not null default now(),
  check (ends_at > starts_at)
);

alter table public.appointment_slots enable row level security;
revoke all on public.appointment_slots from public, anon, authenticated;
grant select on public.appointment_slots to anon, authenticated;

alter table public.appointment_requests
  drop constraint if exists appointment_requests_slot_id_fkey;
alter table public.appointment_requests
  add constraint appointment_requests_slot_id_fkey
  foreign key (slot_id) references public.appointment_slots (id) on delete restrict;

create unique index if not exists appointment_requests_active_slot_unique
  on public.appointment_requests (slot_id)
  where slot_id is not null and status in ('pending', 'confirmed', 'completed', 'no_show');

drop policy if exists "Anyone can submit an appointment request" on public.appointment_requests;
drop policy if exists "Patients can submit requests with active consent" on public.appointment_requests;
revoke insert, update on public.appointment_requests from anon, authenticated;

drop policy if exists "Anyone can view open appointment slots" on public.appointment_slots;
create policy "Anyone can view open appointment slots"
  on public.appointment_slots for select
  to anon, authenticated
  using (
    status = 'open'
    and starts_at > now()
    and exists (
      select 1
      from public.practitioner_directory
      where id = practitioner_directory_id
        and active
    )
  );

drop policy if exists "Practitioners can view their own appointment slots" on public.appointment_slots;
create policy "Practitioners can view their own appointment slots"
  on public.appointment_slots for select
  to authenticated
  using (
    exists (
      select 1
      from public.practitioner_directory
      where id = practitioner_directory_id
        and user_id = (select auth.uid())
    )
  );

drop policy if exists "Directors can view appointment slots" on public.appointment_slots;
create policy "Directors can view appointment slots"
  on public.appointment_slots for select
  to authenticated
  using ((select public.current_user_has_role('director')));

drop policy if exists "Clients and assigned staff can view appointment requests" on public.appointment_requests;
create policy "Clients and assigned staff can view appointment requests"
  on public.appointment_requests for select
  to authenticated
  using (
    user_id = (select auth.uid())
    or assigned_practitioner_id = (select auth.uid())
    or (select public.current_user_has_role('director'))
  );

revoke update on public.appointment_requests from authenticated;

create or replace function public.open_appointment_slot(slot_start timestamptz, slot_end timestamptz)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  directory_entry_id text;
  new_slot_id bigint;
  slot_minutes numeric;
begin
  if not (select public.current_user_has_role('practitioner')) then
    raise exception 'Only practitioners can open appointment slots';
  end if;

  select id into directory_entry_id
  from public.practitioner_directory
  where user_id = (select auth.uid()) and active;

  if directory_entry_id is null then
    raise exception 'This practitioner account is not linked to the public directory';
  end if;

  slot_minutes := extract(epoch from (slot_end - slot_start)) / 60;
  if slot_start <= now() or slot_minutes < 10 or slot_minutes > 240
     or mod(slot_minutes, 10) <> 0 then
    raise exception 'Slots must be in the future and last 10 to 240 minutes in 10-minute increments';
  end if;

  perform pg_advisory_xact_lock(hashtext(directory_entry_id));

  if exists (
    select 1
    from public.appointment_slots slot
    where slot.practitioner_directory_id = directory_entry_id
      and slot.status in ('open', 'booked')
      and slot.starts_at < slot_end
      and slot.ends_at > slot_start
  ) then
    raise exception 'This slot overlaps an existing open or booked slot';
  end if;

  insert into public.appointment_slots (
    practitioner_directory_id, starts_at, ends_at, created_by
  )
  values (directory_entry_id, slot_start, slot_end, (select auth.uid()))
  returning id into new_slot_id;

  return new_slot_id;
end;
$$;

revoke all on function public.open_appointment_slot(timestamptz, timestamptz) from public, anon;
grant execute on function public.open_appointment_slot(timestamptz, timestamptz) to authenticated;

create or replace function public.close_appointment_slot(target_slot_id bigint)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  directory_entry_id text;
begin
  select practitioner_directory_id into directory_entry_id
  from public.appointment_slots
  where id = target_slot_id;

  if directory_entry_id is null or not exists (
    select 1
    from public.practitioner_directory
    where id = directory_entry_id and user_id = (select auth.uid())
  ) then
    raise exception 'Appointment slot does not belong to this practitioner';
  end if;

  perform pg_advisory_xact_lock(hashtext(directory_entry_id));

  update public.appointment_slots
  set status = 'closed'
  where id = target_slot_id
    and practitioner_directory_id = directory_entry_id
    and status = 'open';

  if not found then
    raise exception 'Only an open slot can be closed';
  end if;
end;
$$;

revoke all on function public.close_appointment_slot(bigint) from public, anon;
grant execute on function public.close_appointment_slot(bigint) to authenticated;

create or replace function public.book_appointment(target_service_id text, target_slot_id bigint)
returns table (appointment_id bigint, deposit_due_fcfa integer)
language plpgsql
security definer
set search_path = ''
as $$
declare
  patient_name text;
  patient_phone text;
  patient_email text;
  selected_service public.service_catalog%rowtype;
  selected_slot public.appointment_slots%rowtype;
  selected_practitioner public.practitioner_directory%rowtype;
  new_appointment_id bigint;
  deposit_amount integer;
begin
  if (select auth.uid()) is null
     or not (select public.current_user_has_role('client')) then
    raise exception 'A patient account is required to book a consultation';
  end if;

  perform public.release_expired_appointment_holds();

  if not exists (
    select 1
    from public.patient_consents
    where patient_id = (select auth.uid())
      and withdrawn_at is null
  ) then
    raise exception 'Active consent is required before booking';
  end if;

  select * into selected_service
  from public.service_catalog
  where id = target_service_id and active;
  if not found then
    raise exception 'Consultation is not available';
  end if;

  select * into selected_slot
  from public.appointment_slots
  where id = target_slot_id
  for update;
  if not found then
    raise exception 'Appointment slot is not available';
  end if;

  perform pg_advisory_xact_lock(hashtext(selected_slot.practitioner_directory_id));

  select * into selected_slot
  from public.appointment_slots
  where id = target_slot_id and status = 'open' and starts_at > now()
  for update;
  if not found then
    raise exception 'Appointment slot is no longer available';
  end if;

  select * into selected_practitioner
  from public.practitioner_directory
  where id = selected_slot.practitioner_directory_id and active;
  if not found or selected_practitioner.user_id is null
     or selected_practitioner.department <> selected_service.department then
    raise exception 'No eligible practitioner is available for this consultation';
  end if;

  if selected_slot.ends_at - selected_slot.starts_at
     < make_interval(mins => selected_service.duration_minutes) then
    raise exception 'The selected slot is too short for this consultation';
  end if;

  if exists (
    select 1
    from public.appointment_requests existing
    join public.appointment_slots existing_slot on existing_slot.id = existing.slot_id
    where existing.user_id = (select auth.uid())
      and existing.status in ('pending', 'confirmed')
      and existing_slot.starts_at < selected_slot.starts_at + make_interval(mins => selected_service.duration_minutes)
      and selected_slot.starts_at < existing_slot.ends_at
  ) then
    raise exception 'You already have an appointment during this time';
  end if;

  select full_name, phone into patient_name, patient_phone
  from public.profiles
  where id = (select auth.uid());
  if patient_name is null or patient_phone is null then
    raise exception 'Add your name and phone number to your profile before booking';
  end if;

  select email into patient_email from auth.users where id = (select auth.uid());
  deposit_amount := ceil(selected_service.price_fcfa * 0.30);

  insert into public.appointment_requests (
    user_id, full_name, phone, email, service,
    preferred_date, preferred_time, requested_at,
    assigned_practitioner_id, practitioner_directory_id, slot_id,
    status, deposit_due_fcfa, deposit_paid, deposit_expires_at
  )
  values (
    (select auth.uid()), patient_name, patient_phone, patient_email, selected_service.name,
    (selected_slot.starts_at at time zone 'Africa/Dakar')::date,
    to_char(selected_slot.starts_at at time zone 'Africa/Dakar', 'HH24:MI'),
    selected_slot.starts_at, selected_practitioner.user_id, selected_practitioner.id, selected_slot.id,
    'pending', deposit_amount, false, now() + interval '15 minutes'
  )
  returning id into new_appointment_id;

  update public.appointment_slots
  set status = 'booked'
  where id = selected_slot.id and status = 'open';

  if not found then
    raise exception 'Appointment slot was booked by another patient';
  end if;

  return query select new_appointment_id, deposit_amount;
end;
$$;

revoke all on function public.book_appointment(text, bigint) from public, anon;
grant execute on function public.book_appointment(text, bigint) to authenticated;

create or replace function public.confirm_appointment_deposit(target_appointment_id bigint, transaction_reference text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (select auth.role()) <> 'service_role' then
    raise exception 'Only the verified payment service can confirm a deposit';
  end if;
  if char_length(btrim(transaction_reference)) not between 1 and 200 then
    raise exception 'A valid payment reference is required';
  end if;

  update public.appointment_requests
  set deposit_paid = true,
      payment_reference = btrim(transaction_reference),
      status = 'confirmed',
      confirmed_at = now()
  where id = target_appointment_id
    and status = 'pending'
    and not deposit_paid;

  if not found then
    raise exception 'Pending appointment was not found or already paid';
  end if;
end;
$$;

revoke all on function public.confirm_appointment_deposit(bigint, text) from public, anon, authenticated;
grant execute on function public.confirm_appointment_deposit(bigint, text) to service_role;

create or replace function public.release_expired_appointment_holds()
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  with expired as (
    update public.appointment_requests
    set status = 'cancelled'
    where status = 'pending'
      and not deposit_paid
      and deposit_expires_at <= now()
    returning slot_id
  )
  update public.appointment_slots slot
  set status = 'open'
  from expired
  where slot.id = expired.slot_id
    and slot.status = 'booked';
end;
$$;

revoke all on function public.release_expired_appointment_holds() from public, anon, authenticated;

create or replace function public.get_available_appointment_slots(target_service_id text)
returns table (
  slot_id bigint,
  practitioner_id text,
  practitioner_name text,
  specialty text,
  starts_at timestamptz,
  ends_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform public.release_expired_appointment_holds();
  return query
  select slot.id, practitioner.id, practitioner.full_name, practitioner.specialty, slot.starts_at, slot.ends_at
  from public.appointment_slots slot
  join public.practitioner_directory practitioner
    on practitioner.id = slot.practitioner_directory_id
  join public.service_catalog service
    on service.id = target_service_id
  where slot.status = 'open'
    and slot.starts_at > now()
    and practitioner.active
    and practitioner.user_id is not null
    and practitioner.department = service.department
    and slot.ends_at - slot.starts_at >= make_interval(mins => service.duration_minutes)
  order by slot.starts_at, practitioner.full_name;
end;
$$;

revoke all on function public.get_available_appointment_slots(text) from public;
grant execute on function public.get_available_appointment_slots(text) to anon, authenticated;

create or replace function public.cancel_own_appointment(target_appointment_id bigint)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  booked_slot_id bigint;
  directory_entry_id text;
begin
  select slot_id, practitioner_directory_id
  into booked_slot_id, directory_entry_id
  from public.appointment_requests
  where id = target_appointment_id
    and user_id = (select auth.uid())
    and status in ('pending', 'confirmed')
  for update;

  if not found then
    raise exception 'Active appointment was not found for this patient';
  end if;

  perform pg_advisory_xact_lock(hashtext(directory_entry_id));

  update public.appointment_requests
  set status = 'cancelled',
      refund_status = case when deposit_paid then 'pending' else 'not_applicable' end
  where id = target_appointment_id
    and user_id = (select auth.uid())
    and status in ('pending', 'confirmed');

  if not found then
    raise exception 'Appointment could not be cancelled';
  end if;

  update public.appointment_slots
  set status = 'open'
  where id = booked_slot_id and status = 'booked';
end;
$$;

revoke all on function public.cancel_own_appointment(bigint) from public, anon;
grant execute on function public.cancel_own_appointment(bigint) to authenticated;

create or replace function public.set_appointment_outcome(target_appointment_id bigint, outcome text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if outcome not in ('completed', 'no_show') then
    raise exception 'Invalid appointment outcome';
  end if;

  if not (select public.current_user_has_role('practitioner')) then
    raise exception 'Only the assigned practitioner can update the outcome';
  end if;

  update public.appointment_requests
  set status = outcome
  where id = target_appointment_id
    and assigned_practitioner_id = (select auth.uid())
    and status = 'confirmed';

  if not found then
    raise exception 'Confirmed appointment assigned to this practitioner not found';
  end if;
end;
$$;

revoke all on function public.set_appointment_outcome(bigint, text) from public, anon;
grant execute on function public.set_appointment_outcome(bigint, text) to authenticated;

create table if not exists public.patient_medical_history_consents (
  id bigint generated always as identity primary key,
  patient_id uuid not null references public.profiles (id) on delete cascade,
  policy_version text not null check (policy_version = 'medical-history-v1'),
  consented_at timestamptz not null default now(),
  withdrawn_at timestamptz
);

alter table public.patient_medical_history_consents enable row level security;
revoke all on public.patient_medical_history_consents from public, anon, authenticated;
grant select on public.patient_medical_history_consents to authenticated;

drop policy if exists "Patients can view their medical history consent" on public.patient_medical_history_consents;
create policy "Patients can view their medical history consent"
  on public.patient_medical_history_consents for select
  to authenticated
  using (patient_id = (select auth.uid()));

create table if not exists public.patient_medical_histories (
  patient_id uuid primary key references public.profiles (id) on delete cascade,
  allergies text not null default '',
  dietary_restrictions text not null default '',
  conditions text not null default '',
  current_medications text not null default '',
  relevant_history text not null default '',
  other_information text not null default '',
  updated_at timestamptz not null default now()
);

alter table public.patient_medical_histories
  add column if not exists confirmed_at timestamptz;

alter table public.patient_medical_histories enable row level security;
revoke all on public.patient_medical_histories from public, anon, authenticated;

create table if not exists public.patient_medical_history_access_log (
  id bigint generated always as identity primary key,
  patient_id uuid not null references public.profiles (id) on delete restrict,
  actor_id uuid not null references public.profiles (id) on delete restrict,
  appointment_id bigint not null references public.appointment_requests (id) on delete restrict,
  accessed_at timestamptz not null default now()
);

alter table public.patient_medical_history_access_log enable row level security;
revoke all on public.patient_medical_history_access_log from public, anon, authenticated;
grant select on public.patient_medical_history_access_log to authenticated;

drop policy if exists "Data protection officers can view medical history access logs" on public.patient_medical_history_access_log;
create policy "Data protection officers can view medical history access logs"
  on public.patient_medical_history_access_log for select
  to authenticated
  using ((select public.current_user_has_role('data_protection_officer')));

create or replace function public.prevent_patient_medical_history_log_changes()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'Medical history access logs cannot be changed';
end;
$$;

drop trigger if exists patient_medical_history_access_log_immutable on public.patient_medical_history_access_log;
create trigger patient_medical_history_access_log_immutable
before update or delete on public.patient_medical_history_access_log
for each row execute function public.prevent_patient_medical_history_log_changes();

create or replace function public.grant_medical_history_consent()
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (select auth.uid()) is null
     or not (select public.current_user_has_role('client')) then
    raise exception 'A patient account is required to provide consent';
  end if;

  if not exists (
    select 1
    from public.patient_medical_history_consents
    where patient_id = (select auth.uid())
      and withdrawn_at is null
  ) then
    insert into public.patient_medical_history_consents (patient_id, policy_version)
    values ((select auth.uid()), 'medical-history-v1');
  end if;
end;
$$;

revoke all on function public.grant_medical_history_consent() from public, anon;
grant execute on function public.grant_medical_history_consent() to authenticated;

create or replace function public.withdraw_medical_history_consent(consent_id bigint)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.patient_medical_history_consents
  set withdrawn_at = now()
  where id = consent_id
    and patient_id = (select auth.uid())
    and withdrawn_at is null;

  if not found then
    raise exception 'Active medical history consent was not found';
  end if;
end;
$$;

revoke all on function public.withdraw_medical_history_consent(bigint) from public, anon;
grant execute on function public.withdraw_medical_history_consent(bigint) to authenticated;

drop function if exists public.get_own_medical_history();
create function public.get_own_medical_history()
returns table (
  allergies text,
  dietary_restrictions text,
  conditions text,
  current_medications text,
  relevant_history text,
  other_information text,
  updated_at timestamptz,
  confirmed_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (select auth.uid()) is null
     or not (select public.current_user_has_role('client')) then
    raise exception 'A patient account is required to view this information';
  end if;

  return query
  select history.allergies, history.dietary_restrictions, history.conditions,
         history.current_medications, history.relevant_history,
         history.other_information, history.updated_at, history.confirmed_at
  from public.patient_medical_histories history
  where history.patient_id = (select auth.uid());
end;
$$;

revoke all on function public.get_own_medical_history() from public, anon;
grant execute on function public.get_own_medical_history() to authenticated;

drop function if exists public.save_own_medical_history(text, text, text, text, text, text);
create function public.save_own_medical_history(
  allergies text,
  dietary_restrictions text,
  conditions text,
  current_medications text,
  relevant_history text,
  other_information text,
  confirm_truth boolean
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if confirm_truth is not true then
    raise exception 'Patient confirmation is required before submitting the questionnaire';
  end if;

  if (select auth.uid()) is null
     or not (select public.current_user_has_role('client')) then
    raise exception 'A patient account is required to update this information';
  end if;

  if not exists (
    select 1
    from public.patient_medical_history_consents
    where patient_id = (select auth.uid())
      and withdrawn_at is null
  ) then
    raise exception 'Active consent for medical history use is required';
  end if;

  if char_length(coalesce(allergies, '')) > 5000
     or char_length(coalesce(dietary_restrictions, '')) > 5000
     or char_length(coalesce(conditions, '')) > 5000
     or char_length(coalesce(current_medications, '')) > 5000
     or char_length(coalesce(relevant_history, '')) > 5000
     or char_length(coalesce(other_information, '')) > 5000 then
    raise exception 'Each medical history field must be 5000 characters or fewer';
  end if;

  insert into public.patient_medical_histories (
    patient_id, allergies, dietary_restrictions, conditions,
    current_medications, relevant_history, other_information, updated_at, confirmed_at
  )
  values (
    (select auth.uid()), coalesce(allergies, ''), coalesce(dietary_restrictions, ''),
    coalesce(conditions, ''), coalesce(current_medications, ''),
    coalesce(relevant_history, ''), coalesce(other_information, ''), now(), now()
  )
  on conflict (patient_id) do update
  set allergies = excluded.allergies,
      dietary_restrictions = excluded.dietary_restrictions,
      conditions = excluded.conditions,
      current_medications = excluded.current_medications,
      relevant_history = excluded.relevant_history,
      other_information = excluded.other_information,
      updated_at = now(),
      confirmed_at = now();
end;
$$;

revoke all on function public.save_own_medical_history(text, text, text, text, text, text, boolean) from public, anon;
grant execute on function public.save_own_medical_history(text, text, text, text, text, text, boolean) to authenticated;

create or replace function public.read_medical_history_for_appointment(target_appointment_id bigint)
returns table (
  patient_id uuid,
  allergies text,
  dietary_restrictions text,
  conditions text,
  current_medications text,
  relevant_history text,
  other_information text,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  target_patient_id uuid;
begin
  if not (select public.current_user_has_role('practitioner')) then
    raise exception 'Only practitioners can view patient medical history';
  end if;

  select appointment.user_id into target_patient_id
  from public.appointment_requests appointment
  where appointment.id = target_appointment_id
    and appointment.assigned_practitioner_id = (select auth.uid())
    and appointment.status in ('confirmed', 'completed', 'no_show')
  for update;

  if target_patient_id is null then
    raise exception 'No active appointment assigned to this practitioner was found';
  end if;

  if not exists (
    select 1
    from public.patient_medical_history_consents
    where patient_id = target_patient_id
      and withdrawn_at is null
  ) then
    raise exception 'The patient has not provided active consent for medical history use';
  end if;

  insert into public.patient_medical_history_access_log (patient_id, actor_id, appointment_id)
  values (target_patient_id, (select auth.uid()), target_appointment_id);

  return query
  select target_patient_id, history.allergies, history.dietary_restrictions,
         history.conditions, history.current_medications, history.relevant_history,
         history.other_information, history.updated_at
  from public.patient_medical_histories history
  where history.patient_id = target_patient_id;
end;
$$;

revoke all on function public.read_medical_history_for_appointment(bigint) from public, anon;
grant execute on function public.read_medical_history_for_appointment(bigint) to authenticated;

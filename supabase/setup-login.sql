-- MEC Tool Tracker: invite-only login.
-- Run once in Supabase > SQL Editor > New query. Safe to run again.
-- BEFORE running: create your own login in Authentication > Users > Add user,
-- and put that email address in step 4 below.

-- 1) Safety copy of all current data (tools, rentals, settings).
create table if not exists public.kv_store_backup_before_login as
  select * from public.kv_store;
alter table public.kv_store_backup_before_login enable row level security; -- nobody can read it from the website

-- 2) Team members: who is an admin, who is an employee, who is deactivated.
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  full_name text not null default '',
  role text not null default 'employee' check (role in ('admin', 'employee')),
  active boolean not null default true,
  created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;

create or replace function public.is_active_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and active);
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and active and role = 'admin');
$$;

drop policy if exists "see self, admins see all" on public.profiles;
create policy "see self, admins see all" on public.profiles
  for select to authenticated
  using (id = auth.uid() or public.is_admin());
-- No insert/update/delete policies on purpose: team changes only happen through
-- the "admin-users" Edge Function, which checks the caller is an admin.

-- 3) Lock the tool data. Remove the old "anyone can read/write" rules.
do $$
declare p record;
begin
  for p in select policyname from pg_policies where schemaname = 'public' and tablename = 'kv_store' loop
    execute format('drop policy %I on public.kv_store', p.policyname);
  end loop;
end $$;
alter table public.kv_store enable row level security;

-- Signed-in, active team members can read everything.
create policy "members read" on public.kv_store
  for select to authenticated
  using (public.is_active_member());

-- Employees can only save the tool list (take / return / mark broken).
-- Rentals, settings and the label counter can only be changed by admins.
create policy "members save tools, admins save all" on public.kv_store
  for insert to authenticated
  with check (public.is_active_member() and (key = 'tools' or public.is_admin()));

create policy "members update tools, admins update all" on public.kv_store
  for update to authenticated
  using (public.is_active_member() and (key = 'tools' or public.is_admin()))
  with check (public.is_active_member() and (key = 'tools' or public.is_admin()));

create policy "admins delete" on public.kv_store
  for delete to authenticated
  using (public.is_admin());

-- 4) Make yourself the first admin. Replace the email and name, keep the quotes.
insert into public.profiles (id, email, full_name, role, active)
select id, lower(email), 'YOUR FULL NAME', 'admin', true
from auth.users
where lower(email) = lower('YOUR-EMAIL@mecmechanical.ca')
on conflict (id) do update set role = 'admin', active = true, full_name = excluded.full_name;

-- Check: this should show one row with role = admin.
select email, full_name, role, active from public.profiles;

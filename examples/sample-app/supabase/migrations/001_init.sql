
create table public.profiles (
  id uuid primary key,
  email text,
  full_name text
);

create table public.payments (
  id uuid primary key,
  user_id uuid,
  amount integer
);

create table public.audit_log (
  id uuid primary key,
  event text
);

alter table public.audit_log enable row level security;

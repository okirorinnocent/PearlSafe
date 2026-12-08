-- Run this once in Supabase: SQL Editor -> New query -> paste -> Run.

create table if not exists authorizations (
  id           bigint generated always as identity primary key,
  client_name  text not null,
  authorized_by text not null,
  role         text not null default '',
  reference    text not null,
  signed_date  date not null,
  domains      jsonb not null default '[]'::jsonb,
  created_at   timestamptz not null default now()
);

create table if not exists scans (
  id         bigint generated always as identity primary key,
  domain     text not null,
  client     text not null default '',
  scanned_at timestamptz not null,
  score      int  not null,
  rating     text not null,
  result     jsonb not null
);
create index if not exists scans_domain_idx on scans (domain, id desc);

-- Lock the tables: with RLS on and NO policies, the browser (anon key) can read nothing.
-- Only the server (service-role key, kept in Vercel env vars) can access them.
alter table authorizations enable row level security;
alter table scans enable row level security;

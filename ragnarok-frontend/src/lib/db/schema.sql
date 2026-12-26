-- Ragnarøk state. Applied automatically on first connection; safe to run by hand.

create table if not exists scans (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  expires_at timestamptz
);

create table if not exists entitlements (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  expires_at timestamptz
);
create index if not exists entitlements_subscription_idx
  on entitlements ((data->>'stripeSubscriptionId'));

create table if not exists verifications (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  expires_at timestamptz
);
create index if not exists verifications_target_email_idx
  on verifications ((data->>'target'), (data->>'email'));

create table if not exists processed_checkouts (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  expires_at timestamptz
);

create table if not exists subscription_confirmations (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  expires_at timestamptz
);

create table if not exists rate_limits (
  key text primary key,
  count integer not null,
  window_start timestamptz not null
);

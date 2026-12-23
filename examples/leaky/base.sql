-- A small invoicing app. On Supabase the roles and auth.uid() already exist.
create table invoices (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid(),
  amount numeric not null,
  paid boolean not null default false
);
create table payments (
  id bigint generated always as identity primary key,
  invoice_id bigint not null references invoices,
  user_id uuid not null
);
create table profiles (id uuid primary key, name text not null);
create table plans (id int primary key, name text not null);

insert into invoices (user_id, amount) values
  ('aaaaaaaa-0000-4000-8000-000000000001', 100), ('bbbbbbbb-0000-4000-8000-000000000002', 200);
insert into payments (invoice_id, user_id) values
  (1, 'aaaaaaaa-0000-4000-8000-000000000001'), (2, 'bbbbbbbb-0000-4000-8000-000000000002');
insert into profiles values
  ('aaaaaaaa-0000-4000-8000-000000000001', 'Alice'), ('bbbbbbbb-0000-4000-8000-000000000002', 'Bob');
insert into plans values (1, 'Free'), (2, 'Pro');

grant all on all tables in schema public to anon, authenticated;
alter table invoices enable row level security;
alter table payments enable row level security;
alter table profiles enable row level security;

-- Files: private receipts and public profile pictures. Each user's files sit in a folder named after their id.
insert into storage.buckets (id, name, public) values ('receipts', 'receipts', false), ('avatars', 'avatars', true);
insert into storage.objects (bucket_id, name, owner_id) values
  ('receipts', 'aaaaaaaa-0000-4000-8000-000000000001/dinner.pdf', 'aaaaaaaa-0000-4000-8000-000000000001'), ('receipts', 'bbbbbbbb-0000-4000-8000-000000000002/taxi.pdf', 'bbbbbbbb-0000-4000-8000-000000000002'),
  ('avatars', 'aaaaaaaa-0000-4000-8000-000000000001/me.png', 'aaaaaaaa-0000-4000-8000-000000000001'), ('avatars', 'bbbbbbbb-0000-4000-8000-000000000002/me.png', 'bbbbbbbb-0000-4000-8000-000000000002');

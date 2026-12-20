create table profiles (
  id uuid primary key references auth.users,
  full_name text,
  phone text,
  address text
);

create table products (id uuid primary key default gen_random_uuid(), name text, price int);
alter table products enable row level security;
create policy "Products are public" on products for select using (true);

create table orders (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users,
  full_name text,
  address text,
  total int
);
alter table orders enable row level security;

create table messages (id bigint generated always as identity primary key, user_id uuid, body text);
alter table messages enable row level security;
create policy "Messages access" on messages for all using (true) with check (true);

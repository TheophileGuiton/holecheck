create table notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users,
  title text not null,
  body text not null
);
create table members (user_id uuid primary key references auth.users);
create table announcements (id bigint generated always as identity primary key, body text not null);

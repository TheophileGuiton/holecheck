alter table notes enable row level security;
create policy "Owners manage their notes" on notes for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

alter table members enable row level security;
create policy "Members see their own status" on members for select to authenticated using (auth.uid() = user_id);

alter table announcements enable row level security;
create policy "Announcements are public" on announcements for select using (true);

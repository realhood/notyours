create policy "own" on invoices for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "own" on payments for select to authenticated using (user_id = auth.uid());
create policy "read own" on profiles for select to authenticated using (id = auth.uid());
create policy "edit own" on profiles for update to authenticated using (id = auth.uid());
alter table plans enable row level security;
create policy "everyone reads" on plans for select using (true);
create policy "admin edits" on plans for all to authenticated
  using (auth.jwt() -> 'app_metadata' ->> 'admin' = 'true');

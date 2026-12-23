-- Rules that look fine at a glance. Every line has a mistake.
create policy "logged in" on invoices for select to authenticated using (auth.uid() is not null);
create policy "add" on invoices for insert to authenticated with check (true);
create policy "edit own" on invoices for update to authenticated using (user_id = auth.uid()) with check (true);
create policy "remove" on invoices for delete to authenticated using (true);
create policy "guests too" on payments for select using (auth.uid() is null or user_id = auth.uid());
create policy "own" on profiles for select to authenticated using (id = auth.uid());
-- invoices: nothing stops users from setting "paid" on their own invoice.
-- plans: RLS was never switched on, so guests can edit prices.

-- Checks the bucket but not whose folder it is.
create policy "receipts" on storage.objects for all to authenticated using (bucket_id = 'receipts');
-- Forgets "to authenticated" and the folder, so guests can replace anyone's picture.
create policy "avatars" on storage.objects for all using (bucket_id = 'avatars');

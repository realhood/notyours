# NotYours: Supabase RLS tester for every type of user

NotYours tests your Postgres **row level security (RLS)** policies. You write down who may read, add, change
and delete what. It then acts as each user on your **local database**, compares what really happened with your
rules, and rolls everything back.

See it in action: **[notyours.aleyas.in](https://notyours.aleyas.in/)**

It catches the bug known as IDOR or broken access control, where one logged-in user can reach another user's data.

```
table     user   read      add       change    delete
invoices  guest  ok        ok        ok        ok
invoices  alice  LEAK      LEAK      LEAK      LEAK
payments  guest  LEAK      ok        ok        ok
plans     guest  ok        LEAK      LEAK      LEAK

Leaks
  invoices, alice read: can read 1 of 1 rows that are off limits
  invoices, alice change: can move their own row to another owner; can change the protected column 'paid'
```

(Shortened output from the [leaky example](examples/leaky).)

## Quick start

You need Python 3.10+ and a local database with sample rows, such as the one `supabase start` gives you.

```bash
pip install git+https://github.com/realhood/notyours
notyours init   # writes notyours.yml from your tables
notyours test
```

Read every line of `notyours.yml` before you trust the result: `init` only guesses the rules.
Each table needs at least one row per user, so put two users' rows in `supabase/seed.sql`.
Buckets need sample files too. A row is enough; no real file is needed:

```sql
insert into storage.objects (bucket_id, name, owner_id)
values ('receipts', 'aaaaaaaa-0000-4000-8000-000000000001/dinner.pdf', 'aaaaaaaa-0000-4000-8000-000000000001');
```

For another local Postgres database, pass `--db` or set `NOTYOURS_DB`.

## Describe your users and rules

Add as many types of user as you like: guest, member, admin, another customer.

```yaml
users:
  guest: {is: guest, role: anon}
  alice: {is: member, role: authenticated, claims: {sub: aaaaaaaa-0000-4000-8000-000000000001}}
  bob: {is: member, role: authenticated, claims: {sub: bbbbbbbb-0000-4000-8000-000000000002}}
  carol: {is: admin, role: authenticated, claims: {sub: cccccccc-0000-4000-8000-000000000003, app_metadata: {admin: true}}}

tables:
  invoices:
    own: user_id = :sub          # SQL; :sub comes from the user's claims
    access:
      guest: {}                  # nothing
      member: {read: own, add: own, change: own, delete: own, locked: [paid]}
      admin: {read: all}
  audit_log: skip

buckets:                         # Supabase file storage, if you use it
  receipts:
    own: (storage.foldername(name))[1] = :sub   # files sit in a folder named after the user's id
    access:
      guest: {}
      member: {read: own, add: own, change: own, delete: own}
      admin: {}
```

- Levels are `none`, `own` and `all`. An action you leave out means `none`.
- `locked` lists columns this user must never set, such as `role`, `plan` or `paid`. RLS picks rows, not columns,
  so a user who may edit their own profile can often make themselves admin. Each value is tried when changing and when adding a row.
  To fix a leak, use column grants (see [fixed.sql](examples/leaky/fixed.sql)). A trigger works too, but it must cover inserts as well as updates.
- For files, `add` means upload, and `change` means replace or move.
- `own` can be any SQL condition, so team access works too: `org_id = :app_metadata.org_id`.

## What the results mean

| Result | Meaning |
|---|---|
| `ok` | The database did what your rules say |
| `LEAK` | This user reached rows they should not |
| `BLOCKED` | Your rules allow it, but the database refuses |
| `?` | Not proven, for example because there are no sample rows. It is never counted as safe |

The exit code is 0 when every check is `ok`, 1 when any is not, and 2 for a setup problem.

## Run it every day

Copy [examples/daily-check.yml](examples/daily-check.yml) to `.github/workflows/`. It runs on every pull request
and once a day, against a fresh local database inside the CI job. Your live site and data are never touched.

## Limits

- It only connects to a database on the same machine. There is no switch to turn that off.
  Do not point it at production through a tunnel.
- It tests tables in the `public` schema and files in Supabase storage. Views, functions and your own API code are not tested.
- For files, it tests the database rules and whether a bucket is public. Signed links, size limits and file types are not tested.
- Changes are rolled back, but sequence numbers can skip, and triggers do run.
- The change test only covers rows the user can also read, which matches how Supabase's API works.
- Write tests try up to 20 sample rows per table.
- Protected columns are only tested if you list them in `locked`. You get a warning when a user with `own` access can write
  a column with a name like `role`, `plan` or `paid` that isn't listed. It goes by common names only, and it doesn't fail the run.
- A pass means your sample data showed no leak. It is not a full security audit.

## Common questions

**How is this different from Supabase's RLS Tester?** That one is a manual screen for trying read queries.
NotYours checks reads and writes for all your users in one command, and can run in CI.

**Does it work without Supabase?** Yes, if your policies use database roles and `request.jwt.claims`, as PostgREST does.

## Development

```bash
uv sync
uv run pytest
```

The tests start their own small Postgres, so Docker is not needed.
To run them on a local Supabase database instead, set `TEST_DB` to its URL.

MIT licence.

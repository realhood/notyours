import os
from pathlib import Path

import psycopg
import pytest
import yaml

from notyours.check import SetupError, connect, run
from notyours.cli import main

EXAMPLE = Path(__file__).parent.parent / "examples" / "leaky"
SUPABASE = """
create schema auth;
create function auth.jwt() returns jsonb language sql stable as
  $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
create function auth.uid() returns uuid language sql stable as $$ select (auth.jwt() ->> 'sub')::uuid $$;
grant usage on schema auth to anon, authenticated;
"""
# The parts of Supabase storage that matter here, copied from CLI 3.8.0.
STORAGE = """
create schema storage;
create table storage.buckets (id text primary key, name text not null, public boolean default false);
create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets,
  name text, owner uuid, owner_id text, path_tokens text[] generated always as (string_to_array(name, '/')) stored);
create unique index on storage.objects (bucket_id, name collate "C");
create function storage.foldername(name text) returns text[] language sql immutable as
  $$ select (string_to_array(name, '/'))[1 : array_length(string_to_array(name, '/'), 1) - 1] $$;
create function storage.protect_delete() returns trigger language plpgsql as $$ begin
  if coalesce(current_setting('storage.allow_delete_query', true), 'false') != 'true' then
    raise exception 'Direct deletion from storage tables is not allowed.' using errcode = '42501';
  end if; return null; end $$;
create trigger protect_objects_delete before delete on storage.objects for each statement execute function storage.protect_delete();
alter table storage.objects enable row level security;
grant usage on schema storage to anon, authenticated;
grant all on storage.objects to anon, authenticated;
"""


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    if url := os.environ.get("TEST_DB"):
        yield url
        return
    pgserver = pytest.importorskip("pgserver")
    pg = pgserver.get_server(tmp_path_factory.mktemp("pg"))
    yield pg.get_uri()
    pg.cleanup()


@pytest.fixture
def make(server):
    """make(sql...) gives the URL of a new database with the Supabase helpers and that SQL."""
    names = []
    def build(*parts):
        name = f"t{len(names)}_{os.urandom(4).hex()}"
        names.append(name)
        with psycopg.connect(server, autocommit=True) as c:
            for role in ("anon", "authenticated"):
                if not c.execute("select 1 from pg_roles where rolname = %s", [role]).fetchone():
                    c.execute(f"create role {role}")
            c.execute(f"create database {name}")
        url = psycopg.conninfo.make_conninfo(server, dbname=name)
        with psycopg.connect(url) as c:
            for part in (SUPABASE, STORAGE, *parts):
                c.execute(part)
        return url
    yield build
    with psycopg.connect(server, autocommit=True) as c:
        for name in names:
            c.execute(f"drop database {name} with (force)")


def sql(name):
    return (EXAMPLE / name).read_text()


CONFIG = yaml.safe_load(sql("notyours.yml"))


def check(url, cfg=CONFIG):
    with connect(url) as conn:
        return {(r.table, r.user, r.action): r for r in run(conn, cfg)}


def dump(url):
    with psycopg.connect(url) as c:
        return [c.execute(f"select ctid, * from {t} order by 1").fetchall() for t in ("invoices", "payments", "profiles", "plans", "storage.objects", "storage.buckets")]


def test_fixed_app_passes_and_data_is_untouched(make):
    url = make(sql("base.sql"), sql("fixed.sql"))
    before = dump(url)
    bad = [r for r in check(url).values() if r.status != "ok"]
    assert bad == []
    assert dump(url) == before


def test_leaky_app_finds_every_planted_mistake_and_nothing_else(make):
    url = make(sql("base.sql"), sql("leaky.sql"))
    before = dump(url)
    found = check(url)
    leaks = {k for k, r in found.items() if r.status == "leak"}
    members = ("alice", "bob")
    assert leaks == {
        *(("invoices", u, a) for u in members for a in ("read", "add", "change", "delete")),
        *(("invoices", "carol", a) for a in ("read", "add", "delete")),
        ("payments", "guest", "read"),
        *(("plans", u, a) for u in ("guest", *members) for a in ("add", "change", "delete")),
        *(("receipts (files)", u, a) for u in (*members, "carol") for a in ("read", "add", "change", "delete")),
        *(("avatars (files)", u, a) for u in ("guest", *members, "carol") for a in ("add", "change", "delete")),
    }
    assert "another owner" in found["invoices", "alice", "change"].detail
    assert "'paid'" in found["invoices", "alice", "change"].detail
    assert {k for k, r in found.items() if r.status == "blocked"} == {("profiles", u, "change") for u in members}
    assert dump(url) == before


def one_table(own="user_id = :sub", **member):
    users = {k: v for k, v in CONFIG["users"].items() if k in ("alice", "bob")}
    return {"users": users, "tables": {"t": {"own": own, "access": {"member": member}}}}


T = """create table t (id int primary key, user_id uuid, org text);
insert into t values (1, 'aaaaaaaa-0000-4000-8000-000000000001', 'x'), (2, 'bbbbbbbb-0000-4000-8000-000000000002', 'y');
alter table t enable row level security; grant all on t to authenticated;"""


def test_none_catches_a_user_adding_their_own_row(make):
    url = make(T, "create policy p on t for insert to authenticated with check (user_id = auth.uid())")
    assert check(url, one_table())["t", "alice", "add"].status == "leak"


def test_trigger_that_sets_the_owner_is_not_called_a_leak(make):
    url = make(T, """create policy p on t for insert to authenticated with check (true);
        create function f() returns trigger language plpgsql as $$ begin new.user_id = auth.uid(); return new; end $$;
        create trigger tr before insert on t for each row execute function f()""")
    assert check(url, one_table(add="own"))["t", "alice", "add"].status == "untested"


def test_policy_that_errors_is_not_called_safe(make):
    url = make(T, "create policy p on t to authenticated using (exists (select 1 from t x where x.id = t.id))")
    r = check(url, one_table())["t", "alice", "read"]
    assert (r.status, "recursion" in r.detail) == ("untested", True)


def test_column_grants_are_not_called_safe(make):
    url = make(T, "revoke all on t from authenticated; grant select (id) on t to authenticated; create policy p on t using (true)")
    assert check(url, one_table())["t", "alice", "read"].status == "untested"


def test_one_refused_row_does_not_hide_other_reachable_rows(make):
    url = make(T, """insert into t values (3, 'cccccccc-0000-4000-8000-000000000003', 'z');
        create policy p on t to authenticated using (true) with check (org <> 'z')""")
    r = check(url, one_table(read="all"))["t", "alice", "change"]
    assert (r.status, r.detail) == ("leak", "can change 2 of 3 rows that are off limits")


def test_delete_without_read_access_is_not_called_safe(make):
    url = make(T, """create table child (t_id int references t); insert into child values (2);
        revoke select on t from authenticated; create policy p on t for delete using (true)""")
    cfg = one_table()
    cfg["tables"]["child"] = "skip"
    assert check(url, cfg)["t", "alice", "delete"].status == "untested"


def test_claims_from_nested_metadata(make):
    cfg = one_table("org = :app_metadata.org", read="own")
    for name, org in (("alice", "x"), ("bob", "y")):
        cfg["users"][name] = {**cfg["users"][name], "claims": {"app_metadata": {"org": org}}}
    url = make(T, "create policy p on t for select using (org = auth.jwt() -> 'app_metadata' ->> 'org')")
    assert {r.status for r in check(url, cfg).values()} == {"ok"}


PROFILES = """create table t (id uuid primary key, name text, role text not null default 'member' check (role in ('member', 'admin')));
insert into t values ('aaaaaaaa-0000-4000-8000-000000000001', 'A', 'member'), ('bbbbbbbb-0000-4000-8000-000000000002', 'B', 'admin');
alter table t enable row level security; grant all on t to authenticated;
create policy r on t for select using (true);
"""
MINE = "create policy w on t for all to authenticated using (id = auth.uid()) with check (id = auth.uid()"
TRIGGER = """; create function f() returns trigger language plpgsql as $$ begin {} return new; end $$;
create trigger tr before insert or update on t for each row execute function f()"""


@pytest.mark.parametrize("protection, status", [
    (")", "leak"),
    ("); revoke insert, update on t from authenticated; grant insert (id, name), update (id, name) on t to authenticated", "ok"),
    ("); create policy pin on t as restrictive for all using (true) with check (role = 'member')", "ok"),
    (")" + TRIGGER.format("if new.role <> 'member' and new.role is distinct from old.role then raise exception 'no'; end if;"), "ok"),
])  # with an insert trigger, a duplicate key can't prove whose row was accepted, so "add" stays unproven
def test_user_making_themselves_admin(make, protection, status):
    cfg = one_table("id = :sub", read="all", add="own", change="own", delete="own", locked=["role"])
    found = check(make(PROFILES, MINE + protection), cfg)
    assert {a: found["t", "alice", a].status for a in ("read", "add", "change", "delete")} == {
        "read": "ok", "add": "untested" if "before insert" in protection else status, "change": status, "delete": "ok"}
    if status == "leak":
        assert found["t", "alice", "change"].detail == "can change the protected column 'role'"


def test_trigger_that_restores_a_protected_column(make):
    cfg = one_table("id = :sub", read="all", change="own", locked=["role"])
    reset = TRIGGER.format("new.role = old.role;").replace("insert or update", "update")
    assert check(make(PROFILES, MINE + ")" + reset), cfg)["t", "alice", "change"].status == "ok"


def test_protected_column_without_another_sample_value_is_not_called_safe(make):
    url = make(PROFILES, "update t set role = 'member'; alter table t drop constraint t_role_check;" + MINE + " and role in ('member', 'owner'))")
    r = check(url, one_table("id = :sub", read="all", change="own", locked=["role"]))["t", "alice", "change"]
    assert (r.status, "another value" in r.detail) == ("untested", True)


def test_forgotten_column_gives_a_warning_without_failing(make, tmp_path, capsys):
    def warned(url, **member):
        path = tmp_path / "c.yml"
        path.write_text(yaml.safe_dump(one_table("id = :sub", read="all", **member)))
        code = main(["test", "--config", str(path), "--db", url])
        return code, "t, member: 'role' looks sensitive" in capsys.readouterr().out
    url = make(PROFILES, "create policy w on t for update using (id = auth.uid())")
    assert warned(url, change="own") == (0, True)
    assert warned(url, change="own", locked=["role"]) == (1, False)
    assert warned(url) == (1, False)  # nobody may write, so the change itself is the leak
    with psycopg.connect(url) as c:
        c.execute("revoke insert, update on t from authenticated; grant update (name) on t to authenticated")
    assert warned(url, change="own") == (0, False)


def test_locked_column_must_exist_and_be_writable_somewhere(make):
    url = make(PROFILES)
    with pytest.raises(SetupError, match="no column 'rol'"):
        check(url, one_table("id = :sub", change="own", locked=["rol"]))
    with pytest.raises(SetupError, match="only makes sense"):
        check(url, one_table("id = :sub", read="own", locked=["role"]))


def bucket(own="(storage.foldername(name))[1] = :sub", **member):
    users = {k: v for k, v in CONFIG["users"].items() if k in ("alice", "bob")}
    return {"users": users, "tables": {}, "buckets": {"b": {"own": own, "access": {"member": member}}}}


def files(*rows, public="false"):
    ids = {k: v["claims"]["sub"] for k, v in CONFIG["users"].items() if "claims" in v}
    values = ", ".join(f"('b', '{ids[who]}/{name}', '{ids[who]}')" for who, name in rows)
    return (f"insert into storage.buckets values ('b', 'b', {public});"
            f"insert into storage.objects (bucket_id, name, owner_id) values {values};")


BOTH = [("alice", "a.png"), ("bob", "b.png")]


def test_public_bucket_leaks_private_files_even_without_a_policy(make):
    url = make(files(*BOTH, public="true"))
    assert check(url, bucket())["b (files)", "alice", "read"].status == "leak"
    assert check(url, bucket(read="all"))["b (files)", "alice", "read"].status == "ok"


def test_file_ownership_by_uploader(make):
    url = make(files(*BOTH), "create policy p on storage.objects using (owner_id = auth.uid()::text)")
    own = dict.fromkeys(("read", "add", "change", "delete"), "own")
    assert {r.status for r in check(url, bucket("owner_id = :sub", **own)).values()} == {"ok"}


def test_uploads_are_found_for_a_user_without_files(make):
    url = make(files(("bob", "b.png")), "create policy p on storage.objects for insert with check (true)")
    assert check(url, bucket("owner_id = :sub"))["b (files)", "alice", "add"].status == "leak"


def test_file_name_rules_see_the_real_name(make):
    url = make(files(*BOTH), """create policy p on storage.objects using (
        (storage.foldername(name))[1] = auth.uid()::text and name ~ '/[ab][.]png$')""")
    own = dict.fromkeys(("read", "add", "change", "delete"), "own")
    assert {r.status for r in check(url, bucket(**own)).values()} == {"ok"}


def test_moving_a_file_into_someone_elses_folder(make):
    url = make(files(*BOTH), """create policy p on storage.objects
        for update using ((storage.foldername(name))[1] = auth.uid()::text) with check (true);
        create policy r on storage.objects for select using (true)""")
    r = check(url, bucket(read="all", change="own"))["b (files)", "alice", "change"]
    assert (r.status, r.detail) == ("leak", "can move their own file to another owner")


def test_unlisted_bucket_is_reported_and_missing_bucket_is_an_error(make):
    url = make(files(*BOTH))
    assert ("b (files)", "-", "-") in check(url, {**bucket(), "buckets": {}})
    with pytest.raises(SetupError, match="not in this database"):
        check(url, {**bucket(), "buckets": {"typo": "skip"}})


def test_empty_and_unlisted_tables_are_reported(make):
    url = make(T, "delete from t; create table forgotten (id int)")
    found = check(url, one_table(read="own"))
    assert {r.status for r in found.values()} == {"untested"}
    assert ("forgotten", "-", "-") in found


def test_remote_database_is_refused(monkeypatch):
    class Info:
        hostaddr, host = "203.0.113.5", "localhost"
    class Conn:
        info = Info
        def close(self): pass
    monkeypatch.setattr("notyours.check.psycopg.connect", lambda *a, **k: Conn())
    with pytest.raises(SetupError, match="on this machine"):
        connect("postgresql://localhost/x")


def test_command_line(make, tmp_path, capsys):
    url = make(sql("base.sql"), sql("fixed.sql"))
    cfg = tmp_path / "n.yml"
    assert main(["test", "--db", url, "--config", str(cfg)]) == 2
    assert main(["init", "--db", url, "--config", str(cfg)]) == 0
    users = yaml.safe_load(cfg.read_text())["users"]
    assert users["alice"]["claims"]["sub"] == CONFIG["users"]["alice"]["claims"]["sub"]
    assert main(["test", "--db", url, "--config", str(EXAMPLE / "notyours.yml")]) == 0
    assert "All 96 checks passed" in capsys.readouterr().out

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
            for part in (SUPABASE, *parts):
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
        return [c.execute(f"select ctid, * from {t} order by 1").fetchall() for t in ("invoices", "payments", "profiles", "plans")]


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
    }
    assert "another owner" in found["invoices", "alice", "change"].detail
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
    assert "All 64 checks passed" in capsys.readouterr().out

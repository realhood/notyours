import argparse
import os
import sys
from pathlib import Path

import yaml
from psycopg import sql

from .check import ACTIONS, LOCKED_COLUMNS, SetupError, connect, exposed_tables, forgotten, run, storage_buckets

DEFAULT_DB = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"  # the Supabase CLI's local database
OWNER_COLUMNS = ("user_id", "owner_id", "created_by", "author_id", "profile_id", "org_id", "team_id", "tenant_id")
MARK = {"ok": "ok", "leak": "LEAK", "blocked": "BLOCKED", "untested": "?"}

HEADER = """\
# Who may do what. Levels: none, own, all. An action you leave out means none.
# "locked" lists columns the user must never set themselves, such as role or plan.
# Check every line: this file is a starting guess, and the test is only as good as the rules here.
"""


def draft(conn):
    """A starting config: a guest and two members, taken from the owners found in the sample rows."""
    tables, owners = {}, []
    for t in exposed_tables(conn):
        cols = {c for c, in conn.execute(
            "select attname from pg_attribute where attrelid = format('public.%%I', %s::text)::regclass"
            " and attnum > 0 and not attisdropped", [t])}
        own = next((c for c in OWNER_COLUMNS if c in cols), None)
        if own in OWNER_COLUMNS[:5] and len(owners) < 2:
            owners += [str(v) for v, in conn.execute(sql.SQL(
                "select distinct {c} from {t} where {c} is not null order by 1 limit 2").format(
                c=sql.Identifier(own), t=sql.Identifier("public", t))) if str(v) not in owners]
        member = dict.fromkeys(ACTIONS, "own") if own else {}
        if own and (locked := [c for c in LOCKED_COLUMNS if c in cols]):
            member["locked"] = locked
        rule = {"own": f"{own} = :{'sub' if own in OWNER_COLUMNS[:5] else 'app_metadata.' + own}"} if own else {}
        tables[t] = {**rule, "access": {"guest": {}, "member": member}}
    owners = (owners + ["PUT-A-USER-ID-HERE", "PUT-ANOTHER-USER-ID-HERE"])[:2]
    users = {"guest": {"is": "guest", "role": "anon"}}
    for name, sub in zip(("alice", "bob"), owners):
        users[name] = {"is": "member", "role": "authenticated", "claims": {"sub": sub}}
    buckets = {b: {"own": "(storage.foldername(name))[1] = :sub",
                   "access": {"guest": {"read": "all"} if public else {},
                              "member": {**dict.fromkeys(ACTIONS, "own"), **({"read": "all"} if public else {})}}}
               for b, public in storage_buckets(conn).items()}
    conn.rollback()
    return {"users": users, "tables": tables, **({"buckets": buckets} if buckets else {})}


def report(results):
    width = max((len(r.table) for r in results), default=5) + 2
    uwidth = max((len(r.user) for r in results), default=4) + 2
    lines = ["table".ljust(width) + "user".ljust(uwidth) + "".join(a.ljust(10) for a in ACTIONS)]
    grid = {}
    for r in results:
        grid.setdefault((r.table, r.user), {})[r.action] = MARK[r.status]
    for (table, user), row in grid.items():
        lines.append(table.ljust(width) + user.ljust(uwidth) + "".join(row.get(a, "?").ljust(10) for a in ACTIONS))
    for status, title in (("leak", "Leaks"), ("blocked", "Blocked, but should work"), ("untested", "Not proven")):
        found = [r for r in results if r.status == status]
        if found:
            lines += ["", f"{title}: {len(found)}"]
            lines += [f"  {r.table}" + (f", {r.user} {r.action}" if r.user != "-" else "") + f": {r.detail}" for r in found]
    if all(r.status == "ok" for r in results):
        lines += ["", f"All {len(results)} checks passed."]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(prog="notyours", description="Test Postgres row level security for every type of user, locally.")
    p.add_argument("command", choices=["init", "test"], help="init writes a starting config, test checks the database")
    p.add_argument("--config", default="notyours.yml")
    p.add_argument("--db", default=os.environ.get("NOTYOURS_DB", DEFAULT_DB), help="local database URL (or set NOTYOURS_DB)")
    args = p.parse_args(argv)
    path = Path(args.config)
    try:
        if args.command == "init" and path.exists():
            raise SetupError(f"{path} already exists.")
        if args.command == "test" and not path.exists():
            raise SetupError(f"{path} not found. Run: notyours init")
        try:
            cfg = yaml.safe_load(path.read_text()) if args.command == "test" else None
        except yaml.YAMLError as e:
            raise SetupError(f"{path} is not valid YAML: {e}") from None
        with connect(args.db) as conn:
            if args.command == "init":
                path.write_text(HEADER + yaml.safe_dump(draft(conn), sort_keys=False))
                print(f"Wrote {path}. Check every rule in it, then run: notyours test")
                return 0
            results, warnings = run(conn, cfg), forgotten(conn, cfg)
    except SetupError as e:
        print(f"notyours: {e}", file=sys.stderr)
        return 2
    if not results:
        print("notyours: nothing to check.", file=sys.stderr)
        return 2
    print(report(results))
    if warnings:
        print("\n".join(["", f"Warnings: {len(warnings)}", *(f"  {w}" for w in warnings)]))
    return 0 if all(r.status == "ok" for r in results) else 1

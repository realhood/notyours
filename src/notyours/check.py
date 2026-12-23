"""Run every action as every user inside one transaction, compare with the rules, then roll back."""
import ipaddress
import json
import re
from dataclasses import dataclass

import psycopg
from psycopg import errors, sql

ACTIONS = ("read", "add", "change", "delete")
LEVELS = ("none", "own", "all")
SAMPLE = 20  # shortcut: rows copied per write test, raise it if a rule depends on rarer row values


class SetupError(Exception):
    pass


@dataclass
class Result:
    table: str
    user: str
    action: str
    status: str  # ok | leak | blocked | untested
    detail: str = ""


def connect(url):
    try:
        conn = psycopg.connect(url, connect_timeout=5)
    except psycopg.Error as e:
        raise SetupError(f"Could not connect to the database: {e}") from None
    addr = conn.info.hostaddr
    # No override on purpose: the tests write (and roll back), so they belong on a local copy.
    if not (ipaddress.ip_address(addr).is_loopback if addr else conn.info.host.startswith("/")):
        conn.close()
        raise SetupError("notyours only runs against a database on this machine.")
    if not conn.execute("select rolsuper or rolbypassrls from pg_roles where rolname = current_user").fetchone()[0]:
        conn.close()
        raise SetupError("Connect as a user that bypasses RLS, such as postgres, so all rows can be compared.")
    conn.execute("set statement_timeout = '30s'")
    conn.execute("set lock_timeout = '5s'")
    conn.commit()
    return conn


def validate(cfg):
    if not isinstance(cfg, dict) or not isinstance(cfg.get("users"), dict) or not isinstance(cfg.get("tables"), dict):
        raise SetupError("The config needs 'users' and 'tables'.")
    kinds = set()
    for name, user in cfg["users"].items():
        if not isinstance(user, dict) or not user.get("is") or not user.get("role"):
            raise SetupError(f"User '{name}' needs 'is' (its type) and 'role' (its database role).")
        kinds.add(user["is"])
    for table, rule in cfg["tables"].items():
        if rule == "skip":
            continue
        access = rule.get("access") if isinstance(rule, dict) else None
        if not isinstance(access, dict):
            raise SetupError(f"Table '{table}' needs 'access', or the word skip.")
        if set(access) != kinds:
            raise SetupError(f"Table '{table}': 'access' must list exactly these user types: {', '.join(sorted(kinds))}.")
        for kind, levels in access.items():
            for action, level in (levels or {}).items():
                if action not in ACTIONS or level not in LEVELS:
                    raise SetupError(f"Table '{table}', {kind}: '{action}: {level}' is not valid.")
                if level == "own" and not rule.get("own"):
                    raise SetupError(f"Table '{table}' uses 'own' but does not say what 'own' means.")


def exposed_tables(conn, schema="public"):
    return [r[0] for r in conn.execute(
        """select c.relname from pg_class c where c.relnamespace = %s::regnamespace
           and c.relkind in ('r', 'p', 'v', 'm') and not c.relispartition
           and not exists (select 1 from pg_depend d where d.objid = c.oid and d.deptype = 'e')
           order by 1""", [schema])]


def run(conn, cfg):
    validate(cfg)
    results = []
    try:
        real = exposed_tables(conn)
        for name, who in cfg["users"].items():
            if not conn.execute("select 1 from pg_roles where rolname = %s", [who["role"]]).fetchone():
                raise SetupError(f"User '{name}': database role '{who['role']}' does not exist.")
        for table in cfg["tables"]:
            if table not in real:
                raise SetupError(f"Table '{table}' is not in the public schema.")
        results += [Result(t, "-", "-", "untested", "not in the config") for t in real if t not in cfg["tables"]]
        for table, rule in cfg["tables"].items():
            if rule != "skip":
                results += _Table(conn, table, rule).check(cfg["users"])
    finally:
        conn.rollback()
    return results


def _claim(claims, dotted):
    for part in dotted.split("."):
        claims = claims.get(part) if isinstance(claims, dict) else None
    return claims


class _Table:
    def __init__(self, conn, name, rule):
        self.conn, self.name, self.rule = conn, name, rule
        self.id = sql.Identifier("public", name)
        own = str(rule.get("own") or "false")
        self.own_names = re.findall(r"(?<!:):([A-Za-z_][\w.]*)", own)
        self.own_sql = re.sub(r"(?<!:):([A-Za-z_][\w.]*)", r"%(\1)s", own.replace("%", "%%"))
        self.kind, self.trigger = conn.execute(
            """select relkind, exists (select 1 from pg_trigger t where t.tgrelid = c.oid
                 and not tgisinternal and tgtype & 3 = 3)
               from pg_class c where oid = %s::regclass""", [self._literal()]).fetchone()
        self.columns = conn.execute(
            """select attname, attnum = any(coalesce((select conkey from pg_constraint
                 where conrelid = attrelid and contype = 'p'), '{}')), attidentity = 'a'
               from pg_attribute where attrelid = %s::regclass and attnum > 0
                 and not attisdropped and attgenerated = ''""", [self._literal()]).fetchall()

    def _literal(self):
        return self.id.as_string(self.conn)

    def check(self, users):
        if self.kind not in ("r", "p"):
            return [Result(self.name, "-", "-", "untested", "views are not supported yet")]
        out = []
        for user, who in users.items():
            levels = self.rule["access"][who["is"]] or {}
            for action in ACTIONS:
                level = levels.get(action, "none")
                try:
                    with self.conn.transaction(force_rollback=True):
                        status, detail = self._one(who, action, level)
                except psycopg.Error as e:
                    status, detail = "untested", str(e).splitlines()[0]
                out.append(Result(self.name, user, action, status, detail))
        return out

    # --- one user, one action ---

    def _one(self, who, action, level):
        rows = self._rows(who)
        allowed = {k for k, own in rows.items() if level == "all" or (level == "own" and own)}
        forbidden = set(rows) - allowed
        if level != "all" and not forbidden:
            return "untested", "add a sample row that this user must not reach"
        if action == "add":
            return self._add(who, level, rows)
        reached = getattr(self, "_" + action)(who, rows)
        if reached is None:
            return "untested", "this role lacks full read access, so rows could not be compared"
        if leaked := reached & forbidden:
            verb = {"read": "read", "change": "change", "delete": "delete"}[action]
            return "leak", f"can {verb} {len(leaked)} of {len(forbidden)} rows that are off limits"
        if action == "change" and level == "own" and allowed:
            target = next(iter(allowed))
            tries = {self._write(who, "update", self._values(k), target) for k in list(forbidden)[:SAMPLE]}
            if "passed" in tries:
                return "leak", "can move their own row to another owner"
            if "unclear" in tries:
                return "untested", "could not tell whether a row can be moved to another owner"
        if missing := allowed - reached:
            return "blocked", f"cannot {action} {len(missing)} of {len(allowed)} rows they should reach"
        return "ok", ""

    def _add(self, who, level, rows):
        theirs = [k for k, own in rows.items() if own][:SAMPLE]
        others = [k for k, own in rows.items() if not own][:SAMPLE]
        as_other = {self._write(who, "insert", self._values(k)) for k in others}
        as_self = {self._write(who, "insert", self._values(k)) for k in theirs}
        if level != "all" and "passed" in as_other:
            return "leak", "can add a row that belongs to someone else"
        if level == "none" and as_self & {"passed", "kept"}:
            return "leak", "can add rows"
        if "unclear" in as_other | as_self:
            return "untested", "a trigger or column grant hides whether the row was accepted"
        if level == "own" and not theirs:
            return "untested", "add a sample row that this user owns"
        if (level != "none" and "refused" in as_self) or (level == "all" and "refused" in as_other):
            return "blocked", "cannot add a row they should be able to add"
        return "ok", ""

    # --- queries as the admin ---

    def _rows(self, who):
        """Every row's physical address, and whether it belongs to this user."""
        params = {n: _claim(who.get("claims") or {}, n) for n in self.own_names}
        # shortcut: reads every row address into memory, sample rows if local tables grow past ~1M rows
        query = sql.SQL("select tableoid::text, ctid::text, coalesce(({}), false) from {}").format(
            sql.SQL(self.own_sql), self.id)
        return {(a, b): own for a, b, own in self.conn.execute(query, params)}

    def _values(self, key):
        return self.conn.execute(
            sql.SQL("select to_jsonb(t)::text from {} t where tableoid = %s::oid and ctid = %s::tid").format(self.id),
            key).fetchone()[0]

    # --- queries as the tested user ---

    def _become(self, who):
        claims = json.dumps({"role": who["role"], **(who.get("claims") or {})})
        self.conn.execute("select set_config('request.jwt.claims', %s, true), set_config('role', %s, true)",
                          [claims, who["role"]])

    def _as(self, who, query, params=None):
        with self.conn.transaction():
            self._become(who)
            cur = self.conn.execute(query, params)
            rows = cur.fetchall() if cur.description else None
            self.conn.execute("reset role")
        return rows

    def _granted(self, who, privilege):
        return {c for c, _, fixed in self.columns if not (fixed and privilege == "UPDATE") and self.conn.execute(
            "select has_column_privilege(%s, %s::regclass, %s, %s)",
            [who["role"], self._literal(), c, privilege]).fetchone()[0]}

    def _may(self, who, privilege):
        return self.conn.execute("select has_table_privilege(%s, %s::regclass, %s)",
                                 [who["role"], self._literal(), privilege]).fetchone()[0]

    def _read(self, who, rows):
        try:
            return set(self._as(who, sql.SQL("select tableoid::text, ctid::text from {}").format(self.id)))
        except errors.InsufficientPrivilege:
            return None if self._granted(who, "SELECT") else set()

    def _change(self, who, rows):
        granted = self._granted(who, "UPDATE") & self._granted(who, "SELECT")
        if not granted:
            return None if self._granted(who, "UPDATE") else set()
        # shortcut: "c = c" also applies the read rule, as Supabase's API does; raw SQL users could write blind
        col = sql.Identifier(sorted(granted)[0])
        return self._touched(who, rows, sql.SQL("update {} set {} = {}").format(self.id, col, col))

    def _delete(self, who, rows):
        if not self._may(who, "DELETE"):
            return set()
        return self._touched(who, rows, sql.SQL("delete from {}").format(self.id))

    def _touched(self, who, rows, query):
        """A changed or deleted row loses its old address, so the missing addresses are the ones reached."""
        try:
            with self.conn.transaction(force_rollback=True):
                self._as(who, query)
                left = {(a, b) for a, b in self.conn.execute(
                    sql.SQL("select tableoid::text, ctid::text from {}").format(self.id))}
                return set(rows) - left
        except (errors.InsufficientPrivilege, errors.IntegrityError):
            pass
        # One row stopped the whole statement, so go one by one. That needs read access to pick a row.
        if not self._may(who, "SELECT"):
            return None
        reached = set()
        one = query + sql.SQL(" where tableoid = %s::oid and ctid = %s::tid")
        for key in rows:
            try:
                with self.conn.transaction(force_rollback=True):
                    self._become(who)
                    if self.conn.execute(one, key).rowcount:
                        reached.add(key)
            except errors.InsufficientPrivilege:
                pass
            except errors.IntegrityError:  # another table points at this row: RLS had already said yes
                reached.add(key)
        return reached

    def _write(self, who, kind, values, target=None):
        """Offer a copy of `values`. Postgres checks RLS before constraints, so a duplicate-key error means RLS said yes."""
        usable = self._granted(who, "INSERT" if kind == "insert" else "UPDATE")
        own = str(self.rule.get("own") or "")
        wanted = [c for c, pk, _ in self.columns if kind == "insert" or not pk or re.search(rf"\b{re.escape(c)}\b", own)]
        cols = [c for c in wanted if c in usable]
        if not cols:
            return "refused"
        names = sql.SQL(", ").join(map(sql.Identifier, cols))
        copy = sql.SQL("jsonb_populate_record(null::{}, %s::jsonb) r").format(self.id)
        if kind == "insert":
            query = sql.SQL("insert into {} ({}) overriding system value select {} from {}").format(
                self.id, names, names, copy)
            params = [values]
        else:
            sets = sql.SQL(", ").join(sql.SQL("{} = r.{}").format(sql.Identifier(c), sql.Identifier(c)) for c in cols)
            query = sql.SQL("update {} t set {} from {} where t.tableoid = %s::oid and t.ctid = %s::tid").format(
                self.id, sets, copy)
            params = [values, *target]
        before = self._foreign(who)
        try:
            with self.conn.transaction(force_rollback=True):
                self._as(who, query, params)
                return "passed" if self._foreign(who) > before else "kept"
        except errors.InsufficientPrivilege:
            return "refused"
        except errors.IntegrityError:
            return "unclear" if self.trigger or len(cols) < len(wanted) else "passed"

    def _foreign(self, who):
        return sum(not own for own in self._rows(who).values())

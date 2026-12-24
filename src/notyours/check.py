"""Run every action as every user inside one transaction, compare with the rules, then roll back."""
import ipaddress
import json
import re
from dataclasses import dataclass

import psycopg
from psycopg import errors, sql

ACTIONS = ("read", "add", "change", "delete")
LEVELS = ("none", "own", "all")
# Names that usually mean a user must not set the column. Only used for suggestions and warnings.
LOCKED_COLUMNS = ("role", "is_admin", "admin", "is_staff", "plan", "tier", "credits", "balance", "paid", "verified")
# Values to try in a protected column besides the ones in the sample rows, by Postgres type category.
GUESSES = {"B": ["true", "false"], "S": ["admin", "notyours"], "N": ["0", "1", "2"], "D": ["2000-01-01", "2099-01-01"]}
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
    buckets = cfg.get("buckets") or {}
    if not isinstance(buckets, dict):
        raise SetupError("'buckets' must be a list of bucket names with their rules.")
    for what, table, rule in [("Table", *t) for t in cfg["tables"].items()] + [("Bucket", *b) for b in buckets.items()]:
        if rule == "skip":
            continue
        access = rule.get("access") if isinstance(rule, dict) else None
        if not isinstance(access, dict):
            raise SetupError(f"{what} '{table}' needs 'access', or the word skip.")
        if set(access) != kinds:
            raise SetupError(f"{what} '{table}': 'access' must list exactly these user types: {', '.join(sorted(kinds))}.")
        for kind, levels in access.items():
            for action, level in (levels or {}).items():
                if action == "locked" and what == "Table":
                    if not isinstance(level, list) or not all(isinstance(c, str) for c in level):
                        raise SetupError(f"{what} '{table}', {kind}: 'locked' must be a list of column names.")
                    if {levels.get("add", "none"), levels.get("change", "none")} == {"none"}:
                        raise SetupError(f"{what} '{table}', {kind}: 'locked' only makes sense with 'add' or 'change'.")
                    continue
                if action not in ACTIONS or level not in LEVELS:
                    raise SetupError(f"{what} '{table}', {kind}: '{action}: {level}' is not valid.")
                if level == "own" and not rule.get("own"):
                    raise SetupError(f"{what} '{table}' uses 'own' but does not say what 'own' means.")


def exposed_tables(conn, schema="public"):
    return [r[0] for r in conn.execute(
        """select c.relname from pg_class c where c.relnamespace = %s::regnamespace
           and c.relkind in ('r', 'p', 'v', 'm') and not c.relispartition
           and not exists (select 1 from pg_depend d where d.objid = c.oid and d.deptype = 'e')
           order by 1""", [schema])]


def storage_buckets(conn):
    """Bucket ids and whether each is public. Empty when the database has no Supabase storage."""
    if not conn.execute("select to_regclass('storage.objects')").fetchone()[0]:
        return {}
    return dict(conn.execute("select id, coalesce(public, false) from storage.buckets order by id"))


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
        buckets, real = cfg.get("buckets") or {}, storage_buckets(conn)
        for bucket in buckets:
            if bucket not in real:
                raise SetupError(f"Bucket '{bucket}' is not in this database.")
        results += [Result(f"{b} (files)", "-", "-", "untested", "not in the config") for b in real if b not in buckets]
        for bucket, rule in buckets.items():
            if rule != "skip":
                results += _Bucket(conn, bucket, rule, real[bucket]).check(cfg["users"])
    finally:
        conn.rollback()
    return results


def forgotten(conn, cfg):
    """Sensitive-looking columns that a user can write but the config doesn't lock. A name is a guess, so it never fails a run."""
    found = []
    for name, rule in cfg["tables"].items():
        if rule == "skip":
            continue
        table = _Table(conn, name, rule)
        if table.kind not in ("r", "p"):
            continue
        for who in {(u["is"], u["role"]): u for u in cfg["users"].values()}.values():
            levels = rule["access"][who["is"]] or {}
            # "all" is normally an admin, who may well set these
            writable = {c for action, right in (("add", "INSERT"), ("change", "UPDATE"))
                        if levels.get(action) == "own" for c in table._granted(who, right)}
            found += [f"{name}, {who['is']}: '{c}' looks sensitive but isn't in 'locked', so it wasn't tested"
                      for c in LOCKED_COLUMNS if c in writable and c not in levels.get("locked", [])]
    return found


def _claim(claims, dotted):
    for part in dotted.split("."):
        claims = claims.get(part) if isinstance(claims, dict) else None
    return claims


class _Table:
    where = sql.SQL("true")
    noun = "rows"

    def __init__(self, conn, name, rule, schema="public", table=None):
        self.conn, self.name, self.rule = conn, name, rule
        self.id = sql.Identifier(schema, table or name)
        own = str(rule.get("own") or "false")
        self.own_names = re.findall(r"(?<!:):([A-Za-z_][\w.]*)", own)
        self.own_sql = re.sub(r"(?<!:):([A-Za-z_][\w.]*)", r"%(\1)s", own.replace("%", "%%"))
        self.kind, on_insert, on_update = conn.execute(
            """select relkind, exists (select 1 from pg_trigger t where t.tgrelid = c.oid
                 and not tgisinternal and tgtype & 7 = 7), exists (select 1 from pg_trigger t
                 where t.tgrelid = c.oid and not tgisinternal and tgtype & 19 = 19)
               from pg_class c where oid = %s::regclass""", [self._literal()]).fetchone()
        self.trigger = {"insert": on_insert, "update": on_update}  # BEFORE ROW triggers can rewrite the row
        self.locked = []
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
            self.locked = levels.get("locked", [])
            if unknown := set(self.locked) - {c for c, _, _ in self.columns}:
                raise SetupError(f"Table '{self.name}' has no column '{min(unknown)}' that can be locked.")
            for action in ACTIONS:
                level = levels.get(action, "none")
                found = [self._safely(self._one, who, action, level)]
                if self.locked and level != "none" and action in ("add", "change"):
                    found += [self._safely(self._lock, who, action, level, c) for c in self.locked]
                # The worst answer wins, and every reason for it is shown.
                status = next(s for s in ("leak", "blocked", "untested", "ok") if any(s == f[0] for f in found))
                out.append(Result(self.name, user, action, status, "; ".join(d for s, d in found if s == status and d)))
        return out

    def _safely(self, test, *args):
        try:
            with self.conn.transaction(force_rollback=True):
                return test(*args)
        except psycopg.Error as e:
            return "untested", str(e).splitlines()[0]

    # --- one user, one action ---

    def _one(self, who, action, level):
        rows = self._rows(who)
        allowed = {k for k, own in rows.items() if level == "all" or (level == "own" and own)}
        forbidden = set(rows) - allowed
        if level != "all" and not forbidden:
            return "untested", f"add a sample {self.noun[:-1]} that this user must not reach"
        if action == "add":
            return self._add(who, level, rows)
        reached = getattr(self, "_" + action)(who, rows)
        if reached is None:
            return "untested", "this role lacks full read access, so rows could not be compared"
        if leaked := reached & forbidden:
            verb = {"read": "read", "change": "change", "delete": "delete"}[action]
            return "leak", f"can {verb} {len(leaked)} of {len(forbidden)} {self.noun} that are off limits"
        if action == "change" and level == "own" and allowed:
            target = next(iter(allowed))
            tries = {self._write(who, "update", k, target) for k in list(forbidden)[:SAMPLE]}
            if "passed" in tries:
                return "leak", f"can move their own {self.noun[:-1]} to another owner"
            if "unclear" in tries:
                return "untested", f"could not tell whether a {self.noun[:-1]} can be moved to another owner"
        if missing := allowed - reached:
            return "blocked", f"cannot {action} {len(missing)} of {len(allowed)} {self.noun} they should reach"
        return "ok", ""

    def _add(self, who, level, rows):
        theirs = [k for k, own in rows.items() if own][:SAMPLE]
        others = [k for k, own in rows.items() if not own][:SAMPLE]
        as_other = {self._write(who, "insert", k) for k in others}
        as_self = {self._write(who, "insert", k) for k in theirs}
        if level != "all" and "passed" in as_other:
            return "leak", f"can add a {self.noun[:-1]} that belongs to someone else"
        if level == "none" and (as_self | as_other) & {"passed", "kept"}:
            return "leak", f"can add {self.noun}"
        if "unclear" in as_other | as_self:
            return "untested", "a trigger or column grant hides whether the row was accepted"
        if level == "own" and not theirs:
            return "untested", f"add a sample {self.noun[:-1]} that this user owns"
        if (level != "none" and "refused" in as_self) or (level == "all" and "refused" in as_other):
            return "blocked", f"cannot add a {self.noun[:-1]} they should be able to add"
        return "ok", ""

    def _lock(self, who, action, level, col):
        """Can this user put another value in a protected column of a row they may write?"""
        kind = "insert" if action == "add" else "update"
        if col not in self._granted(who, kind.upper()):
            return "ok", ""
        if kind == "update" and not self._may(who, "SELECT"):
            return "untested", f"this role lacks full read access, so '{col}' could not be tested"
        keys = [k for k, own in self._rows(who).items() if own or level == "all"][:SAMPLE]
        if not keys:
            return "untested", f"add a sample row that this user may write, to test '{col}'"
        type_, category, labels = self.conn.execute(
            """select format_type(atttypid, atttypmod), typcategory::text,
                 array(select enumlabel::text from pg_enum where enumtypid = atttypid)
               from pg_attribute join pg_type t on t.oid = atttypid
               where attrelid = %s::regclass and attname = %s""", [self._literal(), col]).fetchone()
        name = sql.Identifier(col)
        real = {v for v, in self.conn.execute(sql.SQL(
            "select distinct {c}::text from {t} where {c} is not null limit {n}").format(
            c=name, t=self.id, n=SAMPLE))} | set(labels)
        if category == "B":
            real = set(GUESSES["B"])
        proven = unclear = False
        for key in keys:
            now = self.conn.execute(sql.SQL("select {}::text from {} where tableoid = %s::oid and ctid = %s::tid").format(
                name, self.id), key).fetchone()[0]
            for value in sorted(real | set(GUESSES.get(category, []))):
                if value == now:
                    continue
                result = self._put(who, kind, key, name, value, sql.SQL(type_))
                if result == "passed":
                    return "leak", f"can {'change' if kind == 'update' else 'choose'} the protected column '{col}'"
                unclear |= result == "unclear"
                # A refused guess proves nothing: the rule may allow a value we did not think of.
                proven |= result == "refused" and value in real
        if unclear:
            return "untested", f"could not tell whether '{col}' was accepted"
        return ("ok", "") if proven else ("untested", f"add a sample row with another value in '{col}'")

    def _put(self, who, kind, key, name, value, type_):
        new = sql.SQL("{}::{}").format(sql.Literal(value), type_)
        count = sql.SQL("select count(*) from {} where {}::text = ({})::text").format(self.id, name, new)
        if kind == "update":
            query = sql.SQL("update {} set {} = {} where tableoid = {}::oid and ctid = {}::tid").format(
                self.id, name, new, *map(sql.Literal, key))
        else:
            cols = [c for c in self._wanted(kind) if c in self._granted(who, "INSERT") and sql.Identifier(c) != name]
            query = sql.SQL("insert into {} ({}) overriding system value select {} from jsonb_populate_record(null::{}, {}::jsonb) r").format(
                self.id, sql.SQL(", ").join([name, *map(sql.Identifier, cols)]),
                sql.SQL(", ").join([new, *(sql.SQL("r.{}").format(sql.Identifier(c)) for c in cols)]),
                self.id, sql.Literal(self._values(key)))
        try:
            with self.conn.transaction(force_rollback=True):
                before = self.conn.execute(count).fetchone()[0]
                self._as(who, query)
                return "passed" if self.conn.execute(count).fetchone()[0] > before else "refused"
        except (errors.InsufficientPrivilege, errors.RaiseException):
            return "refused"
        except errors.UniqueViolation:  # checked after RLS and after the value itself
            return "unclear" if self.trigger[kind] else "passed"
        except (errors.IntegrityError, errors.DataError):
            return "invalid"

    # --- queries as the admin ---

    def _rows(self, who):
        """Every row's physical address, and whether it belongs to this user."""
        params = {n: _claim(who.get("claims") or {}, n) for n in self.own_names}
        # shortcut: reads every row address into memory, sample rows if local tables grow past ~1M rows
        query = sql.SQL("select tableoid::text, ctid::text, coalesce(({}), false) from {} where {}").format(
            sql.SQL(self.own_sql), self.id, self._where_escaped())
        return {(a, b): own for a, b, own in self.conn.execute(query, params)}

    def _where_escaped(self):
        return sql.SQL(self.where.as_string(self.conn).replace("%", "%%"))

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
            return set(self._as(who, sql.SQL("select tableoid::text, ctid::text from {} where {}").format(
                self.id, self.where)))
        except errors.InsufficientPrivilege:
            return None if self._granted(who, "SELECT") else set()

    def _change(self, who, rows):
        granted = self._granted(who, "UPDATE") & self._granted(who, "SELECT")
        if not granted:
            return None if self._granted(who, "UPDATE") else set()
        # shortcut: "c = c" also applies the read rule, as Supabase's API does; raw SQL users could write blind
        col = sql.Identifier(sorted(granted)[0])
        return self._touched(who, rows, sql.SQL("update {} set {} = {} where {}").format(
            self.id, col, col, self.where))

    def _delete(self, who, rows):
        if not self._may(who, "DELETE"):
            return set()
        return self._touched(who, rows, sql.SQL("delete from {} where {}").format(self.id, self.where))

    def _touched(self, who, rows, query):
        """A changed or deleted row loses its old address, so the missing addresses are the ones reached."""
        try:
            with self.conn.transaction(force_rollback=True):
                self._as(who, query)
                left = {(a, b) for a, b in self.conn.execute(
                    sql.SQL("select tableoid::text, ctid::text from {} where {}").format(self.id, self.where))}
                return set(rows) - left
        except (errors.InsufficientPrivilege, errors.IntegrityError):
            pass
        # One row stopped the whole statement, so go one by one. That needs read access to pick a row.
        if not self._may(who, "SELECT"):
            return None
        reached = set()
        one = sql.SQL(query.as_string(self.conn).replace("%", "%%")) + sql.SQL(
            " and tableoid = %s::oid and ctid = %s::tid")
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

    def _write(self, who, kind, source, target=None):
        """Offer a copy of the `source` row. Postgres checks RLS before constraints, so a duplicate-key error means RLS said yes."""
        usable = self._granted(who, "INSERT" if kind == "insert" else "UPDATE")
        wanted = self._wanted(kind)
        cols = [c for c in wanted if c in usable]
        if not cols:
            return "refused"
        names = sql.SQL(", ").join(map(sql.Identifier, cols))
        copy = sql.SQL("jsonb_populate_record(null::{}, %s::jsonb) r").format(self.id)
        if kind == "insert":
            query = sql.SQL("insert into {} ({}) overriding system value select {} from {}").format(
                self.id, names, names, copy)
            params = [self._values(source)]
        else:
            sets = sql.SQL(", ").join(sql.SQL("{} = r.{}").format(sql.Identifier(c), sql.Identifier(c)) for c in cols)
            query = sql.SQL("update {} t set {} from {} where t.tableoid = %s::oid and t.ctid = %s::tid").format(
                self.id, sets, copy)
            params = [self._values(source), *target]
        try:
            with self.conn.transaction(force_rollback=True):
                self._make_room(source)
                before = self._foreign(who)
                self._as(who, query, params)
                return "passed" if self._foreign(who) > before else "kept"
        except errors.InsufficientPrivilege:
            return "refused"
        except errors.IntegrityError:
            return "unclear" if self.trigger[kind] or len(cols) < len(wanted) else "passed"

    def _wanted(self, kind):
        """Columns to copy. Protected ones keep their value or default, so their rules can't hide an ownership leak."""
        own = str(self.rule.get("own") or "")
        return [c for c, pk, _ in self.columns if re.search(rf"\b{re.escape(c)}\b", own)
                or (c not in self.locked and (kind == "insert" or not pk))]

    def _make_room(self, source):
        """Tables keep the original row: the duplicate-key error it causes is the signal."""

    def _foreign(self, who):
        return sum(not own for own in self._rows(who).values())


class _Bucket(_Table):
    """One storage bucket: its files are the rows of storage.objects with that bucket_id."""

    noun = "files"

    def __init__(self, conn, bucket, rule, public):
        self.where = sql.SQL("bucket_id = {}").format(sql.Literal(bucket))
        self.public = public
        super().__init__(conn, f"{bucket} (files)", rule, "storage", "objects")

    def _one(self, who, action, level):
        if action == "read" and self.public:  # public buckets skip the read rules
            return ("ok", "") if level == "all" else (
                "leak", "the bucket is public, so anyone with a file's address can open it")
        # Supabase refuses plain SQL deletes here with a "no permission" error, which would look like a safe rule.
        self.conn.execute("select set_config('storage.allow_delete_query', 'true', true)")
        return super()._one(who, action, level)

    def _make_room(self, source):
        # The same path can then be used again, so rules that look at the file name see the real one.
        self.conn.execute(sql.SQL("delete from {} where tableoid = %s::oid and ctid = %s::tid").format(self.id), source)

    def _write(self, who, kind, source, target=None):
        self.uploader, self.moving = _claim(who.get("claims") or {}, "sub"), target
        return super()._write(who, kind, source, target)

    def _values(self, key):
        """What the storage API would write: an upload belongs to the uploader, a move only changes the path."""
        row = json.loads(super()._values(key))
        if self.moving:
            row = {**json.loads(super()._values(self.moving)), "name": row["name"]}
        else:
            row["owner_id"] = self.uploader
            if "owner" in row:
                row["owner"] = self.uploader if _is_uuid(self.uploader) else None
        return json.dumps(row)


def _is_uuid(value):
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", str(value)))

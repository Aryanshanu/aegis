"""Decide whether a SQL string can change data or leave a read-only transaction.

This is a lexer plus word lists, not a SQL parser, so it stays a tripwire: also use a read-only database account.
Databases disagree on where a string or comment ends, and an attacker can use that to hide a statement from a checker.
The text is therefore read the way PostgreSQL, MySQL and SQLite/SQL Server would each read it, and any hit counts.
"""

from __future__ import annotations

import re

_DIALECTS = ("postgres", "mysql", "ansi")
_DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_EXPLAIN = re.compile(r"^EXPLAIN\b\s*(?:\([^)]*\)|(?:(?:ANALYZE|VERBOSE|EXTENDED|QUERY\s+PLAN)\b\s*)*)\s*", re.IGNORECASE)
_FIRST_WORD = re.compile(r"[A-Za-z_]+")

_OBJECTS = (r"(?:TABLE|VIEW|INDEX|SCHEMA|DATABASE|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER|ROLE|USER|TYPE|DOMAIN|EXTENSION|POLICY|RULE"
            r"|SERVER|COLUMN|AGGREGATE|CAST|OWNED|TABLESPACE|PUBLICATION|SUBSCRIPTION|EVENT)")
# A write that is recognisable wherever it stands in a statement (inside a CTE, or after another statement in T-SQL).
_WRITE = re.compile(
    r"(?<![\"\w.])(?:DELETE\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|MERGE\s+INTO|TRUNCATE\s+(?:TABLE\b|[\w\".]+\s*(?:$|,|CASCADE\b|RESTRICT\b|RESTART\b))"
    r"|UPDATE\s+(?:OR\s+\w+\s+|ONLY\s+)?\S+(?:\s+(?:AS\s+)?(?!SET\b)\S+)?\s+SET"
    rf"|(?:DROP|ALTER|CREATE)\s+(?:(?:OR\s+REPLACE|UNIQUE|TEMP|TEMPORARY|UNLOGGED|MATERIALIZED|VIRTUAL|FOREIGN|CONCURRENTLY)\s+)*{_OBJECTS}"
    r"|(?:GRANT|REVOKE)\s+[\w\s,]+\s+(?:ON|TO|FROM)|EXEC(?:UTE)?\s*\()(?!\w)",
    re.IGNORECASE,
)
_SELECT_INTO = re.compile(r"(?<![\"\w.])SELECT\b.*?(?<![\"\w.])INTO\b(?!\")", re.IGNORECASE | re.DOTALL)
_SQL_START = frozenset({"SELECT", "WITH", "VALUES", "TABLE", "DECLARE", "IF"})

# Strict mode: the caller asked for read-only SQL, so these may not even start a statement. The transaction commands are
# here because `COMMIT; ...` ends the read-only transaction that a server wraps around a query.
_STRICT_VERBS = frozenset(
    """ABORT ALTER ANALYZE ATTACH BEGIN CALL CHECKPOINT CLUSTER COMMENT COMMIT COPY CREATE DEALLOCATE DELETE DETACH DISCARD DO
    DROP END EXEC EXECUTE GRANT IMPORT INSERT LISTEN LOAD LOCK MERGE NOTIFY PREPARE REASSIGN REFRESH REINDEX RELEASE RENAME
    REPLACE RESET REVOKE ROLLBACK SAVEPOINT SECURITY SET START TRUNCATE UNLISTEN UPDATE UPSERT VACUUM""".split()
)
# Functions that write, run other SQL, signal the server or read its files from inside a SELECT.
_FUNCTIONS = re.compile(
    r"(?<!\w)\"?(setval|nextval|set_config|lo_\w+|dblink\w*|query_to_xml\w*|table_to_xml\w*|pg_terminate_backend|pg_cancel_backend"
    r"|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_promote|pg_notify|pg_logical_emit_message|pg_create_\w+|pg_drop_\w+"
    r"|pg_file_\w+|pg_read_file|pg_read_binary_file|pg_ls_\w*dir|load_file|load_extension|readfile|writefile|xp_\w+|sp_executesql)\"?\s*\(",
    re.IGNORECASE,
)


def _code_only(sql: str, dialect: str) -> str:
    """The text without comments and with every string literal emptied, as `dialect` would read it. Reading stops at an
    unterminated string or comment, which is a syntax error in the database."""
    out: list[str] = []
    i, n = 0, len(sql)
    in_mysql_hint = False

    def quoted(start: int, end_char: str, backslash: bool) -> int:
        j = start
        while j < n:
            if backslash and sql[j] == "\\":
                j += 2
            elif sql[j] == end_char:
                if sql[j + 1 : j + 2] != end_char:
                    return j + 1
                j += 2
            else:
                j += 1
        return -1

    while i < n:
        c, two = sql[i], sql[i : i + 2]
        if two == "--" and (dialect != "mysql" or sql[i + 2 : i + 3] in ("", " ", "\t", "\r", "\n")) or (c == "#" and dialect == "mysql"):
            ends = [p for p in (sql.find("\n", i), sql.find("\r", i)) if p >= 0]
            if not ends:
                break
            i = min(ends)
        elif dialect == "mysql" and sql[i : i + 3] == "/*!":  # MySQL runs the contents of these comments
            in_mysql_hint = True
            i = re.compile(r"/\*!\d*").match(sql, i).end()  # type: ignore[union-attr]
            out.append(" ")
        elif in_mysql_hint and two == "*/":
            in_mysql_hint = False
            out.append(" ")
            i += 2
        elif two == "/*":
            depth, i = 1, i + 2
            while depth and i < n:
                if sql[i : i + 2] == "*/":
                    depth, i = depth - 1, i + 2
                elif dialect == "postgres" and sql[i : i + 2] == "/*":
                    depth, i = depth + 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif c == "'" or (c == '"' and dialect == "mysql"):
            escapes = dialect == "mysql" or (dialect == "postgres" and sql[i - 1 : i] in ("e", "E") and not re.match(r"\w", sql[i - 2 : i - 1] or " "))
            i = quoted(i + 1, c, escapes)
            if i < 0:
                break
            out.append("''")
        elif c == '"' or (c == "`" and dialect != "postgres") or (c == "[" and dialect == "ansi"):
            end = quoted(i + 1, "]" if c == "[" else c, False)
            if end < 0:
                break
            name = sql[i + 1 : end - 1]
            out.append(f'"{name}"' if re.fullmatch(r"\w+", name) else '"x"')
            i = end
        elif c == "$" and dialect == "postgres" and not re.match(r"\w", sql[i - 1 : i] or " ") and (m := _DOLLAR.match(sql, i)):
            end = sql.find(m.group(0), m.end())
            if end < 0:
                break
            out.append("''")
            i = end + len(m.group(0))
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _check(code: str, strict: bool) -> str | None:
    for statement in code.split(";"):
        statement = _EXPLAIN.sub("", statement.strip().lstrip("( \t\r\n"))
        word = _FIRST_WORD.match(statement)
        if not word:
            continue
        verb = word.group(0).upper()
        if strict:
            if verb in _STRICT_VERBS:
                return verb
            if verb == "PRAGMA" and "=" in statement:
                return "PRAGMA ="
            if (m := _FUNCTIONS.search(statement)):
                return f"{m.group(1).upper()}()"
        m = _WRITE.match(statement) or (_WRITE.search(statement) or _SELECT_INTO.search(statement) if verb in _SQL_START else None)
        if m:
            return "SELECT INTO" if m.re is _SELECT_INTO else " ".join(m.group(0).upper().split()[:2])
    return None


def mutating_keyword(sql: str, *, strict: bool) -> str | None:
    """The command that makes this SQL more than a read, or None.

    `strict` is for text that is known to be SQL (read-only mode is on). Without it the text may be an ordinary search
    phrase in a field called `query`, so only unmistakable statements count."""
    for dialect in _DIALECTS:
        hit = _check(_code_only(sql, dialect), strict)
        if hit:
            return hit
    return None

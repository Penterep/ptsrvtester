from ptsrvtester.protocols.mysql.utils.registry import create_mysql_connection, get_databases, quote, get_tables


__MODULELABEL__ = "MySQL schema enumeration module"
__MODULECODE__ = "SCHEMA_ENUM"
__ORDER__ = 10

SYSTEM_SCHEMAS = ("information_schema", "mysql", "performance_schema", "sys")

def _s(value):
    return value.decode() if isinstance(value, (bytes, bytearray)) else value


def _column(name, ctype, nullable, key):
    return {
        "name": _s(name),
        "type": _s(ctype),
        "nullable": _s(nullable) == "YES",
        "key": _s(key) or None,  # PRI / UNI / MUL
    }


def fetch_schema_manual(ctx, conn, databases=None):
    cur = conn.cursor()
    schema, errors = {}, []

    if databases is None:
        databases = get_databases(ctx, cur)

    for db in sorted(databases):
        schema[db] = {}
        tables = get_tables(ctx, cur, db)

        for table in tables:
            schema[db][table] = list()
            qry = f"SHOW COLUMNS in {quote(table)} FROM {quote(db)}"
            ctx.debug(f"Executed query: {qry}")
            cur.execute(qry)

            for field, ctype, null, key, *_ in cur.fetchall():
                schema[db][table].append(_column(field, ctype, null, key))


    cur.close()
    return schema


def fetch_schema(ctx, conn, include_system):
    cur = conn.cursor()
    schema = {}

    skip_clause = ""
    params = ()
    if not include_system:
        placeholders = ", ".join(["%s"] * len(SYSTEM_SCHEMAS))
        skip_clause = f"WHERE schema_name NOT IN ({placeholders})"
        params = SYSTEM_SCHEMAS

    cur.execute(f"SELECT schema_name FROM information_schema.schemata {skip_clause} "
                "ORDER BY schema_name", params)

    qry = f"SELECT schema_name FROM information_schema.schemata {skip_clause} ORDER BY schema_name"
    ctx.debug(f"Executed query: {qry}")

    for (db,) in cur.fetchall():
        schema[_s(db)] = {}

    tbl_clause = skip_clause.replace("schema_name", "table_schema")
    cur.execute(
        "SELECT table_schema, table_name FROM information_schema.tables "
        f"{tbl_clause} ORDER BY table_schema, table_name", params)
    qry = "SELECT table_schema, table_name FROM information_schema.tables {tbl_clause} ORDER BY table_schema, table_name"
    ctx.debug(f"Executed query: {qry}")
    for db, table in cur.fetchall():
        schema.setdefault(_s(db), {})[_s(table)] = []

    # Positional indexes avoid MySQL 5.7 vs 8.0 column-name case differences
    cur.execute(
        "SELECT table_schema, table_name, column_name, column_type, "
        "       is_nullable, column_key "
        f"FROM information_schema.columns {tbl_clause} "
        "ORDER BY table_schema, table_name, ordinal_position", params)
    for db, table, col, ctype, nullable, key in cur.fetchall():
        schema.setdefault(_s(db), {}).setdefault(_s(table), []).append(
            _column(col, ctype, nullable, key)
        )

    cur.close()
    return schema


def _print_schema(ctx, dbs):
    for db, table in dbs.items():
        ctx.out(f"{db}", "INFO", indent=4)
        for t_name, columns in table.items():
            ctx.out(f"{t_name}", "INFO", indent=8)
            for c in columns:
                ctx.out(f'{c["name"]} ({c["type"]}) Nullable: {c["nullable"]} Key: {c["key"]}', "INFO", indent=12)



def _mysql_enum_schema(ctx):
    connection = create_mysql_connection(ctx)

    if connection is None:
        return

    try:
        dbs = fetch_schema(ctx, connection, ctx.system_schemas)

        if dbs:
            _print_schema(ctx, dbs)
        else:
            dbs = fetch_schema_manual(ctx, connection)
            if dbs:
                _print_schema(ctx, dbs)
            else:
                ctx.out(f"Could not enumerate schema", "OK", indent=4)
    except Exception as e:
        ctx.out(f"Could enumerate schema: {e}", "OK", indent=4)
    finally:
        connection.close()

def run(ctx):
    _mysql_enum_schema(ctx)
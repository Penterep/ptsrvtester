import pymysql
from pymysql.connections import Connection


def quote(name):
    """Backtick-quote an identifier (identifiers can't be bound as parameters)."""
    return "`" + name.replace("`", "``") + "`"


def get_databases(ctx, cursor) -> list[str]:
    qry = "SHOW databases;"
    ctx.debug(f"Executed query: {qry}")
    cursor.execute(qry)
    query_response = cursor.fetchall()
    ctx.debug(f"Affected row count: {cursor.rowcount}")

    if query_response:
        return [db[0] for db in query_response if ctx.system_schemas or
                db[0].lower() not in ["sys", "mysql", "information_schema", "performance_schema"]]

    return []

def get_tables(ctx, cursor, database) -> dict:
    qry = f"SHOW tables in {quote(database)}"
    ctx.debug(f"Executed query: {qry}")
    cursor.execute(qry)
    query_response = cursor.fetchall()
    ctx.debug(f"Affected row count: {cursor.rowcount}")

    tables = {}

    if query_response:
        for table in query_response:
            tables.update({table[0]: None})
        return tables

    return {}


def create_mysql_connection(ctx) -> Connection | None:
    try:
        if ctx.password is None:
            connection = pymysql.connect(
                host=ctx.ip,
                port=ctx.port,
                user=ctx.username
            )
        else:
            connection = pymysql.connect(
                host=ctx.ip,
                port=ctx.port,
                user=ctx.username,
                password=ctx.password
            )
    except Exception as e:
        ctx.ptjsonlib.end_error(
            f"Could not connect to the MySQL server: {e}",
            ctx.json,
        )
        return None

    return connection
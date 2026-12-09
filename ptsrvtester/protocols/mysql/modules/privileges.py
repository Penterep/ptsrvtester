from ptsrvtester.protocols.mysql.utils.registry import create_mysql_connection


__MODULELABEL__ = "MySQL privilege enumeration module"
__MODULECODE__ = "privileges"
__ORDER__ = 10

PRIV_QRY="""
SELECT COLUMN_NAME
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = 'mysql'
  AND TABLE_NAME = 'user'
  AND COLUMN_NAME LIKE '%\_priv'
ORDER BY ORDINAL_POSITION;
"""

def _mysql_enum_privileges(ctx):
    connection = create_mysql_connection(ctx)

    if connection is None:
        return

    try:
        with connection.cursor() as cursor:
            cursor.execute(PRIV_QRY)
            ctx.debug(f"Executed query: {PRIV_QRY}")
            query_response = cursor.fetchall()
            privileges_list = [priv[0] for priv in query_response if query_response]
            privileges = ', '.join(privileges_list)
            qry = f"SELECT user, {privileges} from mysql.user"
            ctx.debug(f"Executed query: {qry}")
            cursor.execute(qry)
            query_response = cursor.fetchall()
            for user in query_response:
                ctx.out(f"{user[0]}", "INFO", indent=4)
                for priv in range(0, len(user[1:])):
                    ctx.out(f"{privileges_list[priv]}: {user[1:][priv]}", "INFO", indent=8)

    finally:
        connection.close()

def run(ctx):
    _mysql_enum_privileges(ctx)
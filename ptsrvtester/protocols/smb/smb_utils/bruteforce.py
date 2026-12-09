from impacket.smbconnection import SMBConnection
from ptsrvtester.protocols._base import ModuleContext
from .server_connection import ServerConnection
from .helpers import SMBResults

def login(ctx: ModuleContext, output: SMBResults, connection: ServerConnection, smb_client: SMBConnection, username: str, password: str) -> bool:
    ctx.debug(f"Attemtping login with u:'{username}' p:'{password}'")
    try:
        smb_client.login(username, password)
        if output.null_session:
            if connection.try_tree_connection(smb_client):
                ctx.out(f"Successful login on u:'{username}' p:'{password}'!", "INFO", indent=4)
            else:
                return False
        else:
            ctx.out(f"Successful login on u:'{username}' p:'{password}'!", "INFO", indent=4)
        return True
    except Exception as e:
        pass
    return False
    

def bruteforce(ctx: ModuleContext) -> list[tuple] | None:
    output: SMBResults = ctx.output
    connection = ServerConnection(ctx)
    ip, port = ctx.target
    username = "temp"
    password = "temp"
    logins = []
    found_userfile = True
    found_passfile = True
    
    try:
        users = open(ctx.args.userfile)
    except FileNotFoundError:
        found_userfile = False

    smb_client = connection.establish_connection(ip, port, output.used_dialect, 4, output, "bruteforce attempt", write_err=False)
    if not smb_client:
        if found_userfile:
            users.close()
        return None
    
    while username != "":
        username = users.readline() if found_userfile else ctx.args.username
        if username == "\n":
            continue
        username = username.rstrip("\r\n")
        password = "temp"
        try:
            passes = open(ctx.args.passfile)
        except FileNotFoundError:
            found_passfile = False

        while password != "":
            password = passes.readline() if found_passfile else ctx.args.password
            if password == "\n":
                continue
            password = password.rstrip("\r\n")
            if login(ctx, output, connection, smb_client, username, password) and (username, password) not in logins:
                logins.append((username, password))
            if not found_passfile:
                password = ""

        if found_passfile:
            passes.close()
        if not found_userfile:
            username = ""
    
    if found_userfile:
        users.close()
    return logins

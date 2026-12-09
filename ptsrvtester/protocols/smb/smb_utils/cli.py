import argparse
from ptsrvtester.protocols._base import BaseArgs

from .helpers import Target, valid_target_smb


class SMBArgs(BaseArgs):
    target: Target

    @staticmethod
    def get_help():
        return [
            {"description": ["SMB Testing Module"]},
            {"usage": ["ptsrvtester smb <IP:PORT> <command> <options>"]},
            {"usage_example": [
                "ptsrvtester smb -tg 192.168.1.1 -ts all -u gest -p 1234",
                "ptsrvtester smb -tg localhost:1234 -ts encryption"
                "ptsrvtester smb -h",
            ]},
            {"options": [
                ["-h", "--help", "", "Prints this menu"],
                ["-tg", "--target", "<target>", "IP[:PORT] or HOST[:PORT] (e.g. 127.0.0.1, localhost:445); default port is 445"],
                ["-ts", "--tests", "<test>", "Comma-separated test codes (e.g. info,dialects) or ALL", "Options: info, dialects, security, signing, encryption, ntlmv2, login, null, guest, authlevel, challenge"],
                ["-u", "--username", "<username>", "Username used for login attempt"],
                ["-U", "--userfile", "<path>", "Username list used for bruteforce login", "Needs 'brute' module to be enabled"],
                ["-p", "--password", "<password>", "Password used for login attempt"],
                ["-P", "--passfile", "<path>", "Password list used for bruteforce login", "Needs 'brute' module to be enabled"],
                ["-fd", "--force_dialect", "<dialect>", "Dialect to exclusively use when connecting", "Options: SMBv1, SMBv2.0, SMBv2.1, SMBv3.0, SMBv3.0.2, SMBv3.1.1"],
                ["-vv", "--verbose", "", "More verbose debug outputs"],
            ]},
        ]

    # TODO: add password and login options
    def add_subparser(self, name: str, subparsers) -> None:
        examples = """ptsrvtester smb 192.168.1.1 -ts info
ptsrvtester smb -h"""
        parser = subparsers.add_parser(
            name,
            epilog=examples,
            add_help=True,
            formatter_class=argparse.RawTextHelpFormatter,
        )
        
        if not isinstance(parser, argparse.ArgumentParser):
            raise TypeError
        
        parser.add_argument(
            "-tg", "--target",
            type=valid_target_smb,
            help="""IP[:PORT] or HOST[:PORT] (e.g. 127.0.0.1 or localhost:445); If PORT is left empty, 445 is default""",
        )
        
        # tests = parser.add_argument_group(
        #     "TESTING TOOLS",
        #     "Toolbox of non-invasive tests on a specified target server"
        # )
        
        parser.add_argument(
            "-ts", "--tests", type=str, default=None, metavar="<test>", dest="tests",
            help="Comma-separated test codes (e.g. info,dialects) or ALL. Options: info, dialects, security, signing, encryption, ntlmv2, login, null, guest, authlevel, challenge",
        )
        
        parser.add_argument(
            "-u", "--username", type=str, default="", required=False
        )

        parser.add_argument(
            "-p", "--password", type=str, default="", required=False
        )

        parser.add_argument(
            "-U", "--userfile", type=str, default="", required=False
        )

        parser.add_argument(
            "-P", "--passfile", type=str, default="", required=False
        )
        
        dialects = [
            "SMBv1",
            "SMBv2.0",
            "SMBv2.1",
            "SMBv3.0",
            "SMBv3.0.2",
            "SMBv3.1.1",
        ]
        
        parser.add_argument(
            "-fd", "--force_dialect", type=str, default="", required=False, choices=dialects
        )
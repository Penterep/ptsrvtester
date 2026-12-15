"""FTP protocol main — thin BaseMain specialization."""
from __future__ import annotations

import argparse
import importlib
import socket

from .._base import BaseArgs, BaseMain
from .._shared.utils.connection import banner_tcp_adapter, end_if_target_unreachable
from .utils.cli import FTPArgs, validate_ftp_selection
from .utils.helpers import apply_default_brute_creds, get_mode
from .utils.engine import FtpEngine
from .utils.registry import FTP_DEFAULT_SUITE
from .utils.report import FtpReport


class FTP(BaseMain):
    NAME = "ftp"
    ARGS_CLASS = FTPArgs

    @staticmethod
    def module_args() -> BaseArgs:
        return FTPArgs()

    def __init__(self, args: BaseArgs, ptjsonlib) -> None:
        if not isinstance(args, FTPArgs):
            raise argparse.ArgumentError(
                None, f'module "{getattr(args, "module", "?")}" received wrong arguments namespace'
            )
        validate_ftp_selection(args)
        raw = getattr(args, "tests", None) or ""
        codes = {c.strip().upper() for c in str(raw).split(",") if c.strip()}
        if any(code in codes for code in ("BRUTE", "WEAK", "RECYKL")) and "ALL" not in codes:
            apply_default_brute_creds(args)
        # Legacy engine/build_json still reads per-test dest flags; modules set them
        # when they run. Initialise missing ones so AttributeError cannot occur.
        for dest in (
            "info", "banner", "commands", "isencrypt", "access", "enum_paths",
            "modes", "pasv_port_audit", "conn_limits_audit", "chroot_audit",
            "active_audit", "active_audit_full", "cmd_audit", "cmd_audit_active",
            "invalid_cmd_audit", "user_enum", "eicar_probe", "ftp_dos_probes",
        ):
            if not hasattr(args, dest):
                setattr(args, dest, False)
        self.report = FtpReport()
        self.engine = FtpEngine(args, report=self.report)
        super().__init__(args, ptjsonlib)

    def _import_module_file(self, name: str, path: str):
        return importlib.import_module(f"ptsrvtester.protocols.ftp.modules.{name}")

    def _run_module(self, code: str, discovered, extras: dict) -> None:
        """One test, serial. ``ctx.debug`` logs every note and prints it on ``-vv``."""
        entry = discovered[code]
        ctx = self._make_context(extras)
        ctx.module_code = code
        if entry.label.strip():
            ctx.out(entry.label, "INFO", indent=0, colortext=True)
        try:
            entry.module.run(ctx)
        except Exception as e:
            ctx.out(f"Error in module {code}: {e}", "ERROR", indent=0)

    def _prepare_target(self) -> None:
        target = self.args.target
        if getattr(target, "port", 0) == 0:
            target.port = 990 if getattr(self.args, "tls", False) else 21
        host = target.ip
        try:
            socket.inet_aton(host)
            ip = host
        except OSError:
            try:
                ip = socket.gethostbyname(host)
            except socket.gaierror as e:
                raise argparse.ArgumentError(
                    None, f"Cannot resolve domain name '{host}' to IP address"
                ) from e
        self.target_host = host
        self.target = (ip, target.port)

    def _select_codes(self, discovered):
        raw = getattr(self.args, "tests", None)
        codes = [c.strip().upper() for c in raw.split(",")] if raw else []
        codes = [c for c in codes if c]
        if not codes or "ALL" in codes:
            chosen = [c for c in FTP_DEFAULT_SUITE if c in discovered]
            chosen.sort(key=lambda c: (discovered[c].order, c))
            return chosen
        return super()._select_codes(discovered)

    def build_context(self) -> dict:
        return {
            "host": self.target_host,
            "ip": self.target[0],
            "port": self.target[1],
            "tls": bool(getattr(self.args, "tls", False)),
            "starttls": bool(getattr(self.args, "starttls", False)),
            "engine": self.engine,
            "report": self.report,
            "rate_limit_adapter": banner_tcp_adapter(self.target[0], self.target[1], self.args),
        }

    def run(self) -> None:
        end_if_target_unreachable(self, mode=get_mode(self.args))
        super().run()

    def output(self) -> None:
        if self.report.connect_error and self.use_json:
            self.ptjsonlib.end_error(self.report.connect_error, self.use_json)
            return
        self.engine.use_json = self.use_json
        self.engine.build_json(self.ptjsonlib)

"""FTP protocol engine — ported probe logic used by modules/run(ctx)."""
from __future__ import annotations

import argparse
import collections
import ftplib
import ipaddress
import posixpath
import random
import re
import secrets
import select
import socket
import ssl
import statistics
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from difflib import SequenceMatcher
from enum import Enum
from io import BytesIO
from ssl import SSLSocket
from string import ascii_lowercase, ascii_uppercase, digits
from typing import Any, Callable, NamedTuple

from ptlibs.ptprinthelper import get_colored_text, out_if

from .ptprinthelper import get_colored_text
from ptlibs.threads import ptthreads

from .progress import ThreadedProgress
from .poc import format_access_poc, format_brute_poc, format_fileenum_exchange, format_pasvport_poc, format_poc
from .helpers import (
    ArgsWithBruteforce,
    Creds,
    Target,
    brute_passwords,
    check_if_brute,
    first_cli_password,
    get_mode,
    one_cli_user,
    password_request_text,
    shown_password,
    simple_bruteforce,
    text_or_file,
    valid_target,
    vendor_from_cpe,
)
from .service_identification import identify_service
from .decompression_payloads import (
    BILLION_LAUGHS_XML,
    build_full_zip_bomb,
    build_huge_zip_bomb,
    build_minimal_zip_bomb,
)
from .ftp_types import *  # noqa: F403
from .ftp_types import (  # noqa: F401
    _conn_limits_pasv_post_suspect,
    _conn_limits_pasv_pre_suspect,
    _ftp_list_line_directory_rel_name,
    _ftp_list_line_file_name,
)


class Out:
    TEXT = "TEXT"; TITLE = "TITLE"; INFO = "INFO"; WARNING = "WARNING"; ERROR = "ERROR"
    OK = "OK"; VULN = "VULN"; NOTVULN = "NOTVULN"; ADDITIONS = "ADDITIONS"


class FtpEngine:
    """Stateful FTP probe helper for plugin modules."""

    def __init__(self, args, *, out: Callable = None, debug: Callable = None, report=None):
        self.args = args
        self.out = out or (lambda *a, **k: None)
        self.debug = debug or (lambda *a, **k: None)
        self.report = report
        self.ftp = None
        self.use_json = bool(getattr(args, "json", False))
        self.do_brute = check_if_brute(args)
        self._output_lock = threading.Lock()
        self.results = FTPResults()
        self.ptjsonlib = None
        self._vuln_poc: dict[str, str] = {}

    def bind_ctx(self, ctx) -> "FtpEngine":
        self.out = ctx.out
        self.debug = ctx.debug
        self.report = getattr(ctx, "report", self.report)
        self.use_json = bool(ctx.json)
        self._ctx = ctx
        if getattr(ctx, "ptjsonlib", None) is not None:
            self.ptjsonlib = ctx.ptjsonlib
        return self

    @staticmethod
    def _snip(text: str | bytes | None, limit: int = 160) -> str:
        """One-line reply snippet for -vv traces (avoid dumping huge blobs)."""
        if text is None:
            return ""
        if isinstance(text, bytes):
            text = text.decode(errors="replace")
        text = (text or "").replace("\r", "").replace("\n", " ").strip()
        if len(text) > limit:
            return text[: limit - 3] + "..."
        return text

    @staticmethod
    def _ftp_text_is_unconfirmed(text: str | None) -> bool:
        """Timeout or no connection: the check did not finish, so it is not a verdict."""
        t = (text or "").lower()
        return any(
            s in t
            for s in (
                "timed out",
                "timeout",
                "could not connect",
                "connection refused",
                "connection reset",
                "network is unreachable",
                "no route to host",
            )
        )

    @staticmethod
    def _ftp_server_reply(text: str | None) -> bool:
        s = (text or "").strip()
        return len(s) >= 3 and s[:3].isdigit()

    def _add_to_json_log(self, line: str) -> None:
        if not self.use_json or not line:
            return
        ptjsonlib = getattr(self, "ptjsonlib", None)
        add_to_log = getattr(ptjsonlib, "add_to_log", None) if ptjsonlib is not None else None
        if callable(add_to_log):
            add_to_log(line)

    def note_poc(self, code: str, *pairs: tuple[str, str]) -> None:
        """Remember the Send/Receive lines that prove one vulnerability.

        Later pairs for the same code are ignored. The full session stays in
        ``results.log``; this is only the proving snippet.
        """
        if not code or code in self._vuln_poc or not pairs:
            return
        text = format_poc(*pairs)
        if text:
            self._vuln_poc[code] = text

    def _dbg(self, msg: str, *, indent: int = 4) -> None:
        """Breadcrumb. ``ctx.debug`` logs it always and prints it on ``-vv``."""
        ctx = getattr(self, "_ctx", None)
        dbg = getattr(ctx, "debug", None) if ctx is not None else None
        if callable(dbg):
            try:
                dbg(msg, indent=indent)
            except TypeError:
                dbg(msg)
            return
        if self.use_json:
            for line in (str(msg).splitlines() or [str(msg)]):
                if line:
                    self._add_to_json_log(line)

    def _dbg_extra_lines(self, text: str | None, *, max_lines: int = 12) -> None:
        if not text:
            return
        for line in text.replace("\r", "").splitlines()[1:max_lines]:
            if line.strip():
                self._dbg(line, indent=8)

    def _ptprint(self, string="", out=Out.TEXT, title=False, end="\n", json=False, indent=0):
        if self.use_json and not json:
            return
        if json and not self.use_json:
            return
        if json:
            sys.stdout.write(string if str(string).endswith("\n") else f"{string}\n")
            sys.stdout.flush()
            return
        if title:
            cat, color = "INFO", True
        else:
            cat = out.value if hasattr(out, "value") else str(out)
            color = cat == "INFO"
        self.out(string, cat, colortext=color, indent=indent)

    def _ptprint_raw(self, string="", category="TEXT", *args, **kwargs):
        if "bullet_type" in kwargs and (not category or category == "TEXT"):
            category = kwargs["bullet_type"]
        if not kwargs.get("condition", True):
            return
        indent = kwargs.get("indent", 0)
        color = kwargs.get("colortext", category == "INFO")
        self.out(string, category if isinstance(category, str) else str(category), colortext=color, indent=indent)

    def _emit_section_heading(self, title: str) -> None:
        """Print section title before work starts (align with SMTP progressive terminal UX)."""
        if self.use_json:
            return
        with self._output_lock:
            self._ptprint(title, Out.INFO)

    def _tprint(self, msg: str, bullet: str = "TEXT", indent: int = 4) -> None:
        self._ptprint_raw(msg, bullet_type=bullet, condition=not self.use_json, indent=indent)

    def _ftp_any_primary_action(self) -> bool:
        """True if any test flag is set other than standalone -eu (used for user-enum-only fast path)."""
        a = self.args
        return bool(
            a.info
            or a.banner
            or a.commands
            or getattr(a, "isencrypt", False)
            or a.anonymous
            or a.access
            or a.access_list
            or a.bounce
            or self.do_brute
            or getattr(a, "enum_paths", False)
            or getattr(a, "modes", False)
            or getattr(a, "pasv_port_audit", False)
            or getattr(a, "conn_limits_audit", False)
            or getattr(a, "chroot_audit", False)
            or getattr(a, "active_audit", False)
            or getattr(a, "active_audit_full", False)
            or getattr(a, "cmd_audit", False)
            or getattr(a, "cmd_audit_active", False)
            or getattr(a, "invalid_cmd_audit", False)
            or getattr(a, "eicar_probe", False)
            or getattr(a, "ftp_dos_probes", False)
        )

    def _fail(self, msg: str) -> None:
        """In run-all mode: raise TestFailedError. Otherwise: end_error + SystemExit."""
        if hasattr(self, 'run_all_mode') and self.run_all_mode:
            raise TestFailedError(msg)
        else:
            self.ptjsonlib.end_error(msg, self.use_json)
            raise SystemExit

    def _ftp_is_single_known_login(self) -> bool:
        """True when CLI supplies one username and one password (no -U/-P wordlists)."""
        u = one_cli_user(getattr(self.args, "user", None))
        raw_pw = getattr(self.args, "password", None)
        p = first_cli_password(raw_pw)
        uf = getattr(self.args, "users", None)
        pf = getattr(self.args, "passwords", None)
        one_password = raw_pw is not None and len(brute_passwords(raw_pw, None)) == 1
        return bool(u and p and one_password and not uf and not pf)

    def _get_path_enum_creds(self) -> Creds | None:
        """Get credentials: anonymous, or first successful login from -u/-p or wordlists."""
        if self.results.anonymous:
            return Creds("anonymous", "")
        if self.results.creds and len(self.results.creds) > 0:
            return next(iter(self.results.creds))
        return None

    def connect(self, *, trace: bool = False) -> ftplib.FTP | ftplib.FTP_TLS | FTP_TLS_implicit:
        """
        Establishes a new FTP connection with the appropriate
        encryption mode according to module arguments

        Returns:
            ftplib.FTP | ftplib.FTP_TLS | FTP_TLS_implicit: new connection
        """
        timeout = 10
        mode = get_mode(self.args)
        try:
            if self.args.tls:
                ftp = FTP_TLS_implicit()
                ftp.connect(self.args.target.ip, self.args.target.port, timeout=timeout)
            elif self.args.starttls:
                ftp = ftplib.FTP_TLS()
                ftp.connect(self.args.target.ip, self.args.target.port, timeout=timeout)
            else:
                ftp = ftplib.FTP()
                ftp.connect(self.args.target.ip, self.args.target.port, timeout=timeout)
        except Exception as e:
            if trace:
                self._ftp_vv_io("(connect)", str(e))
            msg = (
                f"Could not connect to the target server "
                + f"{self.args.target.ip}:{self.args.target.port} ({mode}): {e}"
            )
            raise OSError(msg) from e

        if trace:
            self._ftp_vv_io("(connect)", ftp.welcome or "")
        if self.args.starttls and not self.args.tls:
            if trace:
                self._dbg("Sending AUTH TLS (explicit upgrade)")
            try:
                ftp.auth()
            except Exception as e:
                msg = (
                    f"Could not connect to the target server "
                    + f"{self.args.target.ip}:{self.args.target.port} ({mode}): {e}"
                )
                raise OSError(msg) from e
            if trace:
                self._dbg("AUTH TLS upgrade OK")
        # Passive/Active mode
        ftp.set_pasv(not self.args.active)
        return ftp

    def info(self, get_commands: bool = True) -> InfoResult:
        """Performs bannergrabbing; optionally HELP, SYST and STAT commands.

        Returns:
            InfoResult: (banner, help_response, syst, stat)
        """
        banner = self.ftp.welcome
        if banner is None:
            banner = ""

        help_response = None
        syst = None
        stat = None
        if get_commands:
            try:
                help_response = self.ftp.sendcmd("HELP")
                if help_response and help_response.strip():
                    help_response = help_response.strip()
                else:
                    help_response = None
                self._ftp_vv_io("HELP", help_response)
            except Exception as e:
                help_response = str(e).strip() or "HELP failed"
                self._ftp_vv_io("HELP", help_response)
            try:
                syst = self.ftp.sendcmd("SYST")
                self._ftp_vv_io("SYST", syst)
            except Exception as e:
                syst = str(e).strip() or "SYST failed"
                self._ftp_vv_io("SYST", syst)
            try:
                if not self.results.anonymous and self.results.creds is not None:
                    for creds in self.results.creds:
                        self.ftp.login(creds.user, creds.passw)
                        break
                stat = self.ftp.sendcmd("STAT")
                self._ftp_vv_io("STAT", stat)
            except Exception as e:
                stat = str(e).strip() or "STAT failed"
                self._ftp_vv_io("STAT", stat)

        return InfoResult(banner, help_response, syst, stat)

    def _missing_login_line(self) -> str:
        """Why a test that needs a session cannot log in."""
        anon_failed = self.results.anonymous is False
        tried_user = check_if_brute(self.args)
        if anon_failed and tried_user:
            return "Anonymous login failed and the supplied login was rejected."
        if anon_failed:
            return "Anonymous login failed. Use -u and -p."
        if tried_user:
            return "Login failed. Check -u and -p."
        return "Use -u and -p, or -A if anonymous login is enabled."

    def _is_login_skip(self, text: str | None) -> bool:
        t = text or ""
        return t.startswith((
            "Anonymous login failed",
            "Login failed. Check -u and -p.",
            "Use -u and -p, or -A",
        ))

    def anonymous(self) -> bool:
        """Attempts anonymous authentication

        Returns:
            bool: result
        """
        try:
            user_reply = self.ftp.sendcmd("USER anonymous")
        except ftplib.Error as e:
            if self._ftp_text_is_unconfirmed(str(e)):
                raise
            self._ftp_vv_io("USER anonymous", str(e).strip())
            return False
        self._ftp_vv_io("USER anonymous", user_reply)
        if not str(user_reply).startswith("3"):
            if str(user_reply).startswith("2"):
                self.note_poc(VULNS.Anonymous.value, ("USER anonymous", str(user_reply).strip()))
                return True
            return False
        try:
            resp = self.ftp.sendcmd("PASS anonymous@")
        except ftplib.Error as e:
            if self._ftp_text_is_unconfirmed(str(e)):
                raise
            self._ftp_vv_io("PASS anonymous@", str(e).strip())
            return False
        self._ftp_vv_io("PASS anonymous@", resp)
        if str(resp or "").strip():
            self.note_poc(VULNS.Anonymous.value, ("USER anonymous", str(user_reply).strip()), ("PASS anonymous@", str(resp).strip()))
        return str(resp).startswith("2")

    def _access_mark(self, mark: str, text: str, *, indent: int) -> None:
        if self.use_json:
            return
        self._tprint(text, "NOTVULN" if mark == "O" else "WARNING", indent=indent)

    def _access_anon_finding(self, ok: bool, kind: str) -> str | None:
        """Anonymous read is a warning. Anonymous write or delete is an error."""
        if not ok or not getattr(self, "_access_account_anonymous", False):
            return None
        return "WARNING" if kind == "read" else "ERROR"

    def _access_fact_line(
        self, label: str, ok: bool, *, warn_on_yes: bool, indent: int, width: int = 8, kind: str = "write"
    ) -> None:
        value = "yes" if ok else "No"
        text = f"{label:<{width}} {value}"
        bullet = self._access_anon_finding(ok, kind)
        if bullet:
            self._tprint(text, bullet, indent=indent)
            return
        mark = "W" if warn_on_yes and ok else "O"
        self._access_mark(mark, text, indent=indent)

    def _access_path_fact(self, label: str, ok: bool, *, indent: int, kind: str = "write") -> None:
        """Result for the directory under test. yes is a finding, no is the safe result."""
        text = f"{label}: {'yes' if ok else 'no'}"
        bullet = self._access_anon_finding(ok, kind)
        if bullet:
            self._tprint(text, bullet, indent=indent)
            return
        self._access_mark("W" if ok else "O", text, indent=indent)

    def _access_who_line(self, creds: Creds) -> None:
        if self.use_json:
            return
        if creds.user.lower() == "anonymous":
            text = "Anonymous access (user: anonymous)"
        else:
            text = f"Authorized access (user: {creds.user})"
        self._tprint(text, "TITLE", indent=4)

    def _access_vv_recv(self, reply: str) -> None:
        text = str(reply).strip()
        if not text:
            return
        indent = int(getattr(self, "_modes_vv_indent", 0) or 4)
        first, *rest = [line for line in text.splitlines() if line.strip()]
        lock = getattr(self, "_enumpath_lock", None)
        if lock is None:
            self._user_enum_trace(f"Receive: {first}", None, indent=indent)
            for line in rest:
                self._user_enum_trace(line, None, indent=indent)
            return
        with lock:
            self._user_enum_trace(f"Receive: {first}", None, indent=indent)
            for line in rest:
                self._user_enum_trace(line, None, indent=indent)

    def _access_trace_session(self, ftp) -> None:
        """Print each real control command under the current section."""
        original_sendcmd = ftp.sendcmd
        original_putcmd = ftp.putcmd
        original_voidresp = ftp.voidresp
        pending = {"cmd": None}
        inside = {"send": 0}

        def sendcmd(cmd):
            inside["send"] += 1
            try:
                try:
                    resp = original_sendcmd(cmd)
                except ftplib.all_errors as exc:
                    self._ftp_vv_io(cmd, str(exc).strip() or type(exc).__name__)
                    raise
                self._ftp_vv_io(cmd, resp)
                return resp
            finally:
                inside["send"] -= 1
                pending["cmd"] = None

        def putcmd(line):
            if not inside["send"]:
                pending["cmd"] = line
            return original_putcmd(line)

        def voidresp():
            cmd = pending["cmd"]
            pending["cmd"] = None
            try:
                resp = original_voidresp()
            except ftplib.all_errors as exc:
                text = str(exc).strip() or type(exc).__name__
                if cmd:
                    self._ftp_vv_io(cmd, text)
                else:
                    self._access_vv_recv(text)
                raise
            if cmd:
                self._ftp_vv_io(cmd, resp)
            else:
                self._access_vv_recv(resp)
            return resp

        ftp._access_raw_sendcmd = original_sendcmd
        ftp._access_raw_putcmd = original_putcmd
        ftp._access_raw_voidresp = original_voidresp
        ftp.sendcmd = sendcmd
        ftp.putcmd = putcmd
        ftp.voidresp = voidresp

    def _access_try_read(self, ftp, name: str) -> tuple[bool, str]:
        try:
            sock = ftp.transfercmd("RETR " + name)
        except ftplib.all_errors as exc:
            return False, str(exc).strip()
        try:
            sock.settimeout(10)
            sock.recv(4096)
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
        try:
            reply = ftp.voidresp()
        except ftplib.all_errors as exc:
            return True, str(exc).strip()
        return True, str(reply or getattr(ftp, "lastresp", "") or "")

    def _access_try_write(self, ftp, name: str) -> tuple[bool, str]:
        try:
            reply = ftp.storbinary("STOR " + name, BytesIO(b"ptsrvtester\n"))
        except ftplib.all_errors as exc:
            return False, str(exc).strip()
        return True, str(reply or getattr(ftp, "lastresp", "") or "")

    def _access_try_delete(self, ftp, name: str) -> tuple[bool, str]:
        try:
            reply = ftp.delete(name)
        except ftplib.all_errors as exc:
            return False, str(exc).strip()
        return True, str(reply or "")

    def _access_try_mkd(self, ftp, name: str) -> tuple[bool, str]:
        try:
            reply = ftp.sendcmd("MKD " + name)
        except ftplib.all_errors as exc:
            return False, str(exc).strip()
        return True, str(reply or "")

    def _access_random_name(self) -> str:
        alphabet = ascii_lowercase + digits
        return "".join(random.choices(alphabet, k=9)) + ".txt"

    def _access_token(self, length: int = 6) -> str:
        return "".join(random.choices(ascii_lowercase + digits, k=length))

    def _access_norm_path(self, path: str) -> str:
        text = (path or "/").strip().replace("\\", "/") or "/"
        if not text.startswith("/"):
            text = "/" + text
        while "//" in text:
            text = text.replace("//", "/")
        if len(text) > 1:
            text = text.rstrip("/")
        return text or "/"

    def _access_child_path(self, parent: str, name: str) -> str:
        cleaned = name.strip().strip("/")
        if parent == "/":
            return "/" + cleaned
        return parent.rstrip("/") + "/" + cleaned

    def _access_place(self, directory: str, name: str | None) -> str | None:
        if not name:
            return None
        if directory in ("", "/"):
            return name
        return directory.rstrip("/") + "/" + name

    def _access_add_proof(
        self, probe: AccessDirProbe, form: str, pairs: list[tuple[str, str]]
    ) -> None:
        if not pairs or any(item[0] == form for item in probe.proofs):
            return
        extra = tuple((form, send, recv or "(no reply)") for send, recv in pairs if send)
        if extra:
            probe.proofs = probe.proofs + extra

    def _access_listing_names(self, lines: list[str]) -> tuple[list[str], list[str], list[tuple[str, bool]]]:
        files: list[str] = []
        dirs: list[str] = []
        shown: list[tuple[str, bool]] = []
        for line in lines:
            directory = _ftp_list_line_directory_rel_name(line)
            if directory and directory not in (".", "..") and "/" not in directory and "\\" not in directory:
                dirs.append(directory)
                shown.append((directory, True))
                continue
            filename = _ftp_list_line_file_name(line)
            if filename and "/" not in filename and "\\" not in filename:
                files.append(filename)
                shown.append((filename, False))
        return files, dirs, shown

    def _access_probe_dir(self, ftp, path: str, *, use_file: bool) -> AccessDirProbe:
        """List one directory, then test a file, a new file and MKD."""
        probe = AccessDirProbe(path=path, live_path=path)
        try:
            cwd_reply = str(ftp.cwd(path) or "")
        except ftplib.all_errors as exc:
            self._access_mark(
                "W", self._snip(str(exc).strip()) or "Could not enter the directory.", indent=12
            )
            return probe
        probe.entered = True
        lines: list[str] = []
        listing_ok = False
        list_reply = ""
        helper = AccessCheckHelper()
        try:
            list_reply = str(ftp.dir(helper.read_callback) or "")
            listing_ok = True
            lines = list(helper.lines_read or [])
        except ftplib.all_errors:
            listing_ok = False
        listing_text = f"Directory listing: {'yes' if listing_ok else 'no'}"
        listing_bullet = self._access_anon_finding(listing_ok, "read")
        if listing_bullet:
            self._tprint(listing_text, listing_bullet, indent=12)
        else:
            self._access_mark("O", listing_text, indent=12)
        files: list[str] = []
        dirs: list[str] = []
        shown: list[tuple[str, bool]] = []
        if listing_ok:
            files, dirs, shown = self._access_listing_names(lines)
            if not self.use_json:
                for name, is_directory in shown:
                    color = "TITLE" if is_directory else "TEXT"
                    print(" " * 16 + get_colored_text(name, color), flush=True)
            if not shown:
                for line in lines:
                    text = line.strip()
                    if text and not text.lower().startswith("total"):
                        self._tprint(text, "TEXT", indent=16)
        probe.listing_ok = listing_ok
        probe.lines = tuple(lines)
        probe.names = tuple(name for name, _is_directory in shown)
        probe.subdirs = tuple(dirs)

        named: str | None = None
        if listing_ok:
            named = files[0] if files else None
        elif use_file and (given := getattr(self.args, "access_file", None)):
            named = str(given).strip() or None

        named_read = named_rewrite = named_delete = None
        allow_delete = bool(getattr(self.args, "access_delete", False))
        if named:
            self._tprint(f"Filename for test: {named}", "INFO", indent=12)
            self._modes_vv_indent = 16
            named_read, reply = self._access_try_read(ftp, named)
            if named_read:
                self._access_add_proof(probe, "read", [("RETR " + named, reply)])
            self._access_fact_line("Read:", named_read, warn_on_yes=False, indent=16, kind="read")
            named_rewrite, reply = self._access_try_write(ftp, named)
            if named_rewrite:
                self._access_add_proof(probe, "write", [("STOR " + named, reply)])
            self._access_fact_line("Rewrite:", named_rewrite, warn_on_yes=True, indent=16, kind="write")
            if allow_delete:
                named_delete, reply = self._access_try_delete(ftp, named)
                if named_delete:
                    self._access_add_proof(probe, "delete", [("DELE " + named, reply)])
                self._access_fact_line("Delete:", named_delete, warn_on_yes=True, indent=16, kind="delete")

        random_name = self._access_random_name()
        self._tprint(f"Filename for test (random: {random_name})", "INFO", indent=12)
        self._modes_vv_indent = 16
        random_write, reply = self._access_try_write(ftp, random_name)
        if random_write:
            self._access_add_proof(probe, "write", [("STOR " + random_name, reply)])
        random_read, reply = self._access_try_read(ftp, random_name)
        if random_read:
            self._access_add_proof(probe, "read", [("RETR " + random_name, reply)])
        random_delete, reply = self._access_try_delete(ftp, random_name)
        if random_delete:
            self._access_add_proof(probe, "delete", [("DELE " + random_name, reply)])
        self._access_fact_line("Read:", random_read, warn_on_yes=False, indent=16, kind="read")
        self._access_fact_line("Rewrite:", random_write, warn_on_yes=True, indent=16, kind="write")
        self._access_fact_line("Delete:", random_delete, warn_on_yes=True, indent=16, kind="delete")

        dirname = "ptsrv" + self._access_token()
        self._tprint(f"Directory for test (random: {dirname})", "INFO", indent=12)
        self._modes_vv_indent = 16
        mkdir_ok, reply = self._access_try_mkd(ftp, dirname)
        if mkdir_ok:
            self._access_add_proof(probe, "write", [("MKD " + dirname, reply)])
        self._access_fact_line("Create directory:", mkdir_ok, warn_on_yes=True, indent=16, width=18, kind="write")
        renamed = False
        removed = False
        if mkdir_ok:
            new_name = "ptsrv" + self._access_token()
            try:
                rnfr = ftp.sendcmd("RNFR " + dirname)
                rnto = ftp.sendcmd("RNTO " + new_name)
            except ftplib.all_errors:
                renamed = False
                remove_name = dirname
            else:
                renamed = True
                remove_name = new_name
                self._access_add_proof(
                    probe,
                    "rename",
                    [("RNFR " + dirname, str(rnfr)), ("RNTO " + new_name, str(rnto))],
                )
            if remove_name not in ("", "/", ".", ".."):
                try:
                    ftp.rmd(remove_name)
                    removed = True
                except ftplib.all_errors as exc:
                    self._access_mark(
                        "W",
                        self._snip(str(exc).strip()) or "Could not remove the directory created by this test.",
                        indent=16,
                    )
        probe.rename = renamed
        self._access_fact_line("Rename directory:", renamed, warn_on_yes=True, indent=16, width=18, kind="write")
        self._access_fact_line("Delete directory:", removed, warn_on_yes=True, indent=16, width=18, kind="delete")

        self._modes_vv_indent = 12
        target_renamed, target_pairs = self._access_try_rename_target(ftp, path)
        if target_renamed:
            probe.rename = True
            self._access_add_proof(probe, "rename", target_pairs)
        self._access_path_fact(f"Rename directory ({path})", target_renamed, indent=12, kind="write")

        if listing_ok and not any(item[0] == "read" for item in probe.proofs):
            pairs: list[tuple[str, str]] = []
            if cwd_reply:
                pairs.append((f"CWD {path}", cwd_reply))
            if list_reply:
                pairs.append(("LIST", list_reply))
            self._access_add_proof(probe, "read", pairs)

        probe.read = bool(listing_ok or named_read or random_read)
        probe.write = bool(named_rewrite or random_write or mkdir_ok)
        probe.delete = bool(named_delete or random_delete)
        probe.mkdir = mkdir_ok
        probe.named_file = named
        probe.named_read = named_read
        probe.named_rewrite = named_rewrite
        probe.named_delete = named_delete
        probe.random_name = random_name
        probe.random_write = random_write
        probe.random_read = random_read
        probe.random_delete = random_delete
        if random_write:
            probe.write_path = self._access_place(path, random_name)
        elif named_rewrite:
            probe.write_path = self._access_place(path, named)
        elif mkdir_ok:
            probe.write_path = self._access_place(path, dirname)
        if named_read:
            probe.read_path = self._access_place(path, named)
        elif random_read:
            probe.read_path = self._access_place(path, random_name)
        if named_delete:
            probe.delete_path = self._access_place(path, named)
        elif random_delete:
            probe.delete_path = self._access_place(path, random_name)
        return probe

    def _access_rename_dest(self, path: str) -> str:
        """A different name in the same parent. Renaming onto the same name is not a test."""
        leaf = "ptsrv" + self._access_token()
        path = self._access_norm_path(path)
        if path == "/":
            return "/" + leaf
        parent, _, _name = path.rpartition("/")
        parent = parent or "/"
        if parent == "/":
            return "/" + leaf
        return parent.rstrip("/") + "/" + leaf

    def _access_try_rename_target(self, ftp, path: str) -> tuple[bool, list[tuple[str, str]]]:
        """Rename a directory that was already on the server to a different name.

        RNTO of the original name is accepted even when a real rename is refused.
        When the other name is accepted, rename the directory back.
        """
        path = self._access_norm_path(path)
        dest = self._access_rename_dest(path)
        rnfr_cmd = "RNFR " + path
        rnto_cmd = "RNTO " + dest
        try:
            reply = str(ftp.sendcmd(rnfr_cmd) or "")
        except ftplib.all_errors as exc:
            return False, [(rnfr_cmd, str(exc).strip())]
        if not reply.startswith("3"):
            return False, [(rnfr_cmd, reply)]
        try:
            done = str(ftp.sendcmd(rnto_cmd) or "")
        except ftplib.all_errors as exc:
            return False, [(rnfr_cmd, reply), (rnto_cmd, str(exc).strip())]
        if not str(done).startswith("2"):
            return False, [(rnfr_cmd, reply), (rnto_cmd, done)]
        back_fr = "RNFR " + dest
        back_to = "RNTO " + path
        try:
            back_reply = str(ftp.sendcmd(back_fr) or "")
            if not back_reply.startswith("3"):
                raise ftplib.error_perm(back_reply)
            back_done = str(ftp.sendcmd(back_to) or "")
            if not back_done.startswith("2"):
                raise ftplib.error_perm(back_done)
        except ftplib.all_errors as exc:
            self._tprint(
                f"Could not rename {dest} back to {path}: {self._snip(str(exc))}",
                "WARNING",
                indent=12,
            )
        return True, [(rnfr_cmd, reply), (rnto_cmd, done)]

    def _access_delete_dir(self, ftp, probe: AccessDirProbe) -> None:
        """Try to remove the directory under test. Only used with --delete."""
        path = probe.live_path or probe.path
        self._modes_vv_indent = 12
        if path == "/":
            parent = "/"
            name = "/"
        else:
            parent, _, name = path.rpartition("/")
            parent = parent or "/"
            name = name or path
        try:
            if path != "/":
                ftp.cwd(parent)
            reply = ftp.rmd(name)
        except ftplib.all_errors:
            self._access_path_fact(f"Delete directory ({path})", False, indent=12, kind="delete")
            return
        probe.rmdir = True
        probe.delete = True
        if not probe.delete_path:
            probe.delete_path = path
        self._access_add_proof(probe, "delete", [("RMD " + name, str(reply or ""))])
        self._access_path_fact(f"Delete directory ({path})", True, indent=12, kind="delete")

    def _access_walk(
        self, ftp, path: str, depth_left: int, *, use_file: bool, seen: set[str]
    ) -> list[AccessDirProbe]:
        path = self._access_norm_path(path)
        if path in seen:
            return []
        seen.add(path)
        self._tprint(f"Test of directory {path}", "INFO", indent=8)
        self._modes_vv_indent = 12
        try:
            probe = self._access_probe_dir(ftp, path, use_file=use_file)
        except ftplib.all_errors as exc:
            self._access_mark(
                "W", self._snip(str(exc).strip()) or "The directory test did not finish.", indent=12
            )
            return [AccessDirProbe(path=path, live_path=path)]
        if not probe.entered:
            return [probe]
        back = True
        children: list[AccessDirProbe] = []
        recursive = bool(getattr(self.args, "recursive", False))
        if back and recursive and depth_left > 0 and probe.listing_ok:
            for name in probe.subdirs:
                child = self._access_child_path(path, name)
                children.extend(
                    self._access_walk(ftp, child, depth_left - 1, use_file=False, seen=seen)
                )
        if getattr(self.args, "access_delete", False):
            try:
                self._access_delete_dir(ftp, probe)
            except ftplib.all_errors as exc:
                self._access_mark(
                    "W", self._snip(str(exc).strip()) or "Could not delete the directory.", indent=12
                )
        return [probe, *children]

    def _access_permissions_from(self, creds: Creds, probes: list[AccessDirProbe]) -> AccessPermissions:
        start = probes[0] if probes else None
        if start is None:
            return AccessPermissions(creds, directories=())
        return AccessPermissions(
            creds,
            list(start.lines) if start.listing_ok else None,
            start.write_path,
            start.read_path,
            start.delete_path,
            start.listing_ok,
            start.named_file,
            start.named_read,
            start.named_rewrite,
            start.named_delete,
            start.random_name,
            start.random_write,
            start.random_read,
            start.random_delete,
            directories=tuple(probes),
        )

    def _access_probe_account(self, creds: Creds) -> AccessPermissions:
        """Test --path, and with --recursive each nested directory down to --depth."""
        self._access_who_line(creds)
        self._modes_vv_indent = 8
        try:
            ftp = self.connect(trace=True)
        except OSError as exc:
            text = self._snip(str(exc)) or "Could not connect."
            self._access_mark("W", text, indent=8)
            return AccessPermissions(creds, login_error=text)
        self._access_trace_session(ftp)
        self._access_account_anonymous = creds.user.lower() == "anonymous"
        try:
            try:
                ftp.login(creds.user, creds.passw)
            except Exception as exc:
                text = self._snip(str(exc)) or "Login failed."
                self._access_mark("W", text, indent=8)
                return AccessPermissions(creds, login_error=text)
            raw_path = getattr(self.args, "access_path", "/") or "/"
            try:
                depth = int(getattr(self.args, "enum_depth", 1) or 1)
            except (TypeError, ValueError):
                depth = 1
            if depth < 1:
                depth = 1
            depth_left = depth if getattr(self.args, "recursive", False) else 0
            probes = self._access_walk(
                ftp, self._access_norm_path(raw_path), depth_left, use_file=True, seen=set()
            )
            return self._access_permissions_from(creds, probes)
        finally:
            self._access_account_anonymous = False
            ftp.sendcmd = getattr(ftp, "_access_raw_sendcmd", ftp.sendcmd)
            ftp.putcmd = getattr(ftp, "_access_raw_putcmd", ftp.putcmd)
            ftp.voidresp = getattr(ftp, "_access_raw_voidresp", ftp.voidresp)
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass

    def _access_poc(self, accounts: str | list[str], rows: list[tuple[str, list[str], tuple]]) -> str:
        """PoC with the account the check logged in as, then the proving exchanges."""
        if isinstance(accounts, str):
            accounts = [accounts]
        labels: list[str] = []
        for account in accounts:
            label = "Anonymous" if str(account).lower() == "anonymous" else str(account)
            if label not in labels:
                labels.append(label)
        who = "Tested with account: " + ", ".join(labels)
        body = format_access_poc(rows)
        if not body:
            return who
        return who + "\r\n\r\n" + body

    def _access_publish_vulns(self, perms: list[AccessPermissions]) -> None:
        """Write in a tested directory is PTV-SVC-FTP-WRITE. Login itself is not a finding."""
        self._access_anon_summary = ""
        self._access_write_summary = ""
        write_rows: list[tuple[str, list[str], tuple]] = []
        seen_write: set[str] = set()
        write_accounts: list[str] = []
        for perm in perms:
            if perm.login_error or not perm.directories:
                continue
            for probe in perm.directories:
                if not probe.write:
                    continue
                if perm.creds.user not in write_accounts:
                    write_accounts.append(perm.creds.user)
                if probe.path in seen_write:
                    continue
                seen_write.add(probe.path)
                proofs = tuple(item for item in probe.proofs if item[0] == "write")
                write_rows.append((probe.path, ["write"], proofs))
        if write_rows:
            self._access_write_summary = "\n".join(f"{path}: write" for path, _forms, _proofs in write_rows)
            text = self._access_poc(write_accounts, write_rows)
            if text:
                self._vuln_poc.setdefault(VULNS.FtpWrite.value, text)

    def access_check(self) -> AccessCheckResult:
        """Test list, read, write and delete in --path and, with --recursive, below it."""
        access_permissions: list[AccessPermissions] = []
        all_creds: list[Creds] = []
        if self.results.anonymous or getattr(self.args, "anonymous", False):
            all_creds.append(Creds("anonymous", ""))
        if self.results.creds is not None:
            all_creds.extend(self.results.creds)
        for creds in getattr(self, "_access_direct", ()) or ():
            if creds not in all_creds:
                all_creds.append(creds)
        if len(all_creds) == 0:
            self._dbg("Access check skipped: no valid credentials")
            return AccessCheckResult([self._missing_login_line()], None)

        if not self.use_json:
            self._access_streamed = True
        errors: list[str] = []
        try:
            for index, creds in enumerate(all_creds):
                if index and not self.use_json:
                    print()
                perm = self._access_probe_account(creds)
                access_permissions.append(perm)
                if perm.login_error:
                    errors.append(perm.login_error)
                    continue
            self._access_publish_vulns(access_permissions)
        finally:
            self._modes_vv_indent = None
        if not errors:
            return AccessCheckResult(None, access_permissions)
        return AccessCheckResult(errors, access_permissions)

    @staticmethod
    def _eicar_reply_suggests_missing(msg: str) -> bool:
        """Heuristic for SIZE/RETR/DELE failures that imply the uploaded object is absent."""
        lower = msg.lower()
        needles = (
            "not found",
            "no such file",
            "couldn't open",
            "could not open",
            "can't open",
            "cannot open",
            "failed to open",
            "does not exist",
            "unknown file",
            "file unavailable",
        )
        return any(n in lower for n in needles)

    @staticmethod
    def _eicar_size_unsupported(msg: str) -> bool:
        m = msg.lower()
        return (
            "502" in msg
            or "504" in msg
            or "command not implemented" in m
            or "not implemented" in m
            or "unsupported" in m and "size" in m
        )

    def _eicar_who(self, creds: Creds) -> None:
        if self.use_json:
            return
        if creds.user.lower() == "anonymous":
            text = "Anonymous access (user: anonymous)"
        else:
            text = f"Authorized access (user: {creds.user})"
        self._tprint(text, "TITLE", indent=4)
        self._modes_vv_indent = 8

    def _eicar_section(self, title: str) -> None:
        if self.use_json:
            return
        self._tprint(title, "INFO", indent=8)
        sys.stdout.flush()

    def _eicar_file_line(self, name: str, bullet: str) -> None:
        if self.use_json:
            return
        self._tprint(name, bullet, indent=12)
        self._eicar_streamed = True
        sys.stdout.flush()

    def _eicar_upload_bullet(self, row: FtpEicarRow) -> str:
        if not row.stor_ok:
            if self._ftp_text_is_unconfirmed(row.stor_error):
                return "WARNING"
            return "NOTVULN"
        return "VULN"

    def _eicar_delete_bullet(self, row: FtpEicarRow) -> str:
        if not row.stor_ok:
            if self._ftp_text_is_unconfirmed(row.stor_error):
                return "WARNING"
            return "NOTVULN"
        if row.vanished_after_stor_suspected:
            return "NOTVULN"
        if row.retr_ok and row.retr_payload_match:
            return "VULN"
        return "WARNING"

    def _eicar_verdict(self, row: FtpEicarRow, *, indent: int = 8) -> None:
        if self.use_json:
            return
        for bullet, text in self._eicar_lines(row):
            self._tprint(text.split(": ", 1)[-1], bullet, indent=indent)
        self._eicar_streamed = True

    @staticmethod
    def _eicar_reply_suggests_malware(msg: str | None) -> bool:
        low = (msg or "").lower()
        return any(word in low for word in ("virus", "malware", "infected", "quarantine", "trojan", "antivirus"))

    def _eicar_zip_bytes(self, inner_name: str, payload: bytes) -> bytes:
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(inner_name, payload)
        return buf.getvalue()

    def _eicar_payloads(self) -> list[tuple[str, bytes]]:
        """Official EICAR set: plain file, renamed file, zip, and zip of that zip."""
        raw = EICAR_STANDARD_TEST_FILE
        single = self._eicar_zip_bytes("eicar.com", raw)
        nested = self._eicar_zip_bytes("eicar.com.zip", single)
        return [
            ("eicar.com", raw),
            ("eicar.com.txt", raw),
            ("eicar.com.zip", single),
            ("eicar.com-2.zip", nested),
        ]

    def _eicar_session_login(self, ftp: ftplib.FTP, creds: Creds) -> None:
        user_cmd = f"USER {creds.user}"
        try:
            user_reply = ftp.sendcmd(user_cmd)
        except ftplib.Error as e:
            self._ftp_vv_io(user_cmd, str(e).strip())
            raise
        self._ftp_vv_io(user_cmd, user_reply)
        if str(user_reply).startswith("2"):
            if creds.user.lower() == "anonymous":
                self.note_poc(VULNS.Anonymous.value, (user_cmd, str(user_reply).strip()))
            return
        secret = creds.passw
        if creds.user.lower() == "anonymous" and secret in ("", "-"):
            secret = "anonymous@"
        pass_cmd = f"PASS {secret}"
        try:
            pass_reply = ftp.sendcmd(pass_cmd)
        except ftplib.Error as e:
            self._ftp_vv_io(pass_cmd, str(e).strip())
            raise
        self._ftp_vv_io(pass_cmd, pass_reply)
        if not str(pass_reply).startswith("2"):
            raise ftplib.error_perm(pass_reply)
        if creds.user.lower() == "anonymous":
            self.note_poc(
                VULNS.Anonymous.value,
                (user_cmd, str(user_reply).strip()),
                (pass_cmd, str(pass_reply).strip()),
            )

    def _eicar_file_present(self, ftp, name: str) -> tuple[bool | None, str]:
        """True only when SIZE, or NLST if SIZE is unsupported, can see the file."""
        cmd = "SIZE " + name
        try:
            reply = str(ftp.sendcmd(cmd)).strip()
        except ftplib.all_errors as exc:
            reply = str(exc).strip()
            self._ftp_vv_io(cmd, reply)
            code, _line = self._ftp_parse_reply_line(reply)
            if code in (500, 502, 504):
                return self._eicar_nlst_present(ftp, name)
            if code is not None and code >= 400:
                return False, reply
            return None, reply
        self._ftp_vv_io(cmd, reply)
        code, _line = self._ftp_parse_reply_line(reply)
        if code is not None and 200 <= code < 300:
            return True, reply
        if code is not None and code >= 400:
            return False, reply
        return None, reply

    def _eicar_nlst_present(self, ftp, name: str) -> tuple[bool | None, str]:
        cmd = "NLST " + name
        found: list[str] = []
        try:
            reply = str(ftp.retrlines(cmd, found.append) or "").strip()
        except ftplib.all_errors as exc:
            reply = str(exc).strip()
            self._ftp_vv_io(cmd, reply)
            code, _line = self._ftp_parse_reply_line(reply)
            if code is not None and code >= 400:
                return False, reply
            return None, reply
        self._ftp_vv_io(cmd, reply or "(no reply)")
        leaf = name.rsplit("/", 1)[-1]
        if any(line.strip().rsplit("/", 1)[-1] == leaf for line in found):
            return True, reply
        return False, reply

    def _eicar_stopped_row(
        self,
        creds: Creds,
        delay: float,
        remote: str,
        error: str | None,
        *,
        detected: bool = False,
    ) -> FtpEicarRow:
        return FtpEicarRow(
            creds,
            remote,
            False,
            error,
            delay,
            None,
            None,
            False,
            None,
            None,
            detected,
            detected,
            False,
            None,
            None,
        )

    def _eicar_delete_uploaded(self, ftp, name: str, *, force: bool = False) -> bool:
        if not force and not getattr(self.args, "access_delete", False):
            return False
        cmd = "DELE " + name
        try:
            reply = str(ftp.delete(name) or "").strip()
        except ftplib.all_errors as exc:
            self._ftp_vv_io(cmd, str(exc).strip())
            return False
        self._ftp_vv_io(cmd, reply or "(no reply)")
        return True

    def _eicar_write_probe(self, ftp) -> bool | None:
        """True when a small text file was stored, False when write is refused, None when unconfirmed."""
        name = "ptsrv" + self._access_token() + ".txt"
        cmd = "STOR " + name
        try:
            done = str(ftp.storbinary(cmd, BytesIO(b"write check\n")) or "").strip()
        except (ftplib.Error, OSError) as exc:
            text = str(exc).strip()
            self._ftp_vv_io(cmd, text)
            if self._ftp_text_is_unconfirmed(text) or not self._ftp_server_reply(text):
                return None
            return False
        self._ftp_vv_io(cmd, done or "(no reply)")
        if not done.startswith("2"):
            return False
        present, _reply = self._eicar_file_present(ftp, name)
        self._eicar_delete_uploaded(ftp, name, force=True)
        if present is True:
            return True
        if present is False:
            return False
        return None

    def _eicar_store_file(
        self,
        ftp,
        creds: Creds,
        delay: float,
        directory: str,
        filename: str,
        payload: bytes,
    ) -> FtpEicarRow:
        """Upload one EICAR file. The wait, the check and the delete happen after every file is stored."""
        used_path = filename if directory == "/" else directory.rstrip("/") + "/" + filename
        self._modes_vv_indent = 12
        stor_cmd = "STOR " + filename
        try:
            done = str(ftp.storbinary(stor_cmd, BytesIO(payload)) or "").strip()
        except (ftplib.Error, OSError) as e:
            stor_err = str(e).strip()
            self._ftp_vv_io(stor_cmd, stor_err)
            detected = self._eicar_reply_suggests_malware(stor_err)
            return self._eicar_stopped_row(creds, delay, used_path, stor_err, detected=detected)
        self._ftp_vv_io(stor_cmd, done or "(no reply)")
        if not done.startswith("2"):
            detected = self._eicar_reply_suggests_malware(done)
            return self._eicar_stopped_row(creds, delay, used_path, done or "was not confirmed", detected=detected)
        return FtpEicarRow(
            creds,
            used_path,
            True,
            None,
            delay,
            None,
            None,
            False,
            None,
            None,
            False,
            False,
            False,
            None,
            None,
        )

    def _eicar_verify_stored(self, ftp, row: FtpEicarRow, payload: bytes) -> FtpEicarRow:
        """After the shared wait, see whether this uploaded file is still the same bytes."""
        filename = (row.remote_path or "").rsplit("/", 1)[-1]
        delay = row.post_stor_delay_seconds
        self._modes_vv_indent = 12
        present, present_reply = self._eicar_file_present(ftp, filename)
        if present is not True:
            reply = present_reply or "was not confirmed"
            if present is False or self._eicar_reply_suggests_missing(reply) or self._eicar_reply_suggests_malware(reply):
                return FtpEicarRow(
                    row.creds,
                    row.remote_path,
                    True,
                    None,
                    delay,
                    None,
                    reply,
                    False,
                    None,
                    reply,
                    True,
                    True,
                    False,
                    None,
                    None,
                )
            return self._eicar_stopped_row(row.creds, delay, row.remote_path, reply)

        size_bytes: int | None = None
        size_err: str | None = None
        if str(present_reply).startswith("213"):
            try:
                size_bytes = int(str(present_reply)[3:].strip())
            except ValueError:
                size_err = str(present_reply)

        buf = BytesIO()
        retr_ok = False
        retr_match: bool | None = None
        retr_err: str | None = None
        try:
            retr_done = ftp.retrbinary("RETR " + filename, buf.write)
            retr_ok = True
            retr_match = buf.getvalue() == payload
            self._ftp_vv_io("RETR " + filename, retr_done or "")
        except ftplib.Error as e:
            retr_err = str(e)
            self._ftp_vv_io("RETR " + filename, retr_err)

        size_vanished = (
            bool(size_err)
            and not self._eicar_size_unsupported(size_err)
            and self._eicar_reply_suggests_missing(size_err)
        )
        retr_missing = retr_err is not None and self._eicar_reply_suggests_missing(retr_err)
        retr_unconfirmed = bool(retr_err) and (
            self._ftp_text_is_unconfirmed(retr_err) or not self._ftp_server_reply(retr_err)
        )
        size_wrong = (
            size_bytes is not None
            and size_bytes != len(payload)
            and (retr_ok or retr_missing)
            and not retr_unconfirmed
        )
        retr_bad = bool(retr_ok and retr_match is False)
        vanished = size_vanished or size_wrong or retr_missing or retr_bad

        on_access = vanished or self._eicar_reply_suggests_malware(retr_err)
        return FtpEicarRow(
            row.creds,
            row.remote_path,
            True,
            None,
            delay,
            size_bytes,
            size_err,
            retr_ok,
            retr_match,
            retr_err,
            vanished,
            on_access,
            False,
            None,
            None,
        )

    def _eicar_probe_one_account(self, creds: Creds, delay: float) -> list[FtpEicarRow]:
        """Upload the EICAR set into --path and verify each file can still be read."""
        ftp = self.connect(trace=True)

        def _close() -> None:
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass

        try:
            self._eicar_session_login(ftp, creds)
        except Exception as e:
            if not isinstance(e, ftplib.Error):
                self._ftp_vv_io(f"USER {creds.user}", str(e).strip())
            try:
                ftp.close()
            except Exception:
                pass
            row = self._eicar_stopped_row(creds, delay, "", str(e))
            self._eicar_verdict(row)
            return [row]

        directory = self._access_norm_path(getattr(self.args, "access_path", "/") or "/")
        cwd_cmd = "CWD " + directory
        try:
            cwd_reply = ftp.sendcmd(cwd_cmd)
        except ftplib.all_errors as e:
            cwd_reply = str(e).strip()
            self._ftp_vv_io(cwd_cmd, cwd_reply)
            _close()
            row = self._eicar_stopped_row(creds, delay, "", cwd_reply)
            self._eicar_verdict(row)
            return [row]
        self._ftp_vv_io(cwd_cmd, cwd_reply)

        writable = self._eicar_write_probe(ftp)
        if writable is not True:
            if not self.use_json:
                msg = "Upload was not confirmed" if writable is None else "Upload is not allowed"
                self._tprint(msg, "WARNING", indent=8)
            self._eicar_streamed = True
            _close()
            return []

        rows: list[FtpEicarRow] = []
        stored: list[tuple[FtpEicarRow, bytes]] = []
        ordered: list[FtpEicarRow] = []
        self._eicar_section("Uploaded")
        for filename, payload in self._eicar_payloads():
            row = self._eicar_store_file(ftp, creds, delay, directory, filename, payload)
            ordered.append(row)
            self._eicar_file_line(filename, self._eicar_upload_bullet(row))
            if not row.stor_ok:
                if row.stor_error and (
                    self._ftp_text_is_unconfirmed(row.stor_error) or not self._ftp_server_reply(row.stor_error)
                ):
                    break
                continue
            stored.append((row, payload))
        checked_by_path: dict[str, FtpEicarRow] = {}
        if stored:
            time.sleep(max(0.0, delay))
            for row, payload in stored:
                checked_by_path[row.remote_path] = self._eicar_verify_stored(ftp, row, payload)
        self._eicar_section("Deleted by antivirus")
        checked: list[FtpEicarRow] = []
        for row in ordered:
            shown = checked_by_path.get(row.remote_path, row)
            leaf = (shown.remote_path or "").rsplit("/", 1)[-1] or "EICAR"
            self._eicar_file_line(leaf, self._eicar_delete_bullet(shown))
            if row.stor_ok:
                checked.append(shown)
            else:
                rows.append(shown)
        if checked and getattr(self.args, "access_delete", False):
            removed: list[FtpEicarRow] = []
            for row in checked:
                name = (row.remote_path or "").rsplit("/", 1)[-1]
                delete_ok = bool(name) and self._eicar_delete_uploaded(ftp, name)
                removed.append(row._replace(
                    delete_ok=delete_ok,
                    delete_error=None if delete_ok else "delete failed",
                ))
            checked = removed
        rows.extend(checked)
        _close()
        return rows

    def test_eicar_antivirus_probe(self) -> FtpEicarAuditResult:
        """EICAR upload audit (PTL-SVC-FTP-ANTIVIRUS): delayed verify for on-access scanners."""
        delay = self._configured_delay(1.0)
        all_creds: list[Creds] = []
        if self.results.anonymous or (
            getattr(self.args, "anonymous", False) and self.results.anonymous is None
        ):
            all_creds.append(Creds("anonymous", ""))
        if self.results.creds is not None:
            all_creds.extend(self.results.creds)
        for creds in getattr(self, "_eicar_direct", ()) or ():
            if creds not in all_creds:
                all_creds.append(creds)
        if not all_creds:
            self._dbg("EICAR skipped: no logged-in account")
            detail = self._missing_login_line()
            return FtpEicarAuditResult(delay, tuple(), detail, False, False)
        rows_list: list[FtpEicarRow] = []
        try:
            for creds in all_creds:
                self._eicar_who(creds)
                rows_list.extend(self._eicar_probe_one_account(creds, delay))
        finally:
            self._modes_vv_indent = None
        rows = tuple(rows_list)
        risky = any(
            r.stor_ok and r.retr_payload_match is True and not r.vanished_after_stor_suspected
            for r in rows
        )
        blocked_all = bool(rows) and all(not r.stor_ok for r in rows)
        n_stor = sum(1 for r in rows if r.stor_ok)
        n_van = sum(1 for r in rows if r.vanished_after_stor_suspected)
        n_onacc = sum(1 for r in rows if r.on_access_scan_suspected)
        detail = (
            f"Files tested: {len(rows)}; STOR ok: {n_stor}; "
            f"vanished_after_stor_suspected: {n_van}; on_access_signals: {n_onacc}; "
            f"EICAR still retrievable unchanged after delay: {'yes' if risky else 'no'}."
        )
        return FtpEicarAuditResult(delay, rows, detail, risky, blocked_all)

    @staticmethod
    def _eicar_delay_label(seconds: float) -> str:
        value = float(seconds)
        if value.is_integer():
            return f"{int(value)}s"
        return f"{value:g}s"

    def _eicar_poc_text(self, ea: FtpEicarAuditResult) -> str:
        """Files that stayed after the wait. Names are not bold."""
        names: list[str] = []
        seen: set[str] = set()
        for row in ea.rows:
            if not (row.stor_ok and row.retr_payload_match is True and not row.vanished_after_stor_suspected):
                continue
            leaf = (row.remote_path or "").rsplit("/", 1)[-1]
            if not leaf or leaf in seen:
                continue
            seen.add(leaf)
            names.append(leaf)
        if not names:
            return ""
        waited = self._eicar_delay_label(ea.post_stor_delay_seconds)
        if len(names) == 1:
            head = "This file was uploaded to the server:"
            tail = f"The file was still on the server after {waited}."
        else:
            head = "These files were uploaded to the server:"
            tail = f"The files were still on the server after {waited}."
        return "\r\n".join([head, *[f"  {name}" for name in names], tail])

    def _ftp_stor_binary_timed(
        self,
        ftp: ftplib.FTP | ftplib.FTP_TLS | FTP_TLS_implicit,
        cmd: str,
        data: bytes,
    ) -> FtpStorTimingOutcome:
        """Mirror ftplib.storbinary but measure time from last payload byte sent to final voidresp() (typically 226)."""
        if not data:
            return FtpStorTimingOutcome(False, "empty payload", None, None, None, None, False)
        blocksize = 8192
        t_last_byte_sent: float | None = None
        t_start = time.perf_counter()
        try:
            ftp.voidcmd("TYPE I")
            with ftp.transfercmd(cmd) as conn:
                bio = BytesIO(data)
                while True:
                    buf = bio.read(blocksize)
                    if not buf:
                        break
                    conn.sendall(buf)
                    t_last_byte_sent = time.perf_counter()
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            reply = ftp.voidresp()
            t_done = time.perf_counter()
            code, line = self._ftp_parse_reply_line(reply)
            total = t_done - t_start
            delta = (t_done - t_last_byte_sent) if t_last_byte_sent is not None else total
            return FtpStorTimingOutcome(True, None, code, line, total, delta, False)
        except socket.timeout:
            t_done = time.perf_counter()
            total = t_done - t_start
            delta = (
                (t_done - t_last_byte_sent)
                if t_last_byte_sent is not None
                else None
            )
            try:
                ftp.abort()
            except Exception:
                pass
            return FtpStorTimingOutcome(
                False,
                "socket.timeout waiting for STOR / control completion",
                None,
                None,
                total,
                delta,
                True,
            )
        except (ftplib.error_reply, ftplib.error_temp, ftplib.error_perm) as e:
            t_done = time.perf_counter()
            total = t_done - t_start
            raw = e.args[0] if e.args else str(e)
            rs = raw if isinstance(raw, str) else str(raw)
            code, line = self._ftp_parse_reply_line(rs)
            delta = (
                (t_done - t_last_byte_sent)
                if t_last_byte_sent is not None
                else total
            )
            return FtpStorTimingOutcome(False, rs, code, line, total, delta, False)
        except OSError as e:
            t_done = time.perf_counter()
            total = t_done - t_start
            delta = (
                (t_done - t_last_byte_sent)
                if t_last_byte_sent is not None
                else total
            )
            return FtpStorTimingOutcome(False, str(e), None, None, total, delta, False)

    def _ftp_dos_policy_block_hit(self, code: int | None, text: str | None) -> bool:
        """550/451-style denials counted as protective (content/type policy or quota)."""
        if code is not None and code in FTP_DOS_POLICY_BLOCK_CODES:
            return True
        low = (text or "").lower()
        phrases = (
            "access denied",
            "permission denied",
            "not allowed",
            "prohibited",
        )
        # Avoid flagging benign "transfer complete" / "opening" replies
        if code is not None and 200 <= code < 300:
            return False
        if any(p in low for p in phrases):
            return True
        if ("virus" in low or "infected" in low) and code is not None and code >= 400:
            return True
        return False

    def _ftp_dos_confirm_stored(self, ftp, name: str) -> tuple[bool | None, str]:
        """True only when the server can see the file after STOR."""
        try:
            reply = str(ftp.sendcmd("SIZE " + name)).strip()
        except ftplib.all_errors as exc:
            reply = str(exc).strip()
            code, _line = self._ftp_parse_reply_line(reply)
            if code in (500, 502, 504):
                return self._ftp_dos_confirm_nlst(ftp, name)
            if code is not None and code >= 400:
                return False, reply
            return None, reply
        code, _line = self._ftp_parse_reply_line(reply)
        if code is not None and 200 <= code < 300:
            return True, reply
        if code is not None and code >= 400:
            return False, reply
        return None, reply

    def _ftp_dos_confirm_nlst(self, ftp, name: str) -> tuple[bool | None, str]:
        found: list[str] = []
        try:
            ftp.retrlines("NLST " + name, found.append)
        except ftplib.all_errors as exc:
            reply = str(exc).strip()
            code, _line = self._ftp_parse_reply_line(reply)
            if code is not None and code >= 400:
                return False, reply
            return None, reply
        leaf = name.rsplit("/", 1)[-1]
        if any(line.strip().rsplit("/", 1)[-1] == leaf for line in found):
            return True, "NLST " + name
        return False, "NLST " + name

    def _ftp_dos_probe_row(
        self,
        ftp: ftplib.FTP | ftplib.FTP_TLS | FTP_TLS_implicit,
        *,
        probe_label: str,
        remote_filename: str,
        display_name: str,
        payload: bytes,
    ) -> FtpDosProbeRow:
        if not self.use_json:
            title = self._ftp_dos_title(probe_label, display_name)
            if getattr(self, "_dos_section", None) != title:
                self._dos_section = title
                self._tprint(title, "INFO", indent=8)
                sys.stdout.flush()
            self._modes_vv_indent = 12
        o = self._ftp_stor_binary_timed(ftp, "STOR " + remote_filename, payload)
        confirmed: bool | None = None
        confirm_reply = ""
        stored = bool(o.ok and (o.reply_code is None or o.reply_code < 400))
        if stored:
            confirmed, confirm_reply = self._ftp_dos_confirm_stored(ftp, remote_filename)
            stored = confirmed is True
        if o.ok and confirmed is False:
            stor_line = confirm_reply.strip() or None
            stor_error = confirm_reply.strip() or None
            reply_code, _parsed = self._ftp_parse_reply_line(confirm_reply)
        elif o.ok and confirmed is None:
            stor_line = (o.reply_line or "").strip() or None
            stor_error = "was not confirmed"
            reply_code = o.reply_code
        else:
            stor_line = (o.reply_line or o.error or "").strip() or None
            stor_error = None if stored else (o.error or stor_line)
            reply_code = o.reply_code
        blocked = self._ftp_dos_policy_block_hit(reply_code, stor_line or stor_error)
        if stored:
            blocked = False

        noop_ok: bool | None = None
        noop_err: str | None = None
        noop_elapsed: float | None = None
        if stored:
            t_n0 = time.perf_counter()
            try:
                ftp.voidcmd("NOOP")
                noop_ok = True
            except Exception as e_noop:
                try:
                    _ = ftp.pwd()
                    noop_ok = True
                    noop_err = None
                except Exception as e_pwd:
                    noop_ok = False
                    noop_err = f"{e_noop}; PWD fallback: {e_pwd}"
            noop_elapsed = time.perf_counter() - t_n0

        delete_ok = False
        delete_err: str | None = None

        delta = o.delta_last_byte_to_226_seconds
        suspected = False
        if o.timed_out:
            suspected = True
        elif stored:
            if delta is not None and delta >= FTP_DOS_DELTA_WARN_SEC:
                suspected = True
            if noop_elapsed is not None and noop_elapsed >= FTP_DOS_NOOP_WARN_SEC:
                suspected = True
            if noop_ok is False:
                suspected = True

        row = FtpDosProbeRow(
            probe_label,
            display_name,
            len(payload),
            stored,
            stor_error,
            stor_line,
            reply_code,
            o.total_seconds,
            delta,
            noop_ok,
            noop_err,
            noop_elapsed,
            blocked and not stored,
            suspected,
            o.timed_out,
            delete_ok,
            delete_err,
        )
        self._ftp_dos_emit_probe(row)
        return row

    def _ftp_dos_title(self, label: str, filename: str) -> str:
        if "XML" in (label or ""):
            return "XML entity expansion"
        if "Overlap" in (label or ""):
            return "Large zip bomb"
        if "Decompression" in (label or "") or filename.endswith(".zip"):
            return "Zip bomb"
        return filename

    def _ftp_dos_section_title(self, r: FtpDosProbeRow) -> str:
        return self._ftp_dos_title(r.probe_label, r.remote_filename)

    def _ftp_dos_reply(self, r: FtpDosProbeRow) -> tuple[str, str]:
        """Indented server reply. Color only when the transfer stalled or was not confirmed."""
        if r.timed_out:
            return "VULN", "timed out"
        snippet = (r.stor_reply_snippet or "").strip()
        if r.blocked_by_policy:
            base = snippet or (str(r.reply_code) if r.reply_code is not None else "rejected")
            if not base.endswith("(rejected)"):
                base = f"{base} (rejected)"
            return "TEXT", base
        if not r.stor_ok:
            if (r.stor_error or "") == "was not confirmed" or self._ftp_text_is_unconfirmed(r.stor_error):
                return "WARNING", "was not confirmed"
            detail = self._snip(snippet or r.stor_error or "failed")
            if r.reply_code is not None and detail and not detail.startswith(str(r.reply_code)):
                detail = f"{r.reply_code} {detail}".strip()
            return "WARNING", detail
        base = snippet
        if not base:
            return "WARNING", "was not confirmed"
        extra: list[str] = []
        bullet = "TEXT"
        if r.background_processing_suspected:
            bullet = "WARNING"
            delay = r.delta_last_byte_to_226_seconds
            if delay is not None and delay >= FTP_DOS_DELTA_WARN_SEC:
                extra.append(f"reply {delay:.1f}s")
            if r.noop_ok is False:
                extra.append("control connection failed")
            elif (
                r.noop_elapsed_seconds is not None
                and r.noop_elapsed_seconds >= FTP_DOS_NOOP_WARN_SEC
            ):
                extra.append(f"NOOP {r.noop_elapsed_seconds:.1f}s")
        note = "accepted" if not extra else "accepted, " + ", ".join(extra)
        return bullet, f"{base} ({note})"

    def _zipxxe_accounts(self) -> list[Creds]:
        """Anonymous first, then -u/-p, when both were requested. Same order as ACCESS."""
        keys: set[tuple[str, str]] = set()
        found: list[Creds] = []

        def add(creds: Creds) -> None:
            key = (creds.user, creds.passw or "")
            if key in keys:
                return
            keys.add(key)
            found.append(creds)

        if self.results.anonymous or (
            getattr(self.args, "anonymous", False) and self.results.anonymous is None
        ):
            add(Creds("anonymous", ""))
        if self.results.creds:
            for creds in self.results.creds:
                add(creds)
        for creds in getattr(self, "_zipxxe_direct", ()) or ():
            add(creds)
        return found

    def _zipxxe_who(self, creds: Creds) -> None:
        if self.use_json:
            return
        if creds.user.lower() == "anonymous":
            text = "Anonymous access (user: anonymous)"
        else:
            text = f"Authorized access (user: {creds.user})"
        self._tprint(text, "TITLE", indent=4)
        self._dos_section = None

    def _ftp_dos_file_bullet(self, r: FtpDosProbeRow) -> str:
        """Same marks as EICAR: a stored payload is [✗], a refusal is [✓]."""
        if r.timed_out:
            return "VULN"
        if r.blocked_by_policy:
            return "NOTVULN"
        if not r.stor_ok or r.background_processing_suspected:
            return "WARNING"
        return "VULN"

    def _ftp_dos_show_file(self, r: FtpDosProbeRow) -> None:
        title = self._ftp_dos_section_title(r)
        if getattr(self, "_dos_section", None) != title:
            self._dos_section = title
            self._tprint(title, "INFO", indent=8)
        self._tprint(r.remote_filename, self._ftp_dos_file_bullet(r), indent=12)
        if r.delete_error:
            self._tprint("Cleanup failed", "WARNING", indent=12)
        sys.stdout.flush()

    def _ftp_dos_print_probe(self, r: FtpDosProbeRow, *, debug: bool) -> None:
        """Section title, then the file name with a status bullet."""
        if debug:
            if r.timed_out:
                recv = "timed out"
            else:
                recv = self._snip(r.stor_reply_snippet or r.stor_error or "(no reply)")
            self._dbg(f"STOR {r.remote_filename} → {recv}", indent=12)
            if r.stor_ok and not r.blocked_by_policy:
                if r.noop_ok is True:
                    self._dbg("NOOP → OK", indent=12)
                elif r.noop_ok is False:
                    self._dbg(f"NOOP → {self._snip(r.noop_error)}", indent=12)
            if r.stor_ok:
                if r.delete_ok:
                    self._dbg(f"DELE {r.remote_filename} → OK", indent=12)
                elif r.delete_error:
                    self._dbg(f"DELE {r.remote_filename} → {self._snip(r.delete_error)}", indent=12)
        self._ftp_dos_show_file(r)

    def _ftp_dos_print_verdict(self, r: FtpDosProbeRow) -> None:
        self._ftp_dos_show_file(r)

    def _ftp_dos_emit_probe(self, r: FtpDosProbeRow) -> None:
        if self.use_json:
            return
        self._ftp_dos_print_verdict(r)
        self._dos_probes_emitted = True

    def _configured_delay(self, default: float) -> float:
        """--delay. EICAR defaults to 1s, ZIPXXE to 30s, unless the user set a value."""
        raw = getattr(self.args, "eicar_post_stor_delay", None)
        if raw is None:
            return default
        try:
            return max(0.0, float(raw))
        except (TypeError, ValueError):
            return default

    def _zipxxe_write_probe(self, ftp) -> bool | None:
        """True when a small text file was stored, False when write is refused, None when unconfirmed."""
        name = "ptsrv" + self._access_token() + ".txt"
        try:
            done = str(ftp.storbinary("STOR " + name, BytesIO(b"write check\n")) or "").strip()
        except (ftplib.Error, OSError) as exc:
            text = str(exc).strip()
            if self._ftp_text_is_unconfirmed(text) or not self._ftp_server_reply(text):
                return None
            return False
        if not str(done).startswith("2"):
            return False
        present, _reply = self._ftp_dos_confirm_stored(ftp, name)
        try:
            ftp.delete(name)
        except ftplib.all_errors:
            pass
        if present is True:
            return True
        if present is False:
            return False
        return None

    def _zipxxe_delete_uploaded(self, ftp, rows: list[FtpDosProbeRow]) -> list[FtpDosProbeRow]:
        """With --delete, wait --delay and remove the stored files. Otherwise leave them."""
        if not getattr(self.args, "access_delete", False) or not any(r.stor_ok for r in rows):
            return rows
        try:
            time.sleep(self._configured_delay(30.0))
        except Exception:
            pass
        if not self.use_json:
            self._dos_section = "Deleted"
            self._modes_vv_indent = 12
            self._tprint("Deleted", "INFO", indent=8)
            sys.stdout.flush()
        updated: list[FtpDosProbeRow] = []
        for row in rows:
            if not row.stor_ok:
                updated.append(row)
                continue
            try:
                ftp.delete(row.remote_filename)
            except ftplib.all_errors as exc:
                err = str(exc).strip() or "delete failed"
                updated.append(row._replace(delete_ok=False, delete_error=err))
                bullet = "WARNING" if self._ftp_text_is_unconfirmed(err) else "VULN"
            else:
                updated.append(row._replace(delete_ok=True, delete_error=None))
                bullet = "VULN"
            if not self.use_json:
                self._tprint(row.remote_filename, bullet, indent=12)
                sys.stdout.flush()
        return updated

    def test_ftp_processing_resilience_probes(self) -> FtpDosAuditResult:
        """XML upload, plus a zip bomb only when its size switch is set."""
        self._dos_probes_emitted = False
        tmo = float(getattr(self.args, "ftp_dos_timeout", 30.0) or 30.0)
        small = bool(getattr(self.args, "ftp_dos_zip_small", False))
        medium = bool(getattr(self.args, "ftp_dos_zip_medium", False))
        large = bool(getattr(self.args, "ftp_dos_zip_large", False))
        modes = ["xml"]
        if small:
            modes.append("small")
        if medium:
            modes.append("medium")
        if large:
            modes.append("large")
        zip_mode = ",".join(modes)
        directory = self._access_norm_path(getattr(self.args, "access_path", "/") or "/")
        accounts = self._zipxxe_accounts()
        if not accounts:
            self._dbg("DOS skipped: no credentials")
            return FtpDosAuditResult(
                tmo,
                zip_mode,
                "",
                tuple(),
                self._missing_login_line(),
                False,
                False,
            )

        rows: list[FtpDosProbeRow] = []
        try:
            for index, creds in enumerate(accounts):
                if index and not self.use_json:
                    print()
                rows.extend(self._zipxxe_probe_one_account(creds, tmo, directory, small, medium, large))
        finally:
            self._modes_vv_indent = None
        probes_t = tuple(rows)
        all_blocked = bool(probes_t) and all(r.blocked_by_policy for r in probes_t)
        suspected = any(r.background_processing_suspected for r in probes_t)
        if all_blocked:
            suspected = False
        nb = sum(1 for r in probes_t if r.blocked_by_policy)
        nsus = sum(1 for r in probes_t if r.background_processing_suspected)
        ntimeout = sum(1 for r in probes_t if r.timed_out)
        detail = (
            f"{tmo}s cap per socket op; probes={zip_mode}; count={len(probes_t)}; "
            f"policy_blocked={nb}; post_processing_signals={nsus}; STOR_timeouts={ntimeout}."
        )
        creds_user = ", ".join(dict.fromkeys(c.user for c in accounts))
        return FtpDosAuditResult(tmo, zip_mode, creds_user, probes_t, detail, suspected, all_blocked)

    def _zipxxe_probe_one_account(
        self,
        creds: Creds,
        tmo: float,
        directory: str,
        small: bool,
        medium: bool,
        large: bool,
    ) -> list[FtpDosProbeRow]:
        """One login. A refused upload does not stop the next account."""
        live = not self.use_json
        if live:
            self._modes_vv_indent = 8

        def stop(msg: str) -> list[FtpDosProbeRow]:
            self._zipxxe_who(creds)
            if not self.use_json:
                self._tprint(msg, "WARNING")
            self._dos_probes_emitted = True
            return []

        try:
            ftp = self.connect(trace=live)
        except OSError as exc:
            return stop(self._snip(str(exc)) or "Could not connect.")
        if live:
            self._access_trace_session(ftp)
        try:
            try:
                ftp.login(creds.user, creds.passw)
            except Exception as exc:
                return stop(str(exc).strip() or "Login failed.")
            self._zipxxe_who(creds)
            if getattr(ftp, "sock", None) is not None:
                ftp.sock.settimeout(tmo)
            try:
                ftp.cwd(directory)
            except ftplib.all_errors as exc:
                msg = str(exc).strip() or "Could not enter the directory."
                if not self.use_json:
                    self._tprint(msg, "WARNING")
                self._dos_probes_emitted = True
                return []

            writable = self._zipxxe_write_probe(ftp)
            if writable is not True:
                msg = "Upload was not confirmed" if writable is None else "Upload is not allowed"
                if not self.use_json:
                    self._tprint(msg, "WARNING")
                self._dos_probes_emitted = True
                return []

            jobs: list[tuple[str, str, bytes]] = [
                ("billion_laughs.xml (XML DoS)", "billion_laughs.xml", BILLION_LAUGHS_XML.encode("utf-8")),
            ]
            if small:
                jobs.append(("zipbomb-small.zip (Zip bomb)", "zipbomb-small.zip", build_minimal_zip_bomb()))
            if medium:
                jobs.append(("zipbomb.zip (Decompression DoS)", "zipbomb.zip", build_full_zip_bomb()))
            if large:
                jobs.append(("zipbomb-overlap.zip (Overlap DoS)", "zipbomb-overlap.zip", build_huge_zip_bomb()))

            rows: list[FtpDosProbeRow] = []
            for label, name, payload in jobs:
                shown = name if directory == "/" else directory.rstrip("/") + "/" + name
                rows.append(
                    self._ftp_dos_probe_row(
                        ftp,
                        probe_label=label,
                        remote_filename=name,
                        display_name=shown,
                        payload=payload,
                    )
                )
            return self._zipxxe_delete_uploaded(ftp, rows)
        finally:
            ftp.sendcmd = getattr(ftp, "_access_raw_sendcmd", ftp.sendcmd)
            ftp.putcmd = getattr(ftp, "_access_raw_putcmd", ftp.putcmd)
            ftp.voidresp = getattr(ftp, "_access_raw_voidresp", ftp.voidresp)
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass

    def _on_brute_success(self, cred: Creds) -> None:
        """Callback for real-time streaming of found credentials (thread-safe).
        Streams login success immediately; permissions come from access_check() in output()."""
        with self._output_lock:
            self._ptprint_raw(
                f"user: {cred.user}, password: {shown_password(cred.passw)}",
                bullet_type="TEXT",
                condition=not self.use_json,
                indent=4,
            )

    def _enum_expect_pwd(self, base: str, path: str) -> str:
        raw = path.replace("\\", "/")
        if raw.startswith("/"):
            return self._chroot_norm_pwd(raw)
        return self._chroot_norm_pwd(posixpath.join(self._chroot_norm_pwd(base), raw))

    def _enum_show(self, lines: list[str], row: PathEnumResult | None) -> None:
        """Summary of one probe. Skipped on ``-vv``: the session trace already printed it."""
        if self.use_json:
            return
        if getattr(self.args, "debug", False) and getattr(self, "_fileenum_trace_only", False):
            return
        progress = getattr(self, "_enum_progress", None)
        output = getattr(getattr(self, "_enum_tls", None), "output", None)
        if progress is not None and output is not None and progress.enabled:
            if getattr(self.args, "debug", False):
                for line in lines:
                    rendered = out_if(line, "ADDITIONS", True, colortext=True, indent=0)
                    if rendered:
                        output.add_string_to_output(rendered.rstrip("\n"))
            return
        lock = getattr(self, "_enumpath_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._enumpath_lock = lock
        with lock:
            for line in lines:
                self._dbg(line)

    @staticmethod
    def _enumpath_text(row: PathEnumResult) -> str:
        if row.login_directory:
            if row.writable and row.deletable:
                return f"{row.path} allows write and delete"
            if row.writable:
                return f"{row.path} allows write"
        if row.is_directory:
            if row.writable and row.deletable:
                return f"{row.path} is reachable (write and delete allowed)"
            if row.writable:
                return f"{row.path} is reachable (write allowed)"
            return f"{row.path} is reachable"
        bits: list[str] = []
        if row.size is not None:
            bits.append(f"{row.size} B")
        if row.mtime:
            bits.append(f"mtime {row.mtime}")
        if row.readable:
            bits.append("readable")
        if not bits:
            return f"{row.path} exists"
        return f"{row.path} ({', '.join(bits)})"

    def _enum_claim_dir(self, pwd: str) -> bool:
        """True the first time this directory is used for the write/delete probe."""
        key = self._chroot_norm_pwd(pwd)
        seen = getattr(self, "_enum_write_seen", None)
        if seen is None:
            seen = set()
            self._enum_write_seen = seen
        lock = getattr(self, "_enumpath_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._enumpath_lock = lock
        with lock:
            if key in seen:
                return False
            seen.add(key)
            return True

    def _enum_mark_seen(self, pwd: str) -> bool:
        """True the first time this directory is entered."""
        key = self._chroot_norm_pwd(pwd)
        with self._enumpath_lock:
            seen = self._enum_visited
            if key in seen:
                return False
            seen.add(key)
            return True

    def _enum_file_path(self, directory: str, name: str) -> str:
        base = self._chroot_norm_pwd(directory)
        leaf = name.replace("\\", "/").lstrip("/")
        if base == "/":
            return f"/{leaf}"
        return f"{base.rstrip('/')}/{leaf}"

    def _enum_try_file(self, ftp: ftplib.FTP, directory: str, name: str) -> PathEnumResult | None:
        """SIZE only after CWD 550. A CWD that does not fail that way is not a file."""
        notes: list[str] = []
        parent = self._chroot_norm_pwd(directory)
        try:
            cwd_reply = str(ftp.cwd(name) or "")
            try:
                pwd_after = ftp.pwd()
            except (ftplib.Error, AttributeError):
                pwd_after = ""
        except ftplib.error_perm as exc:
            err = str(exc)
            notes.append(f"CWD {name!r} → {self._snip(err)}")
            if "550" not in err:
                self._enum_show(notes, None)
                return None
        except ftplib.Error as exc:
            notes.append(f"CWD {name!r} → {self._snip(str(exc))}")
            self._enum_show(notes, None)
            return None
        else:
            expect = self._enum_expect_pwd(parent, name)
            shown = pwd_after or "unknown"
            if not (pwd_after and self._chroot_norm_pwd(pwd_after) == expect):
                notes.append(f"CWD {name!r} → pwd={shown} (not {expect})")
                self._enum_show(notes, None)
                back: list[str] = []
                self._enum_leave(ftp, parent, back)
                self._enum_show(back, None)
                return None
            if not self._enum_mark_seen(pwd_after):
                notes.append(f"CWD {name!r} → pwd={pwd_after} (already visited)")
                self._enum_show(notes, None)
                back = []
                self._enum_leave(ftp, parent, back)
                self._enum_show(back, None)
                return None
            notes.append(f"CWD {name!r} → directory pwd={pwd_after}")
            row = self._fileenum_directory_row(
                ftp,
                pwd_after,
                notes,
                proof=((self._fileenum_cmd("CWD", name), cwd_reply or "(no reply)"),),
            )
            self._enum_show(notes, None)
            return row
        try:
            size_reply = str(ftp.sendcmd(f"SIZE {name}") or "")
        except ftplib.Error as exc:
            notes.append(f"SIZE {name!r} → {self._snip(str(exc))}")
            self._enum_show(notes, None)
            return None
        if not size_reply.startswith("213"):
            notes.append(f"SIZE {name!r} → {self._snip(size_reply)}")
            self._enum_show(notes, None)
            return None
        try:
            size = int(size_reply.split()[-1])
        except (TypeError, ValueError):
            size = None
        notes.append(f"SIZE {name!r} → {size} B")
        mtime = None
        try:
            reply = ftp.sendcmd(f"MDTM {name}")
            notes.append(f"MDTM {name!r} → {self._snip(reply)}")
            parts = reply.split()
            if len(parts) > 1 and parts[0].startswith("213"):
                mtime = parts[1]
        except ftplib.Error as exc:
            notes.append(f"MDTM {name!r} → {self._snip(str(exc))}")
        readable = self._enum_readable(ftp, name, notes)
        row = PathEnumResult(
            path=self._enum_file_path(directory, name),
            exists=True,
            is_directory=False,
            size=size,
            mtime=mtime,
            readable=readable,
            proof=(
                (self._fileenum_cmd("CWD", name), err.strip() or "(no reply)"),
                (self._fileenum_cmd("SIZE", name), size_reply),
            ),
        )
        self._enum_show(notes, row)
        return row

    def _enum_leave(self, ftp: ftplib.FTP, parent: str, notes: list[str]) -> None:
        """Return to the parent directory. CDUP first, then the absolute path."""
        parent_n = self._chroot_norm_pwd(parent)
        try:
            now = self._chroot_norm_pwd(ftp.pwd())
        except (ftplib.Error, AttributeError):
            now = ""
        if now == parent_n:
            return
        try:
            ftp.sendcmd("CDUP")
            after = ftp.pwd()
            notes.append(f"CDUP → pwd={after}")
            if self._chroot_norm_pwd(after) == parent_n:
                return
        except Exception as exc:
            notes.append(f"CDUP → {self._snip(str(exc))}")
        try:
            ftp.cwd(parent)
            after = ftp.pwd()
            notes.append(f"CWD {parent!r} → pwd={after}")
        except Exception as exc:
            notes.append(f"CWD {parent!r} → {self._snip(str(exc))}")

    def _enum_login_directory(self, creds: Creds) -> list[PathEnumResult]:
        """Write/delete once in the start directory."""
        ftp = self.connect(trace=True)
        self._access_trace_session(ftp)
        notes: list[str] = []
        rows: list[PathEnumResult] = []
        try:
            ftp.login(creds.user, creds.passw)
            self._fileenum_binary(ftp)
            start = self._fileenum_start_path()
            try:
                ftp.cwd(start)
            except ftplib.Error as exc:
                notes.append(f"CWD {start!r} → {self._snip(str(exc))}")
            try:
                pwd = ftp.pwd()
            except (ftplib.Error, AttributeError):
                pwd = start
            self._enum_mark_seen(pwd)
            if self._enum_claim_dir(pwd):
                probe = ".ptsrvtester_probe_" + secrets.token_hex(4)
                writable, deletable, cleanup_failed = self._enum_write_delete(ftp, probe, notes)
                if writable:
                    row = PathEnumResult(
                        path=self._chroot_norm_pwd(pwd),
                        exists=True,
                        is_directory=True,
                        size=None,
                        writable=writable,
                        deletable=deletable,
                        cleanup_failed=cleanup_failed,
                        login_directory=True,
                    )
                    self._enum_show(notes, row)
                    rows.append(row)
                    notes = []
                else:
                    self._enum_show(notes, None)
                    notes = []
            return rows
        except Exception as exc:
            notes.append(f"Login directory → {self._snip(str(exc))}")
            self._enum_show(notes, None)
            return rows
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _enum_write_delete(
        self, ftp: ftplib.FTP, stor_path: str, notes: list[str]
    ) -> tuple[bool, bool, bool]:
        """Prove write and delete with our own file. Returns writable, deletable, cleanup_failed."""
        try:
            conn = ftp.transfercmd(f"STOR {stor_path}")
            try:
                conn.sendall(b"ptsrvtester\n")
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            ftp.voidresp()
        except Exception as exc:
            notes.append(f"STOR {stor_path!r} → {self._snip(str(exc))}")
            return False, False, False
        notes.append(f"STOR {stor_path!r} → OK")
        try:
            ftp.delete(stor_path)
        except Exception as exc:
            notes.append(f"DELE {stor_path!r} → {self._snip(str(exc))}")
            return True, False, True
        notes.append(f"DELE {stor_path!r} → OK")
        return True, True, False

    def _enum_readable(self, ftp: ftplib.FTP, path: str, notes: list[str]) -> bool:
        """RETR a short prefix and discard it. The file body is not logged."""
        try:
            sock = ftp.transfercmd(f"RETR {path}")
        except Exception as exc:
            notes.append(f"RETR {path!r} → {self._snip(str(exc))}")
            return False
        got = b""
        try:
            sock.settimeout(8)
            try:
                got = sock.recv(2048) or b""
            except Exception:
                pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
        try:
            ftp.voidresp()
            notes.append(f"RETR {path!r} → OK")
            return True
        except Exception as exc:
            if got:
                notes.append(f"RETR {path!r} → OK")
                return True
            notes.append(f"RETR {path!r} → {self._snip(str(exc))}")
            return False

    def _fileenum_accounts(self) -> list[Creds]:
        """Anonymous and -u/-p both run when both were requested, same as ACCESS."""
        keys: set[tuple[str, str]] = set()
        found: list[Creds] = []

        def add(creds: Creds) -> None:
            key = (creds.user, creds.passw or "")
            if key in keys:
                return
            keys.add(key)
            found.append(creds)

        if self.results.anonymous or getattr(self.args, "anonymous", False):
            add(Creds("anonymous", ""))
        if self.results.creds:
            for creds in self.results.creds:
                add(creds)
        for creds in getattr(self, "_fileenum_direct", ()) or ():
            add(creds)
        return found

    def _fileenum_login_secret(self, creds: Creds) -> tuple[str, str]:
        secret = creds.passw or ""
        if creds.user.lower() == "anonymous" and secret in ("", "-"):
            secret = "anonymous@"
        return creds.user, secret

    def _fileenum_binary(self, ftp: ftplib.FTP) -> None:
        """SIZE is refused in ASCII mode. One TYPE I per connection is enough."""
        if getattr(ftp, "_fileenum_type_i", False):
            return
        try:
            ftp.voidcmd("TYPE I")
        except Exception:
            return
        ftp._fileenum_type_i = True

    @staticmethod
    def _fileenum_cmd(verb: str, name: str) -> str:
        """PoC command. The name is marked, the server still receives it plain."""
        return f"{verb} **{name}**"

    def _fileenum_count_payload(self) -> None:
        with self._enumpath_lock:
            self._fileenum_payloads = int(getattr(self, "_fileenum_payloads", 0) or 0) + 1

    def _fileenum_account_line(self, users: list[str] | None = None) -> str:
        """Same account line ACCESS puts in the PoC. Anonymous is written as Anonymous."""
        if users is None:
            users = list(getattr(self, "_fileenum_ran_users", None) or [])
            if not users:
                users = [creds.user for creds in self._fileenum_accounts()]
        labels: list[str] = []
        for user in users:
            label = "Anonymous" if str(user).lower() == "anonymous" else str(user)
            if label and label not in labels:
                labels.append(label)
        if not labels:
            return ""
        return "Tested with account: " + ", ".join(labels)

    def _fileenum_poc(self, pairs: list[tuple[str, str]]) -> str:
        """PoC with the account that found the paths, then the proving exchanges."""
        users = list(getattr(self, "_fileenum_hit_users", None) or [])
        who = self._fileenum_account_line(users or None)
        body = format_fileenum_exchange(pairs)
        if not who:
            return body
        if not body:
            return who
        return who + "\r\n\r\n" + body

    def _fileenum_write_log(self, found: list[PathEnumResult], *, words: int) -> None:
        """JSON log: account, wordlist, recursion, extensions, then payload count and hits."""
        ctx = getattr(self, "_ctx", None)
        log = getattr(ctx, "log", None) if ctx is not None else None
        if not callable(log):
            return
        wordlist = getattr(self.args, "wordlist", None) or ""
        recursive = bool(getattr(self.args, "recursive", False) or getattr(self.args, "file_tree", False))
        extensions = self._fileenum_extensions()
        if not extensions:
            ext_text = "none"
        else:
            ext_text = ", ".join(ext if ext else "(empty)" for ext in extensions)
        paths: list[str] = []
        seen: set[str] = set()
        pairs: list[tuple[str, str]] = []
        for row in found:
            if not row.exists or row.path in seen:
                continue
            seen.add(row.path)
            paths.append(row.path)
            for send, recv in getattr(row, "proof", ()) or ():
                if send:
                    plain = str(send).replace("**", "")
                    reply = str(recv if recv not in (None, "") else "(no reply)").replace("**", "")
                    pairs.append((plain, reply))
        lines = []
        who = self._fileenum_account_line()
        if who:
            lines.append(who)
        lines.extend([
            f"Wordlist: {wordlist}",
            f"Words: {words}",
            f"Recursive: {'yes' if recursive else 'no'}",
            f"Extensions: {ext_text}",
            f"Payloads sent: {int(getattr(self, '_fileenum_payloads', 0) or 0)}",
        ])
        if pairs:
            lines.append("Communication:")
            lines.append(format_fileenum_exchange(pairs, indent="    "))
        lines.append("Found:")
        lines.extend(f"    {path}" for path in paths)
        for line in lines:
            log(line)

    def _fileenum_start_path(self) -> str:
        return self._access_norm_path(getattr(self.args, "access_path", "/") or "/")

    def _fileenum_directory_row(
        self,
        ftp: ftplib.FTP,
        pwd_after: str,
        notes: list[str],
        proof: tuple[tuple[str, str], ...] = (),
    ) -> PathEnumResult:
        writable = deletable = cleanup_failed = False
        if self._enum_claim_dir(pwd_after):
            probe = ".ptsrvtester_probe_" + secrets.token_hex(4)
            writable, deletable, cleanup_failed = self._enum_write_delete(ftp, probe, notes)
        return PathEnumResult(
            path=self._chroot_norm_pwd(pwd_after),
            exists=True,
            is_directory=True,
            size=None,
            writable=writable,
            deletable=deletable,
            cleanup_failed=cleanup_failed,
            proof=proof,
        )

    def _fileenum_leaf(self, path: str) -> str:
        text = self._chroot_norm_pwd(path)
        if text == "/":
            return "/"
        return text.rstrip("/").rsplit("/", 1)[-1]

    def _fileenum_sort(self, rows: list[PathEnumResult]) -> list[PathEnumResult]:
        order = {name: index for index, name in enumerate(getattr(self, "_fileenum_names", []) or [])}
        extensions = getattr(self, "_fileenum_exts", None) or []

        def stem_of(leaf: str) -> str:
            for ext in extensions:
                if ext and leaf.endswith(ext):
                    return leaf[: -len(ext)]
            return leaf

        def key(row: PathEnumResult) -> tuple[int, str]:
            leaf = self._fileenum_leaf(row.path)
            return (order.get(stem_of(leaf), len(order)), leaf)

        return sorted(rows, key=key)

    def _fileenum_attempt_count(self) -> int:
        """Attempts in one directory: each word, and each of its extensions."""
        names = getattr(self, "_fileenum_names", None) or []
        extensions = getattr(self, "_fileenum_exts", None)
        per_name = 1 if not extensions else len(extensions)
        return len(names) * per_name

    def _fileenum_heading(self, path: str) -> None:
        if self.use_json:
            return
        shown = self._chroot_norm_pwd(path)
        text = f"File enumeration in {shown} directory"
        debug = bool(getattr(self.args, "debug", False))
        progress = getattr(self, "_enum_progress", None)
        indent = 4
        if progress is not None and progress.enabled and progress._active:
            line = out_if(text, "INFO", True, colortext=True, indent=indent)
            if line:
                progress.emit_line(line.rstrip("\n"))
        else:
            self.out(text, "INFO", colortext=True, indent=indent)
            sys.stdout.flush()
        if debug:
            self._modes_vv_indent = indent + 4

    def _fileenum_print_name(self, row: PathEnumResult, indent: int) -> None:
        if self.use_json:
            return
        if row.is_directory and row.writable:
            color = "VULN"
        elif row.is_directory:
            color = "TITLE"
        else:
            color = "TEXT"
        shown = getattr(self, "_fileenum_shown", None)
        if shown is not None:
            with self._enumpath_lock:
                if row.path in shown:
                    return
                shown.add(row.path)
        if getattr(self.args, "debug", False):
            vv = getattr(self, "_modes_vv_indent", None)
            if vv:
                indent = int(vv)
        line = " " * indent + get_colored_text(self._fileenum_leaf(row.path), color)
        progress = getattr(self, "_enum_progress", None)
        if progress is not None and progress.enabled:
            progress.emit_line(line)
        else:
            print(line, flush=True)
        if row.cleanup_failed:
            self._tprint("Cleanup failed", "WARNING", indent=indent)
        self._enumpath_streamed = True

    def _path_enum_worker(self, chunk: list[str], creds: Creds, depth: int) -> list[PathEnumResult]:
        """One connection. Names from the start directory, then CDUP back."""
        results: list[PathEnumResult] = []
        ftp = self.connect(trace=False)
        try:
            user, secret = self._fileenum_login_secret(creds)
            ftp.login(user, secret)
            self._fileenum_binary(ftp)
            here = getattr(self, "_fileenum_here", None) or self._fileenum_start_path()
            try:
                ftp.cwd(here)
            except ftplib.Error:
                pass
            try:
                here = self._chroot_norm_pwd(ftp.pwd())
            except (ftplib.Error, AttributeError):
                here = self._fileenum_start_path()
            self._access_trace_session(ftp)
            self._fileenum_scan(ftp, here, chunk, depth, results, descend=False)
        finally:
            try:
                ftp.close()
            except Exception:
                pass
        return results

    def _fileenum_extensions(self) -> list[str] | None:
        """Suffixes from -e. None means each wordlist line is tried as written."""
        raw = getattr(self.args, "file_extensions", None) or []
        parts: list[str] = []
        for item in raw:
            parts.extend(re.split(r"[\s,]+", str(item)))
        if not any(part.strip() for part in parts) and not any(part == "" for part in parts):
            return None
        out: list[str] = []
        seen: set[str] = set()
        for part in parts:
            text = part.strip().strip('"').strip("'")
            if text == "":
                ext = ""
            elif text.startswith("."):
                ext = text
            else:
                ext = "." + text
            if ext not in seen:
                seen.add(ext)
                out.append(ext)
        return out or None

    @staticmethod
    def _fileenum_variants(stem: str, extensions: list[str] | None) -> list[tuple[str, bool]]:
        name = stem.replace("\\", "/").strip().strip("/")
        if not name or name in (".", ".."):
            return []
        if extensions is None:
            return [(name, False)]
        variants: list[tuple[str, bool]] = []
        for ext in extensions:
            if ext == "":
                variants.append((name, True))
            else:
                variants.append((name + ext, False))
        return variants

    def _fileenum_label(self, name: str) -> str:
        if len(name) > 24:
            return name[:21] + "..."
        return name

    def _fileenum_flush(self, name: str) -> None:
        progress = getattr(self, "_enum_progress", None)
        output = getattr(getattr(self, "_enum_tls", None), "output", None)
        if progress is None or output is None:
            return
        progress.flush(output, repaint=False)
        progress.advance(self._fileenum_label(name))

    def _fileenum_enter(self, ftp: ftplib.FTP, here: str, name: str) -> PathEnumResult | None:
        """CWD into one directory name. Stay there only when it is a new directory."""
        notes: list[str] = []
        here_n = self._chroot_norm_pwd(here)
        try:
            cwd_reply = str(ftp.cwd(name) or "")
            try:
                pwd_after = ftp.pwd()
            except (ftplib.Error, AttributeError):
                pwd_after = ""
        except ftplib.error_perm as exc:
            notes.append(f"CWD {name!r} → {self._snip(str(exc))}")
            self._enum_show(notes, None)
            return None
        except ftplib.Error as exc:
            notes.append(f"CWD {name!r} → {self._snip(str(exc))}")
            self._enum_show(notes, None)
            return None
        expect = self._enum_expect_pwd(here_n, name)
        landed = bool(pwd_after) and self._chroot_norm_pwd(pwd_after) == expect
        if not landed or not self._enum_mark_seen(pwd_after or expect):
            shown = pwd_after or "unknown"
            if not landed:
                notes.append(f"CWD {name!r} → pwd={shown} (not {expect})")
            else:
                notes.append(f"CWD {name!r} → pwd={pwd_after} (already visited)")
            self._enum_show(notes, None)
            back: list[str] = []
            self._enum_leave(ftp, here_n, back)
            self._enum_show(back, None)
            return None
        notes.append(f"CWD {name!r} → directory pwd={pwd_after}")
        writable = deletable = cleanup_failed = False
        if self._enum_claim_dir(pwd_after):
            probe = ".ptsrvtester_probe_" + secrets.token_hex(4)
            writable, deletable, cleanup_failed = self._enum_write_delete(ftp, probe, notes)
        row = PathEnumResult(
            path=self._chroot_norm_pwd(pwd_after),
            exists=True,
            is_directory=True,
            size=None,
            writable=writable,
            deletable=deletable,
            cleanup_failed=cleanup_failed,
            proof=((self._fileenum_cmd("CWD", name), cwd_reply or "(no reply)"),),
        )
        self._enum_show(notes, row)
        return row

    def _fileenum_scan(
        self,
        ftp: ftplib.FTP,
        here: str,
        names: list[str],
        depth_left: int,
        out: list[PathEnumResult],
        descend: bool = False,
    ) -> None:
        """Try wordlist names here. descend enters each directory before the next name."""
        extensions = getattr(self, "_fileenum_exts", None)
        per_name = 1 if not extensions else len(extensions)
        recurse = bool(getattr(self, "_fileenum_recurse", False))
        all_names = getattr(self, "_fileenum_names", None) or names
        here_n = self._chroot_norm_pwd(here)

        def keep(row: PathEnumResult) -> None:
            out.append(row)
            progress = getattr(self, "_enum_progress", None)
            nested = descend and row.is_directory and recurse and depth_left > 1
            name_indent = int(getattr(self, "_fileenum_indent", 8))

            def show() -> None:
                if getattr(self, "_fileenum_live", False):
                    self._fileenum_print_name(row, name_indent)

            if nested:
                show()
                if progress is not None:
                    progress.add_total(len(all_names) * per_name)
                saved_vv = getattr(self, "_modes_vv_indent", None)
                self._fileenum_indent = name_indent + 4
                if saved_vv:
                    self._modes_vv_indent = int(saved_vv) + 4
                self._fileenum_scan(ftp, row.path, all_names, depth_left - 1, out, descend=True)
                self._fileenum_indent = name_indent
                self._modes_vv_indent = saved_vv
            if not nested:
                show()
            if row.is_directory:
                back: list[str] = []
                if progress is not None:
                    self._enum_tls.output = progress.new_output()
                self._enum_leave(ftp, here_n, back)
                self._enum_show(back, None)
                if progress is not None:
                    progress.flush(self._enum_tls.output, repaint=False)

        for stem in names:
            for remote, is_directory in self._fileenum_variants(stem, extensions):
                self._fileenum_count_payload()
                progress = getattr(self, "_enum_progress", None)
                if progress is not None:
                    self._enum_tls.output = progress.new_output()
                if is_directory:
                    row = self._fileenum_enter(ftp, here_n, remote)
                    self._fileenum_flush(remote)
                    if row is not None:
                        keep(row)
                    continue
                hit = self._enum_try_file(ftp, here_n, remote)
                self._fileenum_flush(remote)
                if hit is None:
                    continue
                if hit.is_directory:
                    keep(hit)
                else:
                    out.append(hit)
                    if getattr(self, "_fileenum_live", False):
                        self._fileenum_print_name(hit, int(getattr(self, "_fileenum_indent", 8)))

    def _fileenum_collect(self, creds: Creds, here: str) -> list[PathEnumResult]:
        """Every wordlist hit in one directory. Recursion is done by the caller."""
        self._fileenum_here = here
        names = list(getattr(self, "_fileenum_names", []) or [])
        threads = 1 if getattr(self, "_fileenum_tree", False) else max(1, int(getattr(self.args, "threads", None) or 5))
        progress = getattr(self, "_enum_progress", None)
        if progress is not None and names and not progress._active:
            progress.kickoff(self._fileenum_label(names[0]))
        k, m = divmod(len(names), threads)
        chunks = [
            names[i * k + min(i, m) : (i + 1) * k + min(i + 1, m)]
            for i in range(threads)
        ]
        chunks = [chunk for chunk in chunks if chunk]

        def worker(chunk: list[str]) -> list[PathEnumResult]:
            return self._path_enum_worker(chunk, creds, 0)

        pt = ptthreads.PtThreads(print_errors=False)
        raw_returns = pt.threads(chunks, worker, min(len(chunks), threads)) or []
        seen: set[str] = set()
        rows: list[PathEnumResult] = []
        for chunk_rows in raw_returns:
            if not isinstance(chunk_rows, list):
                continue
            for row in chunk_rows:
                if row.path in seen:
                    continue
                seen.add(row.path)
                rows.append(row)
        return self._fileenum_sort(rows)

    def _fileenum_sections(self, creds: Creds, here: str, depth_left: int, out: list[PathEnumResult]) -> None:
        """Heading first, then each hit as it is found. Children start only after this directory."""
        self._fileenum_heading(here)
        self._fileenum_indent = 8
        self._fileenum_live = True
        found = self._fileenum_collect(creds, here)
        self._fileenum_live = False
        out.extend(found)
        if self._fileenum_recurse and depth_left > 1:
            step = self._fileenum_attempt_count()
            progress = getattr(self, "_enum_progress", None)
            for row in found:
                if not row.is_directory:
                    continue
                if progress is not None and step:
                    progress.add_total(step)
                self._fileenum_sections(creds, row.path, depth_left - 1, out)

    def _fileenum_tree_walk(
        self,
        ftp: ftplib.FTP,
        here: str,
        depth_left: int,
        indent: int,
        out: list[PathEnumResult],
        *,
        root: bool = False,
    ) -> None:
        """Print names as they are found. A directory's contents are indented under its name."""
        del root
        try:
            ftp.cwd(here)
        except ftplib.Error:
            return
        self._fileenum_indent = indent
        self._fileenum_scan(ftp, here, list(self._fileenum_names), depth_left, out, descend=True)

    def path_enumeration(self, creds: Creds, names: list[str], depth: int) -> list[PathEnumResult]:
        """Wordlist names in --path. -r lists each directory, --tree indents one tree."""
        if not names:
            return []
        depth = max(0, int(depth))
        extensions = self._fileenum_extensions()
        self._fileenum_exts = extensions
        self._fileenum_names = list(names)
        tree = bool(getattr(self.args, "file_tree", False))
        self._fileenum_tree = tree
        self._fileenum_recurse = bool(getattr(self.args, "recursive", False) or tree)
        self._fileenum_descend = False
        self._enumpath_lock = threading.Lock()
        self._enum_write_seen = set()
        self._enum_visited = set()
        self._enum_tls = threading.local()
        self._enum_progress = None
        self._fileenum_shown = set()
        self._fileenum_live = False
        self._fileenum_indent = 8
        self._fileenum_trace_only = True
        self._modes_vv_indent = 4
        try:
            here = self._fileenum_prepare_start(creds)
            if here is None:
                return []
            self._enum_mark_seen(here)
            out: list[PathEnumResult] = []
            if tree:
                per_name = 1 if not extensions else len(extensions)
                progress = ThreadedProgress(len(names) * per_name, enabled=not self.use_json)
                self._enum_progress = progress
                self._fileenum_live = True
                self._fileenum_heading(here)
                ftp = None
                try:
                    ftp = self.connect(trace=False)
                    if names:
                        progress.kickoff(self._fileenum_label(names[0]))
                    user, secret = self._fileenum_login_secret(creds)
                    ftp.login(user, secret)
                    self._fileenum_binary(ftp)
                    self._access_trace_session(ftp)
                    self._fileenum_tree_walk(ftp, here, depth, 8, out, root=True)
                finally:
                    progress.finalize()
                    self._enum_progress = None
                    self._fileenum_live = False
                    if ftp is not None:
                        try:
                            ftp.close()
                        except Exception:
                            pass
                return out
            per_name = 1 if not extensions else len(extensions)
            progress = ThreadedProgress(len(names) * per_name, enabled=not self.use_json)
            self._enum_progress = progress
            try:
                self._fileenum_sections(creds, here, depth, out)
            finally:
                progress.finalize()
                self._enum_progress = None
            return out
        finally:
            self._fileenum_trace_only = False
            self._modes_vv_indent = None

    def _fileenum_prepare_start(self, creds: Creds) -> str | None:
        """Log in and enter --path. None when that directory cannot be entered."""
        ftp = self.connect(trace=True)
        self._access_trace_session(ftp)
        try:
            user, secret = self._fileenum_login_secret(creds)
            ftp.login(user, secret)
            start = self._fileenum_start_path()
            ftp.cwd(start)
            try:
                landed = ftp.pwd()
            except (ftplib.Error, AttributeError):
                landed = start
            return self._chroot_norm_pwd(landed or start)
        except Exception as exc:
            text = self._snip(str(exc)) or "Could not enter the directory."
            self._tprint(text, "WARNING")
            self._enumpath_streamed = True
            return None
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    @staticmethod
    def _norm_ftp_reply_text(s: str) -> str:
        if not s:
            return ""
        t = s.strip().lower()
        t = re.sub(r"\s+", " ", t)
        return t[:240]

    _FTP_USER_ENUM_TIMING_WARMUP = 3

    @staticmethod
    def _user_enum_reply_template(line: str, username: str | None = None) -> str:
        """Drop an echoed account name. Do not rewrite phrases such as 'user logged in'."""
        t = re.sub(r"\s+", " ", (line or "").strip()).lower()
        if username:
            u = username.strip().lower()
            if u:
                t = re.sub(rf"\bfor\s+{re.escape(u)}\b", "for <u>", t)
                t = t.replace(f"'{u}'", "'<u>'").replace(f'"{u}"', '"<u>"')
                if len(u) > 8 and "for <u>" not in t:
                    for n in range(min(len(u), 180), 8, -1):
                        if re.search(rf"\bfor\s+{re.escape(u[:n])}\b", t):
                            t = re.sub(rf"\bfor\s+{re.escape(u[:n])}\b", "for <u>", t)
                            break
        t = re.sub(r"'[^'\n]+'", "'<u>'", t)
        t = re.sub(r'"[^"\n]+"', '"<u>"', t)
        t = re.sub(r"\bfor\s+\S+", "for <u>", t)
        return t[:240]

    @staticmethod
    def _user_enum_timing_after_warmup(ms_ordered: list[float], max_drop: int) -> list[float]:
        """Drop first max_drop samples when cohort is long enough (TCP/TLS cold start, jitter)."""
        if len(ms_ordered) > max_drop:
            return ms_ordered[max_drop:]
        return list(ms_ordered)

    def _user_enum_keepalive_tarpitting_hint(self, ok_rows: list[FtpUserEnumProbeRow]) -> bool:
        """True when PASS-phase latency tends to grow across sequential probes (one session)."""
        ordered = sorted(ok_rows, key=lambda r: r.probe_index)
        seq = [
            float(r.pass_elapsed_ms)
            for r in ordered
            if r.pass_elapsed_ms is not None and r.user_reply_code in (331, 332)
        ]
        if len(seq) < 4:
            return False
        diffs = [seq[i + 1] - seq[i] for i in range(len(seq) - 1)]
        need = max(2, (len(diffs) + 1) // 2)
        return sum(1 for d in diffs if d > 35.0) >= need

    def _user_enum_dbg_reply(self, code: int | None, line: str) -> str:
        shown = self._snip(line)
        if code is None or shown.startswith(str(code)):
            return shown
        return f"{code} {shown}".strip()

    def _ftp_vv_io(self, send: str | None, recv, output=None) -> None:
        """Real FTP line. Logged always; printed on ``-vv`` above the progress bar."""
        lock = getattr(self, "_enumpath_lock", None)
        if lock is None:
            self._ftp_vv_write(send, recv, output)
            return
        with lock:
            self._ftp_vv_write(send, recv, output)

    def _ftp_vv_write(self, send: str | None, recv, output=None) -> None:
        cap = getattr(self, "_encryption_capture", None)
        if cap is not None:
            if send:
                cap.append((send, recv))
            return
        if not send:
            return
        if recv in (None, ""):
            recv_s = "(no reply)"
        else:
            text = str(recv).replace("\r\n", "\n").replace("\r", "\n")
            recv_s = "\r\n".join(line.rstrip() for line in text.split("\n") if line.strip())
        indent = int(getattr(self, "_modes_vv_indent", 0) or 4)
        self._user_enum_trace(f"Send: {send}", output, indent=indent)
        lines = [line for line in recv_s.splitlines() if line.strip()] or ["(no reply)"]
        self._user_enum_trace(f"Receive: {lines[0]}", output, indent=indent)
        for extra in lines[1:]:
            self._user_enum_trace(extra, output, indent=indent)

    def _user_enum_trace(self, msg: str, output, *, indent: int = 4) -> None:
        if not msg:
            return
        if getattr(self, "_fileenum_trace_only", False):
            if self.use_json or not getattr(self.args, "debug", False):
                return
            progress = getattr(self, "_enum_progress", None)
            if progress is not None and progress.enabled and progress._active:
                line = out_if(msg, "ADDITIONS", True, colortext=True, indent=indent)
                if line:
                    progress.emit_line(line.rstrip("\n"))
                return
            if output is None:
                self._ptprint_raw(
                    msg, bullet_type="ADDITIONS", condition=True, colortext=True, indent=indent
                )
                return
            line = out_if(msg, "ADDITIONS", True, colortext=True, indent=0)
            if line:
                output.add_string_to_output(line.rstrip("\n"))
            return
        if self.use_json:
            self._dbg(msg)
            return
        if not getattr(self.args, "debug", False):
            return
        if output is None:
            self._dbg(msg, indent=indent)
            return
        line = out_if(msg, "ADDITIONS", True, colortext=True, indent=0)
        if line:
            output.add_string_to_output(line.rstrip("\n"))

    @staticmethod
    def _user_enum_progress_label(username: str, kind: str) -> str:
        if kind != "wordlist":
            return kind
        if len(username) > 24:
            return username[:21] + "..."
        return username

    def _user_enum_show(self, progress: ThreadedProgress, output, username: str, kind: str) -> None:
        progress.flush(output, repaint=False)
        progress.advance(label=self._user_enum_progress_label(username, kind))

    def _ftp_parse_reply_line(self, msg: str) -> tuple[int | None, str]:
        s = str(msg).strip()
        if len(s) >= 3 and s[:3].isdigit():
            return int(s[:3]), s
        return None, s

    def _ftp_user_pass_probe(
        self,
        ftp: ftplib.FTP | ftplib.FTP_TLS | FTP_TLS_implicit,
        username: str,
        wrong_pass: str,
        probe_kind: str,
        probe_index: int,
        output=None,
    ) -> FtpUserEnumProbeRow:
        ucode: int | None = None
        uline = ""
        shown = username if len(username) <= 32 else username[:29] + "..."
        try:
            uresp = ftp.sendcmd("USER " + username)
            ucode, uline = self._ftp_parse_reply_line(uresp)
        except ftplib.error_perm as e:
            raw = str(e.args[0]) if e.args else str(e)
            ucode, uline = self._ftp_parse_reply_line(raw)
        except Exception as e:
            self._user_enum_trace(
                f"{shown!r}: USER failed {self._snip(str(e))}", output
            )
            return FtpUserEnumProbeRow(
                username, probe_kind, None, "", None, "", None, False, str(e), probe_index
            )

        pcode: int | None = None
        pline = ""
        pass_ms: float | None = None

        if ucode in (331, 332):
            t0 = time.perf_counter()
            try:
                presp = ftp.sendcmd("PASS " + wrong_pass)
                pcode, pline = self._ftp_parse_reply_line(presp)
            except ftplib.error_perm as e:
                raw = str(e.args[0]) if e.args else str(e)
                pcode, pline = self._ftp_parse_reply_line(raw)
            except Exception as e:
                pass_ms = (time.perf_counter() - t0) * 1000
                self._user_enum_trace(
                    f"{shown!r}: USER {self._user_enum_dbg_reply(ucode, uline)}; "
                    f"PASS error {self._snip(str(e))}",
                    output,
                )
                return FtpUserEnumProbeRow(
                    username, probe_kind, ucode, uline, None, "", pass_ms, False, str(e), probe_index
                )
            pass_ms = (time.perf_counter() - t0) * 1000
        else:
            pcode = ucode
            pline = uline

        conn_ok = True
        try:
            ftp.voidcmd("NOOP")
        except Exception:
            conn_ok = False

        self._user_enum_trace(
            f"{shown!r}: USER {self._user_enum_dbg_reply(ucode, uline)}; "
            f"PASS {self._user_enum_dbg_reply(pcode, pline)}",
            output,
        )
        return FtpUserEnumProbeRow(
            username, probe_kind, ucode, uline, pcode, pline, pass_ms, conn_ok, None, probe_index
        )

    def _user_enum_close(self, ftp) -> None:
        if ftp is None:
            return
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass

    def _user_enum_one(
        self,
        ftp,
        item: tuple[str, str, int],
        wrong_pass: str,
        output,
        *,
        own_connection: bool,
    ) -> FtpUserEnumProbeRow:
        username, kind, pidx = item
        session = ftp
        if own_connection or session is None:
            session = self.connect()
            own_connection = True
        try:
            return self._ftp_user_pass_probe(session, username, wrong_pass, kind, pidx, output)
        finally:
            if own_connection:
                self._user_enum_close(session)

    def _user_enum_run(
        self,
        work: list[tuple[str, str, int]],
        wrong_pass: str,
        threads: int,
        *,
        keep_alive: bool,
    ) -> list[FtpUserEnumProbeRow]:
        progress = ThreadedProgress(
            len(work),
            enabled=not self.use_json,
            indent=4,
            bar_indent=4,
        )
        rows: list[FtpUserEnumProbeRow] = []
        baseline = [item for item in work if item[1] == "control_invalid_random"]
        rest = [item for item in work if item[1] != "control_invalid_random"]
        ftp = None

        def drain(items: list[tuple[str, str, int]]) -> None:
            nonlocal ftp
            for item in items:
                output = progress.new_output()
                if keep_alive and ftp is None:
                    ftp = self.connect()
                row = self._user_enum_one(
                    ftp, item, wrong_pass, output, own_connection=not keep_alive
                )
                rows.append(row)
                if keep_alive and (row.error or not row.connection_ok_after):
                    self._user_enum_close(ftp)
                    ftp = None
                self._user_enum_show(progress, output, item[0], item[1])

        try:
            drain(baseline)
            if keep_alive or threads <= 1 or len(rest) <= 1:
                drain(rest)
                return rows

            rows_lock = threading.Lock()

            def work_item(item, output) -> str:
                username, kind, _pidx = item
                row = self._user_enum_one(None, item, wrong_pass, output, own_connection=True)
                with rows_lock:
                    rows.append(row)
                return self._user_enum_progress_label(username, kind)

            progress.run(rest, work_item, threads, finalize=False)
            rows.sort(key=lambda row: row.probe_index)
            return rows
        finally:
            if keep_alive:
                self._user_enum_close(ftp)
            progress.finalize()

    def _analyze_user_enum_result(
        self,
        rows: list[FtpUserEnumProbeRow],
        do_timing: bool,
        *,
        used_keep_alive: bool,
        parallel_threads: int,
    ) -> FtpUserEnumResult:
        ok_rows = [r for r in rows if r.error is None]
        user_codes = sorted({r.user_reply_code for r in ok_rows if r.user_reply_code is not None})
        tnotes: list[str] = []

        pass_norms: list[str] = []
        for r in ok_rows:
            if r.user_reply_code in (331, 332) and r.pass_reply_line:
                pass_norms.append(self._user_enum_reply_template(r.pass_reply_line, r.username))
        distinct_pass_norms = tuple(sorted(set(pass_norms)))

        sim_min: float | None = None
        enumeration_suspected = False
        detail_parts: list[str] = []

        baseline = next(
            (self._user_enum_probe_signature(r) for r in ok_rows if r.probe_kind == "control_invalid_random"),
            None,
        )
        wordlist_rows = [r for r in ok_rows if r.probe_kind == "wordlist"]
        if baseline is not None:
            odd = [r for r in wordlist_rows if self._user_enum_probe_signature(r) != baseline]
            if odd:
                enumeration_suspected = True
                detail_parts.append("A listed name got a different reply from a name that does not exist.")
        elif len({self._user_enum_probe_signature(r) for r in wordlist_rows}) >= 2:
            enumeration_suspected = True
            detail_parts.append("Listed names did not all get the same reply.")

        timing_anomaly = False
        tarpit_hint = False
        if do_timing and used_keep_alive:
            tarpit_hint = self._user_enum_keepalive_tarpitting_hint(ok_rows)

        timing_control_median_ms: float | None = None
        timing_wordlist_median_ms: float | None = None
        slow_samples: list[tuple[str, float]] = []

        if do_timing:
            wu = self._FTP_USER_ENUM_TIMING_WARMUP
            cand_rows = [
                r
                for r in ok_rows
                if r.probe_kind == "wordlist"
                and r.pass_elapsed_ms is not None
                and r.user_reply_code in (331, 332)
            ]
            cand_rows.sort(key=lambda r: r.probe_index)
            cand_ms = [float(r.pass_elapsed_ms) for r in cand_rows]
            ctrl_rows = [
                r
                for r in ok_rows
                if r.probe_kind.startswith("control")
                and r.pass_elapsed_ms is not None
                and r.user_reply_code in (331, 332)
            ]
            ctrl_rows.sort(key=lambda r: r.probe_index)
            ctrl_ms = [float(r.pass_elapsed_ms) for r in ctrl_rows]

            would_time_anomaly = False
            time_detail = ""
            if len(cand_ms) >= 2 and len(ctrl_ms) >= 1:
                cand_adj = self._user_enum_timing_after_warmup(cand_ms, wu)
                ctrl_adj = self._user_enum_timing_after_warmup(ctrl_ms, wu)
                if len(cand_ms) > wu or len(ctrl_ms) > wu:
                    tnotes.append("timingMedianAfterWarmupDropFirst3PerCohort")
                if len(cand_adj) >= 1 and len(ctrl_adj) >= 1:
                    mc = float(statistics.median(ctrl_adj))
                    mw = float(statistics.median(cand_adj))
                    timing_control_median_ms = mc
                    timing_wordlist_median_ms = mw
                    thr = mc * 2.0 + 20.0
                    for r in cand_rows:
                        if r.pass_elapsed_ms is not None:
                            ms = float(r.pass_elapsed_ms)
                            if ms > thr:
                                slow_samples.append((r.username, ms))
                    if mw > mc * 2.0 + 20.0:
                        would_time_anomaly = True
                        time_detail = (
                            f"PASS-phase median latency (post-warmup): wordlist {mw:.1f} ms vs controls {mc:.1f} ms "
                            "(--user-enum-timing; median, not mean)."
                        )
            if parallel_threads > 1:
                tnotes.append("parallelConnectionsTimingComparedByGlobalProbeOrder")

            if would_time_anomaly and tarpit_hint:
                timing_anomaly = False
                slow_samples.clear()
                detail_parts.append(
                    "Timing comparison suppressed: sequential PASS latency grows like tarpitting/delay policy, "
                    "not a reliable user-oracle signal in --user-enum-keep-alive mode."
                )
                tnotes.append("timingSuppressedSuspectedTarpitting")
            elif would_time_anomaly:
                timing_anomaly = True
                detail_parts.append(time_detail)
                if used_keep_alive and not tarpit_hint:
                    tnotes.append("keepAliveMayStillTarpitWithoutMonotonicPattern")

        accepted_wrong_pass = [
            r
            for r in ok_rows
            if r.user_reply_code in (331, 332)
            and r.pass_reply_code is not None
            and 200 <= r.pass_reply_code < 300
        ]
        if accepted_wrong_pass and len(accepted_wrong_pass) == len(ok_rows):
            detail_parts.append(
                "Wrong password was accepted for every name, including controls. That is not a username oracle."
            )
        elif accepted_wrong_pass:
            enumeration_suspected = True
            shown = ", ".join(repr(r.username) for r in accepted_wrong_pass[:6])
            detail_parts.append(
                f"Wrong password was accepted for {shown} and refused for other names."
            )

        if not detail_parts:
            detail_parts.append("No strong USER/PASS differentiation observed in this sample (heuristic).")

        return FtpUserEnumResult(
            probes=tuple(rows),
            fixed_password_marker="(fixed_wrong_password_sent)",
            distinct_user_reply_codes=tuple(user_codes),
            distinct_pass_reply_norms=distinct_pass_norms,
            enumeration_suspected=enumeration_suspected,
            timing_anomaly_suspected=timing_anomaly,
            pass_text_similarity_min=sim_min,
            detail=" ".join(detail_parts),
            timing_notes=tuple(tnotes),
            timing_control_median_ms=timing_control_median_ms,
            timing_wordlist_median_ms=timing_wordlist_median_ms,
            timing_slow_usernames_ms=tuple(slow_samples),
        )

    def test_user_enumeration(self) -> FtpUserEnumResult:
        """PTL-SVC-FTP-USRENUM: USER then fixed wrong PASS; control users + optional timing / keep-alive."""
        user = getattr(self.args, "user", None)
        users_file = getattr(self.args, "users", None) or getattr(self.args, "user_enum_wordlist", None)
        if user is None and not users_file:
            raise ValueError("USRENUM requires -u/--user or -U/--users")
        raw = text_or_file(user, users_file)
        names = [ln.strip() for ln in raw if ln.strip() and not ln.strip().startswith("#")]
        if not names:
            raise ValueError("USRENUM requires -u/--user or -U/--users")
        ue_mx = int(getattr(self.args, "user_enum_max", 0) or 0)
        if ue_mx > 0:
            names = names[:ue_mx]
        hex8 = secrets.token_hex(4)
        work: list[tuple[str, str, int]] = []
        pidx = 0
        # Known-nonexistent name first, so later names are compared to that reply.
        work.append((f"enumtest_invalid_{hex8}", "control_invalid_random", pidx))
        pidx += 1
        for n in names:
            work.append((n, "wordlist", pidx))
            pidx += 1

        pwd = (
            first_cli_password(getattr(self.args, "password", None))
            or getattr(self.args, "user_enum_password", None)
            or "PtsrvUEnumWrongPass!77~"
        )
        keep_alive = bool(getattr(self.args, "user_enum_keep_alive", False))
        threads = max(1, int(getattr(self.args, "threads", None) or 1))
        do_timing = bool(getattr(self.args, "user_enum_timing", False))
        rows = self._user_enum_run(work, pwd, threads, keep_alive=keep_alive)

        return self._analyze_user_enum_result(
            rows, do_timing, used_keep_alive=keep_alive, parallel_threads=threads
        )

    def _parse_pasv_ip(self, reply: str) -> str | None:
        """Extract IP from PASV 227 reply. RFC 1123: format varies, scan for digits."""
        m = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", reply)
        if m:
            return f"{m.group(1)}.{m.group(2)}.{m.group(3)}.{m.group(4)}"
        return None

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private ranges (10.x, 172.16-31.x, 192.168.x)."""
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private
        except ValueError:
            return False

    @staticmethod
    def _modes_code(reply: str | None) -> int | None:
        line = (reply or "").strip().splitlines()[0] if reply else ""
        if len(line) >= 3 and line[:3].isdigit():
            return int(line[:3])
        return None

    @staticmethod
    def _modes_kind(command: str, code: int | None) -> str:
        """Support is the reply code. A later LIST is a separate transfer check."""
        if code is None:
            return "unconfirmed"
        if command == "PASV" and code == 227:
            return "supported"
        if command == "EPSV" and code == 229:
            return "supported"
        if command in ("PORT", "EPRT") and code == 200:
            return "supported"
        if code == 530:
            return "login"
        if code in (500, 502):
            return "unsupported"
        if code == 501:
            return "syntax"
        return "unconfirmed"

    @staticmethod
    def _modes_timed_out(text: str | None) -> bool:
        low = (text or "").lower()
        return "timed out" in low or "timeout" in low

    def _modes_local_ip(self, ftp) -> str:
        ip = ftp.sock.getsockname()[0]
        if "%" in ip:
            ip = ip.split("%", 1)[0]
        if ip.lower().startswith("::ffff:"):
            mapped = ip.rsplit(":", 1)[-1]
            if mapped.count(".") == 3:
                return mapped
        return ip

    @staticmethod
    def _modes_port_command(ip: str, port: int) -> str:
        high, low = divmod(port, 256)
        return "PORT " + ",".join(ip.split(".")) + f",{high},{low}"

    def _modes_support_commands(self, ftp) -> list[tuple[str, str]]:
        """PASV, EPSV, and a syntactically valid PORT/EPRT for this control connection."""
        ip = self._modes_local_ip(ftp)
        port = 45678
        commands = [("PASV", "PASV"), ("EPSV", "EPSV")]
        if ip.count(".") == 3:
            commands.append(("PORT", self._modes_port_command(ip, port)))
            commands.append(("EPRT", f"EPRT |1|{ip}|{port}|"))
        else:
            commands.append(("EPRT", f"EPRT |2|{ip}|{port}|"))
        return commands

    def _modes_send(self, ftp, command: str) -> tuple[int | None, str | None]:
        try:
            reply = str(ftp.sendcmd(command)).strip()
        except ftplib.all_errors as exc:
            reply = str(exc).strip() or type(exc).__name__
            self._ftp_vv_io(command, reply)
            return self._modes_code(reply), reply
        self._ftp_vv_io(command, reply)
        return self._modes_code(reply), reply

    def _modes_login(self, ftp, creds: Creds) -> None:
        user_cmd = f"USER {creds.user}"
        try:
            user_reply = str(ftp.sendcmd(user_cmd)).strip()
        except ftplib.all_errors as exc:
            user_reply = str(exc).strip() or type(exc).__name__
            self._ftp_vv_io(user_cmd, user_reply)
            raise OSError(user_reply) from exc
        self._ftp_vv_io(user_cmd, user_reply)
        if self._modes_code(user_reply) == 230:
            return
        if self._modes_code(user_reply) != 331:
            raise OSError(user_reply)
        pass_cmd = "PASS" if creds.passw == "" else f"PASS {creds.passw}"
        try:
            pass_reply = str(ftp.sendcmd(pass_cmd)).strip()
        except ftplib.all_errors as exc:
            pass_reply = str(exc).strip() or type(exc).__name__
            self._ftp_vv_io(pass_cmd, pass_reply)
            raise OSError(pass_reply) from exc
        self._ftp_vv_io(pass_cmd, pass_reply)
        if self._modes_code(pass_reply) != 230:
            raise OSError(pass_reply)

    def _modes_protect(self, ftp) -> None:
        if not isinstance(ftp, ftplib.FTP_TLS):
            return
        try:
            ftp.prot_p()
        except ftplib.all_errors as exc:
            raise OSError(str(exc).strip() or type(exc).__name__) from exc

    def _modes_note_leak(self, reply: str | None, leak: dict, target_ip: str) -> None:
        if leak.get("ip") or not reply or self._modes_code(reply) != 227:
            return
        advertised = self._parse_pasv_ip(reply)
        if advertised and target_ip and advertised != target_ip:
            leak["ip"] = advertised
            leak["reply"] = reply.strip()

    def _modes_probe_phase(
        self,
        phase: str,
        creds: Creds | None,
        leak: dict,
        target_ip: str,
    ) -> list[ModeCommandProbe]:
        ftp = self.connect(trace=True)
        probes: list[ModeCommandProbe] = []
        try:
            if creds is not None:
                self._modes_login(ftp, creds)
            commands = self._modes_support_commands(ftp)
            for label, command in commands:
                if ftp is None:
                    probes.append(ModeCommandProbe(phase, label, None, None, "unconfirmed"))
                    continue
                code, reply = self._modes_send(ftp, command)
                probes.append(ModeCommandProbe(phase, label, code, reply, self._modes_kind(label, code)))
                if label == "PASV":
                    self._modes_note_leak(reply, leak, target_ip)
                if code is not None:
                    continue
                try:
                    ftp.close()
                except Exception:
                    pass
                try:
                    ftp = self.connect(trace=True)
                    if creds is not None:
                        self._modes_login(ftp, creds)
                except OSError:
                    ftp = None
        finally:
            if ftp is not None:
                try:
                    ftp.close()
                except Exception:
                    pass
        return probes

    def _modes_parse_pasv(self, reply: str) -> tuple[str, int] | None:
        match = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", reply or "")
        if not match:
            return None
        host = ".".join(match.group(index) for index in range(1, 5))
        port = int(match.group(5)) * 256 + int(match.group(6))
        return host, port

    def _modes_parse_epsv(self, reply: str, ftp) -> tuple[str, int] | None:
        match = re.search(r"\(\|{1,3}\|(\d+)\|\)", reply or "")
        if not match:
            return None
        return ftp.sock.getpeername()[0], int(match.group(1))

    def _modes_wrap_data(self, ftp, sock: socket.socket) -> socket.socket:
        if isinstance(ftp, ftplib.FTP_TLS) and getattr(ftp, "_prot_p", False):
            host = ftp.sock.getpeername()[0]
            return ftp.context.wrap_socket(sock, server_hostname=host)
        return sock

    def _modes_reopen_reader(self, ftp) -> None:
        """Replace a control reader that a short timeout has killed.

        After readline() times out, every later read fails at once, so a 226 that
        arrives a moment later is never seen.
        """
        sock = getattr(ftp, "sock", None)
        if sock is None:
            return
        try:
            ftp.file = sock.makefile("r", encoding=getattr(ftp, "encoding", "utf-8") or "utf-8")
        except Exception:
            pass

    def _modes_take_buffered_reply(self, ftp) -> str | None:
        """Return a reply already sitting in the control buffer. None if it is not there yet."""
        try:
            ftp.sock.settimeout(0)
        except Exception:
            return None
        try:
            reply = str(ftp.getresp()).strip()
        except EOFError:
            return None
        except ftplib.all_errors as exc:
            text = str(exc).strip()
            if self._modes_timed_out(text) or "timed out object" in text.lower():
                self._modes_reopen_reader(ftp)
            if self._ftp_server_reply(text):
                return text
            return None
        return reply or None

    def _modes_control_reply(self, ftp, wait: float) -> str | None:
        """Next control reply. None when nothing arrives within wait.

        The decision is the numeric code of whatever line the server sent.
        A short timeout must not be raised inside readline(): that kills the
        reader and the following 226 is lost. A line already buffered above the
        socket is taken first; select waits for the next one.
        """
        sock = getattr(ftp, "sock", None)
        if sock is None:
            return None
        pending = self._modes_take_buffered_reply(ftp)
        if pending is not None:
            return pending
        if wait <= 0:
            return None
        try:
            ready = bool(select.select([sock], [], [], wait)[0])
        except Exception:
            return None
        if not ready:
            return None
        try:
            sock.settimeout(max(float(wait), 2.0))
        except Exception:
            return None
        try:
            reply = str(ftp.getresp()).strip()
        except ftplib.all_errors as exc:
            text = str(exc).strip()
            if self._modes_timed_out(text) or "timed out object" in text.lower():
                self._modes_reopen_reader(ftp)
                return None
            if not self._ftp_server_reply(text):
                return None
            return text or None
        return reply or None

    def _modes_finish_list(self, ftp, data: socket.socket) -> str | None:
        """Read the listing, close the data connection, then read the completion code.

        ProFTPD 1.3.1 sends 226 only after the client closes the data socket.
        A 226 that is already waiting is taken before that close.
        """
        deadline = time.monotonic() + 10
        try:
            data.settimeout(0.4)
        except Exception:
            pass
        try:
            while time.monotonic() < deadline:
                try:
                    block = data.recv(8192)
                except (TimeoutError, socket.timeout):
                    block = None
                except OSError as exc:
                    if not self._modes_timed_out(str(exc)):
                        return str(exc).strip() or type(exc).__name__
                    block = None
                if block:
                    continue
                reply = self._modes_control_reply(ftp, 0.2)
                code = self._modes_code(reply)
                if reply is not None and (code is None or code >= 200):
                    return reply
                if block == b"":
                    break
        finally:
            try:
                data.close()
            except Exception:
                pass
        remaining = deadline - time.monotonic()
        return self._modes_control_reply(ftp, max(remaining, 2.0))

    def _modes_read_list(self, ftp, data: socket.socket) -> tuple[str, str | None, bool]:
        try:
            try:
                ftp.sock.settimeout(10)
            except Exception:
                pass
            try:
                opened = str(ftp.getresp()).strip()
            except ftplib.all_errors as exc:
                opened = str(exc).strip() or type(exc).__name__
                self._ftp_vv_io("LIST", opened)
                return "unconfirmed", opened, self._modes_timed_out(opened)
            opened_code = self._modes_code(opened)
            if opened_code is not None and 200 <= opened_code < 300:
                self._ftp_vv_io("LIST", opened)
                return "available", opened, False
            if opened_code is None or opened_code < 100 or opened_code >= 200:
                self._ftp_vv_io("LIST", opened)
                return "unconfirmed", opened, self._modes_timed_out(opened)
            done = self._modes_finish_list(ftp, data)
            if done is None:
                self._ftp_vv_io("LIST", f"{opened}\ntimed out")
                return "unconfirmed", "timed out", True
            self._ftp_vv_io("LIST", f"{opened}\n{done}")
            done_code = self._modes_code(done)
            if done_code is not None and 200 <= done_code < 300:
                return "available", done, False
            return "unconfirmed", done, self._modes_timed_out(done)
        finally:
            try:
                data.close()
            except Exception:
                pass

    def _modes_passive_transfer(self, ftp, extended: bool) -> tuple[str, str | None, bool]:
        self._modes_protect(ftp)
        command = "EPSV" if extended else "PASV"
        code, reply = self._modes_send(ftp, command)
        if reply is None:
            return "unconfirmed", None, True
        expected = 229 if extended else 227
        if code != expected:
            return "unconfirmed", reply, False
        parsed = self._modes_parse_epsv(reply, ftp) if extended else self._modes_parse_pasv(reply)
        if parsed is None:
            return "unconfirmed", reply, False
        host, port = parsed
        try:
            data = socket.create_connection((host, port), timeout=10)
        except Exception as exc:
            text = str(exc).strip() or type(exc).__name__
            self._ftp_vv_io(f"(data {host}:{port})", text)
            return "unconfirmed", text, self._modes_timed_out(text)
        data = self._modes_wrap_data(ftp, data)
        ftp.putcmd("LIST")
        return self._modes_read_list(ftp, data)

    def _modes_active_transfer(self, ftp, extended: bool) -> tuple[str, str | None, bool]:
        self._modes_protect(ftp)
        local_ip = self._modes_local_ip(ftp)
        family = socket.AF_INET6 if ":" in local_ip else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            listener.bind((local_ip, 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]
            if extended:
                command = f"EPRT |{2 if ':' in local_ip else 1}|{local_ip}|{port}|"
            else:
                command = self._modes_port_command(local_ip, port)
            code, reply = self._modes_send(ftp, command)
            if code != 200:
                return "unconfirmed", reply, self._modes_timed_out(reply)
            ftp.putcmd("LIST")
            try:
                data, _addr = listener.accept()
            except (TimeoutError, socket.timeout):
                try:
                    ftp.sock.settimeout(2)
                    late = str(ftp.getresp()).strip()
                except Exception as exc:
                    late = str(exc).strip() or "timed out"
                self._ftp_vv_io("LIST", late)
                return "unconfirmed", late, self._modes_timed_out(late) or not self._ftp_server_reply(late)
            data = self._modes_wrap_data(ftp, data)
            return self._modes_read_list(ftp, data)
        except OSError as exc:
            text = str(exc).strip() or type(exc).__name__
            return "unconfirmed", text, self._modes_timed_out(text)
        finally:
            try:
                listener.close()
            except Exception:
                pass

    def _modes_run_transfer(
        self,
        creds: Creds,
        probes: list[ModeCommandProbe],
        family: str,
    ) -> tuple[str | None, str | None, bool]:
        if family == "passive":
            if any(probe.command == "PASV" and probe.kind == "supported" for probe in probes):
                extended = False
            elif any(probe.command == "EPSV" and probe.kind == "supported" for probe in probes):
                extended = True
            else:
                return None, None, False
        elif any(probe.command == "PORT" and probe.kind == "supported" for probe in probes):
            extended = False
        elif any(probe.command == "EPRT" and probe.kind == "supported" for probe in probes):
            extended = True
        else:
            return None, None, False
        ftp = None
        try:
            ftp = self.connect(trace=True)
            self._modes_login(ftp, creds)
            if family == "passive":
                return self._modes_passive_transfer(ftp, extended)
            return self._modes_active_transfer(ftp, extended)
        except OSError as exc:
            text = str(exc).strip()
            return "unconfirmed", text, self._modes_timed_out(text)
        finally:
            if ftp is not None:
                try:
                    ftp.close()
                except Exception:
                    pass

    def _modes_show_probe(self, probe: ModeCommandProbe) -> None:
        if self.use_json:
            return
        self._tprint(self._modes_probe_text(probe), self._modes_probe_bullet(probe), indent=12)

    def _modes_show_transfer(self, family: str, status: str | None, timeout: bool) -> None:
        if self.use_json or not status:
            return
        if family == "passive":
            if status == "available":
                self._tprint("Passive transfer: available", "NOTVULN", indent=8)
            else:
                self._tprint("Passive transfer was not confirmed", "WARNING", indent=8)
            return
        if status == "available":
            self._tprint("Active transfer: available", "NOTVULN", indent=8)
            return
        self._tprint("Active transfer was not confirmed", "WARNING", indent=8)
        if timeout:
            self._tprint(
                "Active mode was not confirmed. A timeout can also mean the tester is behind NAT or a firewall.",
                "WARNING",
                indent=8,
            )

    def _modes_note_shown_leak(self, reply: str | None, leak: dict, target_ip: str) -> None:
        previous = leak.get("ip")
        self._modes_note_leak(reply, leak, target_ip)
        found = leak.get("ip")
        if self.use_json or not found or found == previous:
            return
        self._tprint(f"PASV Internal IP Leak: server advertised {found}", "VULN", indent=12)

    def _modes_commands_for(self, ftp, family: str) -> list[tuple[str, str]]:
        names = ("PASV", "EPSV") if family == "passive" else ("PORT", "EPRT")
        return [item for item in self._modes_support_commands(ftp) if item[0] in names]

    def _modes_probe_commands(
        self,
        ftp,
        phase: str,
        family: str,
        creds: Creds | None,
        leak: dict,
        target_ip: str,
    ) -> tuple[list[ModeCommandProbe], object]:
        probes: list[ModeCommandProbe] = []
        commands = self._modes_commands_for(ftp, family) if ftp is not None else []
        if ftp is None:
            for label in (("PASV", "EPSV") if family == "passive" else ("PORT", "EPRT")):
                probe = ModeCommandProbe(phase, label, None, None, "unconfirmed")
                probes.append(probe)
                self._modes_show_probe(probe)
            return probes, None
        for label, command in commands:
            if ftp is None:
                probe = ModeCommandProbe(phase, label, None, None, "unconfirmed")
                probes.append(probe)
                self._modes_show_probe(probe)
                continue
            code, reply = self._modes_send(ftp, command)
            probe = ModeCommandProbe(phase, label, code, reply, self._modes_kind(label, code))
            probes.append(probe)
            self._modes_show_probe(probe)
            if label == "PASV":
                self._modes_note_shown_leak(reply, leak, target_ip)
            if code is not None:
                continue
            try:
                ftp.close()
            except Exception:
                pass
            try:
                ftp = self.connect(trace=True)
                if creds is not None:
                    self._modes_login(ftp, creds)
            except OSError:
                ftp = None
        return probes, ftp

    def _modes_close(self, ftp) -> None:
        if ftp is None:
            return
        try:
            ftp.close()
        except Exception:
            pass

    def _modes_run_section(
        self,
        family: str,
        title: str,
        creds: Creds | None,
        login_note: str | None,
        leak: dict,
        target_ip: str,
    ) -> tuple[list[ModeCommandProbe], str | None, str | None, bool, str | None]:
        """One mode: before login, after login, then one LIST. Prints as it goes."""
        if not self.use_json:
            if family == "active":
                print()
            self._tprint(title, "INFO", indent=4)
            self._tprint("Before login", "INFO", indent=8)
        probes: list[ModeCommandProbe] = []
        try:
            ftp = self.connect(trace=True)
        except OSError as exc:
            text = str(exc).strip()
            if "could not connect" in text.lower():
                if not self.use_json:
                    self._tprint("Could not connect. Data modes were not tested.", "WARNING", indent=12)
                return probes, None, None, False, "__connect__"
            if not self.use_json:
                self._tprint(self._snip(text) or "Could not connect.", "WARNING", indent=12)
            return probes, None, None, False, text
        probes, ftp = self._modes_probe_commands(ftp, "before", family, None, leak, target_ip)
        self._modes_close(ftp)
        if not self.use_json:
            self._tprint("After login", "INFO", indent=8)
        if creds is None:
            note = login_note or self._missing_login_line()
            if not self.use_json:
                self._tprint(note, "WARNING", indent=12)
            return probes, None, None, False, note
        try:
            ftp = self.connect(trace=True)
            self._modes_login(ftp, creds)
        except OSError as exc:
            text = str(exc).strip()
            if "could not connect" in text.lower():
                note = "Could not connect. After login was not tested."
            else:
                note = self._snip(text) or "Login failed."
            if not self.use_json:
                self._tprint(note, "WARNING", indent=12)
            return probes, None, None, False, note
        after, ftp = self._modes_probe_commands(ftp, "after", family, creds, leak, target_ip)
        probes.extend(after)
        status = reply = None
        timeout = False
        supported = [probe for probe in after if probe.kind == "supported"]
        if supported:
            try:
                if ftp is None:
                    status, reply, timeout = self._modes_run_transfer(creds, after, family)
                elif family == "passive":
                    extended = not any(probe.command == "PASV" and probe.kind == "supported" for probe in after)
                    status, reply, timeout = self._modes_passive_transfer(ftp, extended)
                else:
                    extended = not any(probe.command == "PORT" and probe.kind == "supported" for probe in after)
                    status, reply, timeout = self._modes_active_transfer(ftp, extended)
            except OSError as exc:
                text = str(exc).strip()
                status, reply, timeout = "unconfirmed", text, self._modes_timed_out(text)
            self._modes_show_transfer(family, status, timeout)
        self._modes_close(ftp)
        return probes, status, reply, timeout, None

    def test_modes(
        self,
        creds: Creds | None = None,
        *,
        login_note: str | None = None,
        resolve_login=None,
    ) -> ModesResult:
        """PASV and EPSV, then PORT and EPRT. After login, one LIST in each mode."""
        target_ip = self.args.target.ip
        try:
            ipaddress.ip_address(target_ip)
        except ValueError:
            try:
                target_ip = socket.gethostbyname(target_ip)
            except Exception:
                target_ip = ""
        leak: dict[str, str | None] = {"ip": None, "reply": None}
        if resolve_login is not None:
            creds, login_note = resolve_login()
        live = not self.use_json
        if live:
            self._modes_streamed = True
            self._modes_vv_indent = 12
        probes: list[ModeCommandProbe] = []
        note = login_note
        passive_transfer = active_transfer = None
        passive_reply = active_reply = None
        active_timeout = False
        try:
            passive, passive_transfer, passive_reply, _ignored, passive_note = self._modes_run_section(
                "passive", "Passive mode", creds, note, leak, target_ip
            )
            if passive_note == "__connect__" and not passive:
                return ModesResult(connect_error="Could not connect. Data modes were not tested.")
            probes.extend(passive)
            if passive_note and passive_note != "__connect__":
                note = passive_note
            active, active_transfer, active_reply, active_timeout, active_note = self._modes_run_section(
                "active", "Active mode", creds, note, leak, target_ip
            )
            if active_note == "__connect__" and not probes and not active:
                return ModesResult(connect_error="Could not connect. Data modes were not tested.")
            probes.extend(active)
            if active_note and active_note != "__connect__":
                note = active_note
        finally:
            self._modes_vv_indent = None
        return ModesResult(
            probes=tuple(probes),
            passive_transfer=passive_transfer,
            active_transfer=active_transfer,
            passive_transfer_reply=passive_reply,
            active_transfer_reply=active_reply,
            active_transfer_timeout=active_timeout,
            pasv_ip_leak=leak["ip"],
            pasv_leak_reply=leak["reply"],
            login_note=note,
        )

    def _pasv_list_data_port_once(self, ftp: ftplib.FTP) -> tuple[int | None, str | None]:
        """
        Force passive mode, open a real LIST data channel, return the server's TCP data port
        (client socket getpeername), then drain listing and complete the transfer.
        """
        ftp.set_pasv(True)
        to = 20.0
        old_to = None
        try:
            try:
                old_to = ftp.sock.gettimeout()
                ftp.sock.settimeout(to)
            except Exception:
                pass
            sock = ftp.transfercmd("LIST")
            port: int | None = None
            try:
                sock.settimeout(to)
                peer = sock.getpeername()
                if isinstance(peer, tuple) and len(peer) >= 2:
                    port = int(peer[1])
                while True:
                    chunk = sock.recv(8192)
                    if not chunk:
                        break
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
            try:
                ftp.voidresp()
            except ftplib.Error as e:
                # Some servers still completed data; port observation remains useful
                if port is None:
                    return None, str(e).strip() or repr(e)
            return port, None
        except Exception as e:
            err = str(e).strip() or type(e).__name__
            try:
                ftp.close()
            except Exception:
                pass
            return None, err
        finally:
            try:
                if old_to is not None:
                    ftp.sock.settimeout(old_to)
            except Exception:
                pass

    def _pasvport_from_reply(self, command: str, reply: str, ftp) -> int | None:
        parsed = self._modes_parse_epsv(reply, ftp) if command == "EPSV" else self._modes_parse_pasv(reply)
        if not parsed:
            return None
        return parsed[1]

    def _pasvport_commands_on(
        self, ftp, phase: str, index: int, commands: tuple[str, ...]
    ) -> list[PasvPortSample]:
        """One passive command per connection once a port was assigned.

        A 227/229 leaves the server waiting for a data connection. EPSV or QUIT
        on that socket then sits there until the client timeout. MODES avoids
        that by closing the socket instead of waiting for another reply.
        """
        samples: list[PasvPortSample] = []
        for command in commands:
            code, reply = self._modes_send(ftp, command)
            kind = self._modes_kind(command, code)
            port = None
            if kind == "supported" and reply:
                port = self._pasvport_from_reply(command, reply, ftp)
                if port is None:
                    kind = "unconfirmed"
            samples.append(PasvPortSample(phase, command, index, code, reply, port, kind))
            if port is not None and (self.use_json or getattr(self.args, "debug", False)):
                self._dbg(f"Port {port}", indent=12)
            if port is not None or code is None:
                break
        return samples

    _PASVPORT_OK_SPAN = 200
    _PASVPORT_WARN_SPAN = 500

    def _pasvport_band(self, span: int) -> tuple[str, bool]:
        """≤200 ok, 201-500 warning, above 500 is the vulnerability."""
        if span <= self._PASVPORT_OK_SPAN:
            return "ok", False
        if span <= self._PASVPORT_WARN_SPAN:
            return "warn", False
        return "error", True

    def _pasvport_summarize(
        self,
        phase: str,
        samples: list[PasvPortSample],
        threshold: int,
        minimum: int,
    ) -> PasvPortPhase:
        del threshold
        ports = tuple(sample.data_port for sample in samples if sample.data_port is not None)
        if len(ports) >= minimum:
            lo, hi = min(ports), max(ports)
            span = hi - lo
            level, wide = self._pasvport_band(span)
            return PasvPortPhase(
                phase=phase,
                samples=tuple(samples),
                ports=ports,
                min_port=lo,
                max_port=hi,
                observed_span=span,
                wide=wide,
                status="measured",
                detail=f"{phase} min={lo} max={hi} span={span} level={level}",
                level=level,
            )
        kinds = {sample.kind for sample in samples}
        if not ports and kinds and kinds <= {"login"}:
            status = "login"
        elif not ports and kinds and kinds <= {"unsupported"}:
            status = "unsupported"
        elif not ports and kinds and kinds <= {"login", "unsupported"} and "login" in kinds:
            status = "login"
        else:
            status = "unconfirmed"
        return PasvPortPhase(
            phase=phase,
            samples=tuple(samples),
            ports=ports,
            min_port=min(ports) if ports else None,
            max_port=max(ports) if ports else None,
            observed_span=(max(ports) - min(ports)) if len(ports) >= 2 else None,
            wide=False,
            status=status,
            detail=f"{phase} ports={len(ports)} status={status}",
            level="ok",
        )

    def _pasvport_collect(
        self,
        phase: str,
        creds: Creds | None,
        sample_count: int,
        threshold: int,
        minimum: int,
    ) -> PasvPortPhase:
        """Separate control connections. Stop when the server assigns no port."""
        samples: list[PasvPortSample] = []
        commands: tuple[str, ...] = ("PASV", "EPSV")
        for index in range(sample_count):
            try:
                ftp = self.connect(trace=True)
            except OSError:
                if samples:
                    break
                raise
            try:
                if creds is not None:
                    self._modes_login(ftp, creds)
                batch = self._pasvport_commands_on(ftp, phase, index, commands)
            except OSError:
                if samples:
                    break
                raise
            finally:
                self._modes_close(ftp)
            samples.extend(batch)
            if any(self._modes_timed_out(sample.reply) or sample.code is None for sample in batch):
                break
            got = next((sample.command for sample in batch if sample.data_port is not None), None)
            if got is not None:
                commands = (got,)
                continue
            if {sample.kind for sample in batch} <= {"login", "unsupported"}:
                break
        return self._pasvport_summarize(phase, samples, threshold, minimum)

    def _pasvport_note_poc(self, phase: PasvPortPhase) -> None:
        if not phase.wide or phase.min_port is None or phase.max_port is None or phase.observed_span is None:
            return
        low = next((sample for sample in phase.samples if sample.data_port == phase.min_port and sample.reply), None)
        high = next((sample for sample in phase.samples if sample.data_port == phase.max_port and sample.reply), None)
        if low is None or high is None or low.reply is None or high.reply is None:
            return
        connections = len({sample.sample_index for sample in phase.samples})
        text = format_pasvport_poc(
            connections,
            low.command,
            low.reply,
            phase.min_port,
            high.command,
            high.reply,
            phase.max_port,
            phase.observed_span,
        )
        if text:
            self._vuln_poc.setdefault(VULNS.FtpPassivePortRange.value, text)

    @staticmethod
    def _pasvport_finding_phase(phases: tuple[PasvPortPhase, ...] | list[PasvPortPhase]) -> PasvPortPhase | None:
        """After login decides the finding when that phase assigned ports."""
        after = next((phase for phase in phases if phase.phase == "after" and phase.status == "measured"), None)
        if after is not None:
            return after if after.wide else None
        return next(
            (phase for phase in phases if phase.phase == "before" and phase.status == "measured" and phase.wide),
            None,
        )

    def test_pasv_port_range_audit(
        self,
        sample_count: int,
        max_span_threshold: int | None = None,
        *,
        resolve_login=None,
    ) -> PasvPortRangeResult:
        """Port numbers from PASV 227 and EPSV 229. LIST is not required."""
        del max_span_threshold
        minimum = min(4, max(1, sample_count))
        live = not self.use_json
        if live:
            self._pasvport_streamed = True
            self._modes_vv_indent = 12
        try:
            if live:
                self._tprint("Before login", "INFO", indent=4)
            try:
                before = self._pasvport_collect("before", None, sample_count, self._PASVPORT_WARN_SPAN, minimum)
            except OSError:
                if live:
                    self._tprint("Could not connect. Passive port range was not tested.", "WARNING", indent=8)
                return PasvPortRangeResult(
                    phases=(),
                    max_span_threshold=self._PASVPORT_WARN_SPAN,
                    min_samples_for_verdict=minimum,
                    connect_error="Could not connect. Passive port range was not tested.",
                )
            self._pasvport_verdict(before)
            creds = None
            login_note = None
            if resolve_login is not None:
                creds, login_note = resolve_login()
            phases = [before]
            if creds is not None:
                if live:
                    print()
                    self._tprint("After login", "INFO", indent=4)
                try:
                    after = self._pasvport_collect("after", creds, sample_count, self._PASVPORT_WARN_SPAN, minimum)
                except OSError as exc:
                    text = str(exc).strip()
                    if "could not connect" in text.lower():
                        login_note = "Could not connect. After login was not tested."
                    else:
                        login_note = self._snip(text) or "Login failed."
                    if live:
                        self._tprint(login_note, "WARNING", indent=8)
                else:
                    phases.append(after)
                    self._pasvport_verdict(after)
            elif login_note and live:
                print()
                self._tprint("After login", "INFO", indent=4)
                self._tprint(login_note, "WARNING", indent=8)
            finding = self._pasvport_finding_phase(phases)
            if finding is not None:
                self._pasvport_note_poc(finding)
            return PasvPortRangeResult(
                phases=tuple(phases),
                max_span_threshold=self._PASVPORT_WARN_SPAN,
                min_samples_for_verdict=minimum,
                login_note=login_note,
            )
        finally:
            self._modes_vv_indent = None

    def _pasvport_line(self, text: str, bullet: str, indent: int = 4) -> None:
        if self.use_json:
            return
        self._tprint(text, bullet, indent=indent)
        self._pasvport_streamed = True

    def _pasvport_verdict(self, phase: PasvPortPhase) -> None:
        if self.use_json:
            return
        if phase.status == "login":
            self._pasvport_line("Passive port was not assigned. Login is required.", "WARNING", indent=8)
        elif phase.status == "unsupported":
            self._pasvport_line("PASV and EPSV are not supported.", "NOTVULN", indent=8)
        elif phase.status != "measured":
            self._pasvport_line(
                f"Passive port range was not confirmed ({len(phase.ports)}/{len(phase.samples)} samples)",
                "WARNING",
                indent=8,
            )
        elif phase.level == "error":
            self._pasvport_line(
                f"Passive port range {phase.min_port}-{phase.max_port} is not limited "
                f"(span {phase.observed_span} > {self._PASVPORT_WARN_SPAN})",
                "VULN",
                indent=8,
            )
        elif phase.level == "warn":
            self._pasvport_line(
                f"Passive port range {phase.min_port}-{phase.max_port} is wide "
                f"(span {phase.observed_span}, {self._PASVPORT_OK_SPAN}-{self._PASVPORT_WARN_SPAN})",
                "WARNING",
                indent=8,
            )
        else:
            self._pasvport_line(
                f"Passive port range {phase.min_port}-{phase.max_port} is limited "
                f"(span {phase.observed_span} ≤ {self._PASVPORT_OK_SPAN})",
                "NOTVULN",
                indent=8,
            )

    def _pasvport_report(self, ppr: PasvPortRangeResult) -> None:
        """Fallback when the test did not print as it went."""
        if self.use_json or getattr(self, "_pasvport_streamed", False):
            return
        if ppr.connect_error:
            self._pasvport_line(ppr.connect_error, "WARNING")
            return
        for index, phase in enumerate(ppr.phases):
            if index:
                print()
            title = "Before login" if phase.phase == "before" else "After login"
            self._tprint(title, "INFO", indent=4)
            self._pasvport_verdict(phase)
        if ppr.login_note and not any(phase.phase == "after" for phase in ppr.phases):
            print()
            self._tprint("After login", "INFO", indent=4)
            self._pasvport_line(ppr.login_note, "WARNING", indent=8)

    def _conn_limits_read220_quit(self, sock: socket.socket) -> tuple[bool, str | None]:
        sock.settimeout(12.0)
        buf = b""
        try:
            while b"\n" not in buf and len(buf) < 8192:
                c = sock.recv(2048)
                if not c:
                    return False, "EOF before banner line"
                buf += c
                if b"220" in buf:
                    break
            if b"220" not in buf:
                return False, "no 220 in initial response"
            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass
            return True, None
        except Exception as e:
            return False, str(e)

    def _conn_limits_drain_banner_raw(self, sock: socket.socket) -> tuple[bool, str | None]:
        sock.settimeout(12.0)
        buf = b""
        while b"220" not in buf and len(buf) < 16384:
            c = sock.recv(2048)
            if not c:
                return False, "EOF before 220"
            buf += c
        return True, None

    @staticmethod
    def _conn_limits_readline_socket(
        sock: socket.socket, buf: bytearray, timeout: float = 30.0
    ) -> tuple[str, bool]:
        sock.settimeout(timeout)
        while True:
            if b"\n" in buf:
                idx = buf.index(b"\n")
                raw = bytes(buf[: idx + 1])
                del buf[: idx + 1]
                return raw.decode(errors="replace").strip(), False
            chunk = sock.recv(4096)
            if not chunk:
                return "", True
            buf.extend(chunk)

    def _conn_limits_pasv_pre_auth_session(self, attempts: int) -> ConnLimitsPasvSpam:
        if attempts <= 0:
            return ConnLimitsPasvSpam(0, 0, 0, 0, None, None)
        host = self.args.target.ip
        port = self.args.target.port
        n227 = n530 = nother = 0
        last: str | None = None
        err: str | None = None
        try:
            if self.args.starttls:
                ftp = ftplib.FTP_TLS()
                ftp.connect(host, port, timeout=10)
                ftp.sock.settimeout(25.0)
                ftp.auth()
                for _ in range(attempts):
                    r = ftp.sendcmd("PASV")
                    last = r[:200]
                    c = self._reply_code(r)
                    if c == 227:
                        n227 += 1
                    elif c == 530:
                        n530 += 1
                    else:
                        nother += 1
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
                return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, None)

            if self.args.tls:
                ctx = ssl.create_default_context()
                raw = socket.create_connection((host, port), timeout=10)
                ss = ctx.wrap_socket(raw, server_hostname=host)
                okb, e = self._conn_limits_drain_banner_raw(ss)
                if not okb:
                    try:
                        ss.close()
                    except Exception:
                        pass
                    return ConnLimitsPasvSpam(0, 0, 0, 0, None, e or "banner")
                buf = bytearray()
                for _ in range(attempts):
                    ss.sendall(b"PASV\r\n")
                    line, eof = self._conn_limits_readline_socket(ss, buf, 25.0)
                    if eof and not line:
                        err = "EOF during PASV phase"
                        break
                    last = line[:200]
                    c = self._reply_code(line) if line else None
                    if c == 227:
                        n227 += 1
                    elif c == 530:
                        n530 += 1
                    else:
                        nother += 1
                try:
                    ss.sendall(b"QUIT\r\n")
                except Exception:
                    pass
                try:
                    ss.close()
                except Exception:
                    pass
                return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, err)

            raw = socket.create_connection((host, port), timeout=10)
            okb, e = self._conn_limits_drain_banner_raw(raw)
            if not okb:
                try:
                    raw.close()
                except Exception:
                    pass
                return ConnLimitsPasvSpam(0, 0, 0, 0, None, e or "banner")
            buf = bytearray()
            for _ in range(attempts):
                raw.sendall(b"PASV\r\n")
                line, eof = self._conn_limits_readline_socket(raw, buf, 25.0)
                if eof and not line:
                    err = "EOF during PASV phase"
                    break
                last = line[:200]
                c = self._reply_code(line) if line else None
                if c == 227:
                    n227 += 1
                elif c == 530:
                    n530 += 1
                else:
                    nother += 1
            try:
                raw.sendall(b"QUIT\r\n")
            except Exception:
                pass
            try:
                raw.close()
            except Exception:
                pass
            return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, err)
        except Exception as e:
            return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, str(e))

    def _conn_limits_pasv_post_auth_session(self, creds: Creds, attempts: int) -> ConnLimitsPasvSpam:
        if attempts <= 0:
            return ConnLimitsPasvSpam(0, 0, 0, 0, None, None)
        n227 = n530 = nother = 0
        last: str | None = None
        ftp = self.connect()
        try:
            ftp.login(creds.user, creds.passw)
            ftp.sock.settimeout(25.0)
            for _ in range(attempts):
                r = ftp.sendcmd("PASV")
                last = r[:200]
                c = self._reply_code(r)
                if c == 227:
                    n227 += 1
                elif c == 530:
                    n530 += 1
                else:
                    nother += 1
            try:
                ftp.quit()
            except Exception:
                ftp.close()
            return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, None)
        except Exception as e:
            try:
                ftp.close()
            except Exception:
                pass
            return ConnLimitsPasvSpam(attempts, n227, n530, nother, last, str(e))

    _CONN_COUNT_DEFAULT = 100
    _CONN_COUNT_THRESHOLD = 50
    _CONN_DURATION_DEFAULT = 300.0
    _CONN_DURATION_RECOMMENDED = 180.0
    _CONN_PREAUTH_IDLE_OK = 60.0
    _CONN_POST_IDLE_OK = 180.0
    _CONN_BAN_MIN = 30.0
    _CONN_AUTH_PARALLEL_MAX = 30
    _CONN_AUTH_VULN = 10
    _CONN_PASV_ATTEMPTS = 18

    def _connlim_line(self, text: str, bullet: str) -> None:
        if self.use_json:
            return
        self._tprint(text, bullet)
        self._connlim_streamed = True

    def _connlim_idle_line(self, label: str, measured: float, exceeded: bool, threshold: float, cap: float) -> bool:
        """Print one idle verdict. Return True when --duration is too short to decide."""
        if exceeded and cap <= threshold:
            return True
        secs = int(round(measured))
        bound = int(threshold)
        if measured > threshold:
            self._connlim_line(f"{label}: {secs}s (> {bound}s)", "VULN")
        else:
            self._connlim_line(f"{label}: {secs}s (≤ {bound}s)", "NOTVULN")
        return False

    def _conn_limits_watch_idle(
        self,
        ftp: ftplib.FTP,
        cap: float,
        live,
    ) -> tuple[float, bool]:
        """Wait until the server closes the control connection or ``cap`` seconds pass."""
        sock = ftp.sock
        start = time.perf_counter()
        buf = b""
        while True:
            elapsed = time.perf_counter() - start
            if elapsed >= cap:
                return cap, True
            live(elapsed)
            wait = min(0.5, cap - elapsed)
            try:
                if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
                    readable = True
                else:
                    readable = bool(select.select([sock], [], [], wait)[0])
            except (OSError, ValueError):
                return time.perf_counter() - start, False
            if not readable:
                continue
            try:
                chunk = sock.recv(4096)
            except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                continue
            except Exception:
                return time.perf_counter() - start, False
            if not chunk:
                return time.perf_counter() - start, False
            buf += chunk
            if b"421" in buf or b"426" in buf:
                return time.perf_counter() - start, False

    def test_connection_limits_audit(self, creds_post: Creds | None) -> ConnLimitsAuditResult:
        """Connection count, refusal backoff, idle time, and FTP PASV allocation."""
        count = max(1, int(getattr(self.args, "conn_limit_count", None) or self._CONN_COUNT_DEFAULT))
        cap = float(getattr(self.args, "conn_limit_duration", None) or self._CONN_DURATION_DEFAULT)
        if cap <= 0:
            cap = self._CONN_DURATION_DEFAULT
        threads = max(1, int(getattr(self.args, "threads", None) or 1))
        show = not self.use_json and sys.stdout.isatty()
        live_dirty = False
        print_lock = threading.Lock()

        def _end_live() -> None:
            nonlocal live_dirty
            if not live_dirty:
                return
            with print_lock:
                if live_dirty:
                    sys.stdout.write("\033[2K\r")
                    sys.stdout.flush()
                    live_dirty = False

        def _write_live(text: str) -> None:
            nonlocal live_dirty
            if not show:
                return
            line = get_colored_text(f"    {text}", "ADDITIONS")
            with print_lock:
                sys.stdout.write(f"\033[2K\r{line}")
                sys.stdout.flush()
                live_dirty = True

        def _vv(msg: str) -> None:
            nonlocal live_dirty
            with print_lock:
                if live_dirty and bool(getattr(self.args, "debug", False)):
                    sys.stdout.write("\033[2K\r")
                    sys.stdout.flush()
                    live_dirty = False
            self._dbg(msg)

        def _close_all(rows: list) -> None:
            for ftp in rows:
                try:
                    ftp.close()
                except Exception:
                    pass
            rows.clear()

        if self.args.tls:
            crypto_mode = "implicit_tls"
        elif self.args.starttls:
            crypto_mode = "starttls"
        else:
            crypto_mode = "plain"

        held: list[ftplib.FTP] = []
        est_err = est_disc = est_timeout = 0
        first_err: str | None = None
        connected = 0
        pasv_pre = ConnLimitsPasvSpam(0, 0, 0, 0, None, None)
        pasv_post: ConnLimitsPasvSpam | None = None
        idle_pre_r = ConnLimitsIdleProbe(False, 0.0, False, "not run")
        idle_post_r: ConnLimitsIdleProbe | None = None
        slow_r = ConnLimitsSlowAuth(False, 0.0, None, None, "not used")
        risk: list[str] = []
        duration_warned = False

        try:
            _vv("Connection limits test")
            _vv(
                f"Target {self.args.target.ip}:{self.args.target.port} — up to {count} parallel "
                f"sessions ({threads} thread{'s' if threads != 1 else ''}), idle wait {cap:.0f}s."
            )
            _write_live("Connected: 0")

            def _open_one(idx: int) -> tuple[int, ftplib.FTP | None, BaseException | None]:
                try:
                    return idx, self.connect(), None
                except Exception as exc:
                    return idx, None, exc

            def _fail_kind(exc: BaseException) -> tuple[str, str]:
                cause = exc.__cause__ or exc
                # ftplib raises bare EOFError when the peer closes before a full banner line.
                if isinstance(cause, EOFError):
                    return "disconnect", "peer closed connection"
                detail = str(cause).strip() or type(cause).__name__
                if isinstance(cause, (socket.timeout, TimeoutError)):
                    return "timeout", detail
                msg = detail.lower()
                if "timed out" in msg or "timeout" in msg:
                    return "timeout", detail
                if isinstance(cause, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
                    return "disconnect", detail
                if any(k in msg for k in ("refused", "reset", "closed", "broken pipe", "aborted", "421", "too many", "eof")):
                    return "disconnect", detail
                return "error", detail

            workers = min(threads, count)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_open_one, i) for i in range(1, count + 1)]
                for fut in as_completed(futures):
                    idx, ftp, exc = fut.result()
                    if ftp is not None:
                        held.append(ftp)
                        _write_live(f"Connected: {len(held)}")
                        continue
                    kind, detail = _fail_kind(exc or OSError("connect failed"))
                    if first_err is None:
                        first_err = detail
                    if kind == "timeout":
                        est_timeout += 1
                    elif kind == "disconnect":
                        est_disc += 1
                    else:
                        est_err += 1
                    _vv(f"Connection #{idx} failed — {kind} ({detail})")
            connected = len(held)
            dropped = 0
            for ftp in held:
                sock = getattr(ftp, "sock", None)
                if sock is None:
                    dropped += 1
                    continue
                try:
                    sock.setblocking(False)
                    peeked = sock.recv(1, socket.MSG_PEEK)
                    sock.setblocking(True)
                    if peeked == b"":
                        dropped += 1
                except BlockingIOError:
                    try:
                        sock.setblocking(True)
                    except Exception:
                        pass
                except Exception:
                    dropped += 1
            _end_live()
            _vv(f"Ramp-up: {connected}/{count} connections established.")
            if not self.use_json:
                self.out(f"Established {connected} connections", "TITLE", indent=4)
                self.out(f"Errors {est_err} connections", "TITLE", indent=4)
                self.out(f"Refused at connect {est_disc} connections", "TITLE", indent=4)
                self.out(f"Timeouts during connecting {est_timeout}", "TITLE", indent=4)
                self.out(f"Dropped while idle {dropped} connections", "TITLE", indent=4)
                self._connlim_streamed = True
            if connected <= 0:
                self._connlim_line(
                    "Could not open any connection. Connection limit was not tested.",
                    "WARNING",
                )
            elif count <= self._CONN_COUNT_THRESHOLD and connected >= count:
                self._connlim_line(
                    f"Cannot determine connection limit (count too low, Recommended > {self._CONN_COUNT_THRESHOLD})",
                    "WARNING",
                )
            elif connected > self._CONN_COUNT_THRESHOLD:
                self._connlim_line(f"Connection limit > {self._CONN_COUNT_THRESHOLD}", "VULN")
                risk.append(f"Connection limit > {self._CONN_COUNT_THRESHOLD}")
            else:
                self._connlim_line(f"Connection limit ≤ {self._CONN_COUNT_THRESHOLD}", "NOTVULN")

            if 0 < connected < count:
                start_rl = time.perf_counter()
                banned_for = cap
                exceeded_ban = True
                _write_live("Ban / backoff window: 00:00")
                while True:
                    elapsed = time.perf_counter() - start_rl
                    if elapsed >= cap:
                        break
                    _write_live(
                        f"Ban / backoff window: {int(elapsed // 60):02d}:{int(elapsed % 60):02d}"
                    )
                    try:
                        probe = self.connect()
                        banned_for = time.perf_counter() - start_rl
                        exceeded_ban = False
                        try:
                            probe.quit()
                        except Exception:
                            probe.close()
                        break
                    except Exception:
                        time.sleep(0.5)
                _end_live()
                if exceeded_ban:
                    self._connlim_line(f"Reconnect blocked for {int(cap)}s+ after refusal", "NOTVULN")
                elif banned_for < self._CONN_BAN_MIN:
                    self._connlim_line("Ban/backoff window shorter than 30s", "VULN")
                    risk.append("Ban/backoff window shorter than 30s")
                else:
                    self._connlim_line("Reconnect allowed after ban", "NOTVULN")

            if connected > 0:
                pasv_pre = self._conn_limits_pasv_pre_auth_session(self._CONN_PASV_ATTEMPTS)
                _vv(
                    f"PASV before login: 227={pasv_pre.reply227} "
                    f"530={pasv_pre.reply530} other={pasv_pre.reply_other}"
                )
                if _conn_limits_pasv_pre_suspect(pasv_pre):
                    self._connlim_line(
                        "PASV before login is not limited (allocates data ports)",
                        "VULN",
                    )
                    risk.append("PASV before login is not limited (allocates data ports)")

                idle_ftp = None
                try:
                    idle_ftp = self.connect()
                    elapsed, exceeded = self._conn_limits_watch_idle(
                        idle_ftp,
                        cap,
                        lambda sec: _write_live(
                            f"Pre-auth idle: {int(sec // 60):02d}:{int(sec % 60):02d}"
                        ),
                    )
                except Exception as exc:
                    elapsed, exceeded = 0.0, False
                    _vv(f"Pre-auth idle: connect failed — {exc}")
                finally:
                    if idle_ftp is not None:
                        try:
                            idle_ftp.close()
                        except Exception:
                            pass
                _end_live()
                state = "still open" if exceeded else "closed"
                _vv(f"Pre-auth idle: {state} after {elapsed:.0f}s")
                idle_pre_r = ConnLimitsIdleProbe(True, elapsed, not exceeded, state)
                if self._connlim_idle_line(
                    "Pre-auth idle timeout", elapsed, exceeded, self._CONN_PREAUTH_IDLE_OK, cap
                ):
                    self._connlim_line(
                        f"Duration too low to evaluate idle timeouts (Recommended > {int(self._CONN_DURATION_RECOMMENDED)})",
                        "WARNING",
                    )
                    duration_warned = True
                if not exceeded and elapsed <= self._CONN_PREAUTH_IDLE_OK:
                    pass
                elif exceeded and elapsed > self._CONN_PREAUTH_IDLE_OK:
                    risk.append(f"Pre-auth idle timeout: {int(round(elapsed))}s")

            if creds_post is not None and connected > 0:
                accepted = 0
                stopped = False
                _write_live("Authenticated sessions: 0")
                auth_held: list[ftplib.FTP] = []
                for _ in range(self._CONN_AUTH_PARALLEL_MAX):
                    time.sleep(0.15)
                    try:
                        aim = self.connect()
                        aim.login(creds_post.user, creds_post.passw)
                        auth_held.append(aim)
                        accepted += 1
                        _write_live(f"Authenticated sessions: {accepted}")
                    except Exception:
                        stopped = True
                        break
                _end_live()
                _close_all(auth_held)
                _vv(f"Authenticated sessions: {accepted}")
                if accepted >= self._CONN_AUTH_VULN and not stopped:
                    self._connlim_line(
                        f"No per-account session limit ({accepted} parallel logins accepted)",
                        "VULN",
                    )
                    risk.append(f"No per-account session limit ({accepted} parallel logins accepted)")
                elif stopped and accepted == 0:
                    self._connlim_line("LOGIN failed — check credentials or account lockout", "NOTVULN")
                elif stopped:
                    self._connlim_line("Per-account session limit is enforced", "NOTVULN")
                else:
                    self._connlim_line("Per-account session count below threshold", "NOTVULN")

                if accepted > 0:
                    pasv_post = self._conn_limits_pasv_post_auth_session(
                        creds_post, self._CONN_PASV_ATTEMPTS
                    )
                    _vv(
                        f"PASV after login: 227={pasv_post.reply227} "
                        f"530={pasv_post.reply530} other={pasv_post.reply_other}"
                    )
                    if _conn_limits_pasv_post_suspect(pasv_post):
                        self._connlim_line("PASV after login is not limited", "VULN")
                        risk.append("PASV after login is not limited")
                    elif pasv_post.error and self._ftp_text_is_unconfirmed(pasv_post.error):
                        self._connlim_line("PASV after login was not confirmed", "WARNING")
                    else:
                        self._connlim_line("PASV after login is limited", "NOTVULN")

                    post_ftp = None
                    try:
                        post_ftp = self.connect()
                        post_ftp.login(creds_post.user, creds_post.passw)
                        elapsed_p, exceeded_p = self._conn_limits_watch_idle(
                            post_ftp,
                            cap,
                            lambda sec: _write_live(
                                f"Post-login idle: {int(sec // 60):02d}:{int(sec % 60):02d}"
                            ),
                        )
                    except Exception as exc:
                        elapsed_p, exceeded_p = 0.0, False
                        _vv(f"Post-login idle: failed — {exc}")
                    finally:
                        if post_ftp is not None:
                            try:
                                post_ftp.close()
                            except Exception:
                                pass
                    _end_live()
                    state_p = "still open" if exceeded_p else "closed"
                    _vv(f"Post-login idle: {state_p} after {elapsed_p:.0f}s")
                    note = "NOOP succeeded after idle window (weak idle kick)" if exceeded_p else state_p
                    idle_post_r = ConnLimitsIdleProbe(True, elapsed_p, not exceeded_p, note)
                    if self._connlim_idle_line(
                        "Post-login idle timeout",
                        elapsed_p,
                        exceeded_p,
                        self._CONN_POST_IDLE_OK,
                        cap,
                    ) and not duration_warned:
                        self._connlim_line(
                            f"Duration too low to evaluate idle timeouts (Recommended > {int(self._CONN_DURATION_RECOMMENDED)})",
                            "WARNING",
                        )
                    if exceeded_p and elapsed_p > self._CONN_POST_IDLE_OK:
                        risk.append(f"Post-login idle timeout: {int(round(elapsed_p))}s")
        finally:
            _end_live()
            _close_all(held)

        parallel = ConnLimitsParallelOutcome(
            attempted=count,
            succeeded=connected,
            failed=max(0, count - connected),
            error_samples=(first_err[:240],) if first_err else (),
        )
        detail = "; ".join(risk) if risk else "No insufficient connection limit in this run."
        return ConnLimitsAuditResult(
            crypto_mode=crypto_mode,
            parallel=parallel,
            sequential=ConnLimitsSequentialOutcome(0, 0, 0, 0.0, ()),
            pasv_pre_auth=pasv_pre,
            pasv_post_auth=pasv_post,
            idle_pre_auth=idle_pre_r,
            slow_auth=slow_r,
            idle_post_auth=idle_post_r,
            limits_insufficient_suspected=bool(risk),
            risk_factors=tuple(risk),
            detail=detail,
        )

    _CHROOT_STRONG_CWD_PATHS = frozenset(
        {
            "/etc",
            "/root",
            "/proc",
            "/sys",
            "/var/log",
            "/var/www",
            "/srv",
            "/dev",
            "/boot",
            "/bin",
            "/sbin",
            "/usr",
            "/Users",
            "/private/etc",
            "/usr/home",
        }
    )
    _CHROOT_DOTDOT_MAX_STEPS = 32
    _CHROOT_REL_STEPS = 8

    @staticmethod
    def _chroot_norm_pwd(p: str) -> str:
        s = (p or "").strip().strip('"').strip("'")
        if not s:
            return "/"
        return posixpath.normpath(s.replace("\\", "/"))

    @staticmethod
    def _chroot_strict_ancestor(ancestor: str, descendant: str) -> bool:
        a = FtpEngine._chroot_norm_pwd(ancestor)
        d = FtpEngine._chroot_norm_pwd(descendant)
        if a == d:
            return False
        if a == "/":
            return d != "/"
        base = a.rstrip("/")
        return d.startswith(base + "/")

    def _chroot_cwd_landed(self, path: str, row: ChrootCwdProbeRow) -> bool:
        """CWD reached the path only when PWD afterwards is that path."""
        if not row.success or not row.pwd_after:
            return False
        return self._chroot_norm_pwd(row.pwd_after) == self._chroot_norm_pwd(path)

    def _chroot_poc_text(self, pairs: tuple[tuple[str, str], ...] | list[tuple[str, str]]) -> str:
        """PoC envelope. A multiline reply keeps the proving 2xx line marked."""
        cleaned: list[tuple[str, str]] = []
        for send, recv in pairs:
            if not send or not recv or not self._ftp_server_reply(recv):
                continue
            text = self._chroot_reply_text(recv)
            lines = [line for line in text.split("\n") if line.strip()]
            if not lines:
                continue
            if len(lines) > 1 and not any("**" in line for line in lines):
                for index in range(len(lines) - 1, -1, -1):
                    if lines[index].startswith("2"):
                        lines[index] = f"**{lines[index]}**"
                        break
                else:
                    lines[-1] = f"**{lines[-1]}**"
            cleaned.append((send, "\n".join(lines)))
        if not cleaned:
            return ""
        return format_poc(*cleaned)

    @staticmethod
    def _chroot_reply_text(*parts: str | None) -> str:
        lines: list[str] = []
        for part in parts:
            text = str(part or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
            for line in text.split("\n"):
                if line.strip():
                    lines.append(line.strip())
        return "\n".join(lines)

    @staticmethod
    def _chroot_path_from_257(reply: str) -> str:
        try:
            return ftplib.parse257(reply) or ""
        except Exception:
            return ""

    def _chroot_probe_cwd_fresh(self, creds: Creds, path: str, probe_id: str) -> ChrootCwdProbeRow:
        ftp = self.connect()
        command = f"CWD {path}"
        try:
            ftp.login(creds.user, creds.passw)
            try:
                reply = ftp.voidcmd(command)
            except Exception as e:
                text = str(e).strip()[:400]
                self._ftp_vv_io(command, text)
                return ChrootCwdProbeRow(probe_id, path, False, None, text, command, text, None)
            self._ftp_vv_io(command, reply)
            try:
                pwd_reply = ftp.voidcmd("PWD")
            except Exception as e:
                text = str(e).strip()[:400]
                self._ftp_vv_io("PWD", text)
                return ChrootCwdProbeRow(probe_id, path, False, None, text, command, reply, None)
            self._ftp_vv_io("PWD", pwd_reply)
            landed = self._chroot_path_from_257(pwd_reply)
            return ChrootCwdProbeRow(probe_id, path, True, landed or None, None, command, reply, pwd_reply)
        except Exception as e:
            text = str(e).strip()[:400]
            self._ftp_vv_io(command, text)
            return ChrootCwdProbeRow(probe_id, path, False, None, text, command, text, None)
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _chroot_rel_path(self, tail: str) -> str:
        return ("../" * self._CHROOT_REL_STEPS) + tail.lstrip("/")

    _CHROOT_DEFAULT_USERS = (
        "root", "admin", "administrator", "test", "user",
        "ftp", "ftpuser", "www-data", "guest", "john", "jane",
    )
    _CHROOT_WINDOWS_CWD_PATHS = (
        ("win_c", "C:\\"),
        ("win_windows", "C:\\Windows"),
        ("win_system32", "C:\\Windows\\System32"),
        ("win_users", "C:\\Users"),
        ("win_progfiles", "C:\\Program Files"),
        ("win_inetpub", "C:\\inetpub"),
        ("win_docs", "C:\\Documents and Settings"),
        ("win_public", "C:\\Users\\Public"),
        ("win_hosts_dir", "C:\\Windows\\System32\\drivers\\etc"),
        ("win_c_fwd", "C:/Windows"),
        ("win_users_fwd", "C:/Users"),
        ("win_backslash_root", "\\"),
        ("win_dotdot", "..\\..\\..\\..\\..\\..\\..\\"),
        ("win_mixed", "..\\../..\\../Windows"),
    )
    _CHROOT_WINDOWS_RETR_PATHS = (
        "C:\\Windows\\win.ini",
        "C:\\Windows\\system.ini",
        "C:\\WINNT\\win.ini",
        "C:\\WINNT\\system.ini",
        "C:\\boot.ini",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "C:\\inetpub\\wwwroot\\web.config",
        "C:/Windows/win.ini",
        "C:/Windows/system.ini",
        "C:/boot.ini",
        "C:/Windows/System32/drivers/etc/hosts",
        "..\\..\\..\\..\\..\\..\\..\\Windows\\win.ini",
        "..\\..\\..\\..\\..\\..\\..\\Windows\\system.ini",
        "..\\..\\..\\..\\..\\..\\..\\boot.ini",
        "..\\..\\..\\..\\..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts",
        "../../../../../../../../Windows/win.ini",
        "../../../../../../../../Windows/system.ini",
    )
    # OWASP path-traversal bypasses plus files that are not the Linux passwd/shadow pair.
    _CHROOT_EXTRA_RETR = (
        "/etc/group",
        "/private/etc/passwd",
        "%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
        "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc/passwd",
        "..%5c..%5c..%5c..%5c..%5c..%5c..%5c..%5cWindows%5cwin.ini",
    )

    def _chroot_target_users(self) -> list[str]:
        """Users whose directories to probe: the -U/--users wordlist, else a built-in list.

        Login (-u/-p or -A) is separate; -u is not used here.
        """
        raw = text_or_file(None, getattr(self.args, "users", None))
        out: list[str] = []
        seen: set[str] = set()
        for name in raw:
            name = str(name).strip()
            if name and name not in seen:
                seen.add(name)
                out.append(name)
        if not out:
            out = list(self._CHROOT_DEFAULT_USERS)
        return out

    def _chroot_base_path(self) -> str:
        """Base directory that holds the user homes (-pt/--path, default /home)."""
        raw = getattr(self.args, "access_path", None)
        if not raw:
            return "/home"
        return self._chroot_norm_pwd(raw)

    @staticmethod
    def _chroot_resolve(login_pwd: str, target: str) -> str:
        """Where ``target`` lands when the session starts in ``login_pwd``. ``..`` at ``/`` stays inside it."""
        login_n = FtpEngine._chroot_norm_pwd(login_pwd)
        raw = (target or "").replace("\\", "/").strip()
        if not raw:
            return login_n
        if raw.startswith("/"):
            return FtpEngine._chroot_norm_pwd(raw)
        return FtpEngine._chroot_norm_pwd(posixpath.join(login_n, raw))

    @staticmethod
    def _chroot_outside_login(login_pwd: str, landed: str) -> bool:
        """True when ``landed`` is above the login directory. A child of it, including a same-named folder, stays inside."""
        landed_n = FtpEngine._chroot_norm_pwd(landed)
        login_n = FtpEngine._chroot_norm_pwd(login_pwd)
        if not landed_n.startswith("/") or landed_n == login_n or login_n == "/":
            return False
        return not landed_n.startswith(login_n.rstrip("/") + "/")

    def _chroot_stor_user(
        self, creds: Creds, target: str, login_pwd: str
    ) -> tuple[bool, bool, bool, str | None, str | None]:
        """STOR a throwaway file at ``target`` and remove it.

        A 226 is a cross-user write only when the file is not in the login directory
        and ``SIZE`` confirms it at the path outside that directory. A folder inside
        the login tree that happens to match the username is not a breakout.

        Returns (success, created_in_current_dir, created_outside, reply, error).
        """
        ftp = self.connect()
        command = f"STOR {target}"
        resolved = self._chroot_resolve(login_pwd, target)
        basename = posixpath.basename(resolved) or "ptsrvtester_probe"
        try:
            ftp.login(creds.user, creds.passw)
            try:
                ftp.voidcmd("TYPE I")
            except Exception as e:
                self._ftp_vv_io("TYPE I", str(e).strip()[:200])
            try:
                reply = str(ftp.storbinary(command, BytesIO(b"ptsrvtester\n")) or "").strip()
                self._ftp_vv_io(command, reply)
            except Exception as e:
                text = str(e).strip()[:400]
                self._ftp_vv_io(command, text)
                return False, False, False, None, text
            created_in_cwd = False
            try:
                size_reply = ftp.sendcmd(f"SIZE {basename}")
                self._ftp_vv_io(f"SIZE {basename}", size_reply)
                if size_reply[:3] == "213":
                    created_in_cwd = True
            except Exception as e:
                self._ftp_vv_io(f"SIZE {basename}", str(e).strip()[:200])
            created_outside = False
            if not created_in_cwd and self._chroot_outside_login(login_pwd, resolved):
                try:
                    size_reply = ftp.sendcmd(f"SIZE {resolved}")
                    self._ftp_vv_io(f"SIZE {resolved}", size_reply)
                    created_outside = size_reply[:3] == "213"
                except Exception as e:
                    self._ftp_vv_io(f"SIZE {resolved}", str(e).strip()[:200])
            cleanup = [target]
            if resolved not in cleanup:
                cleanup.append(resolved)
            if created_in_cwd and basename not in cleanup:
                cleanup.append(basename)
            for dele in cleanup:
                try:
                    dreply = ftp.sendcmd(f"DELE {dele}")
                    self._ftp_vv_io(f"DELE {dele}", dreply)
                except Exception as e:
                    self._ftp_vv_io(f"DELE {dele}", str(e).strip()[:200])
            return True, created_in_cwd, created_outside, reply, None
        except Exception as e:
            return False, False, False, None, str(e).strip()[:400]
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _chroot_cross_user_probes(
        self, creds: Creds, base_path: str, login_pwd: str
    ) -> tuple[list["ChrootUserProbeRow"], bool, bool]:
        """For every target user try CWD [base]/[user], CWD ../[user] and STOR into both."""
        login_user = (creds.user or "").strip()
        login_n = self._chroot_norm_pwd(login_pwd)
        base_n = base_path.rstrip("/") or ""
        rows: list[ChrootUserProbeRow] = []
        cross_cwd = False
        cross_write = False
        for user in self._chroot_target_users():
            is_self = bool(login_user) and user == login_user
            abs_target = self._chroot_norm_pwd(f"{base_n}/{user}")

            cr = self._chroot_probe_cwd_fresh(creds, abs_target, f"user_abs_{user}")
            abs_out = bool(
                self._chroot_cwd_landed(abs_target, cr)
                and self._chroot_outside_login(login_n, cr.pwd_after or "")
                and not is_self
            )
            if abs_out:
                cross_cwd = True
            self._chroot_result(
                abs_target,
                hit=abs_out,
                error=None if cr.success else cr.error_or_reply,
            )
            rows.append(ChrootUserProbeRow(
                user, "cwd_abs", abs_target, bool(cr.success), abs_out,
                command=cr.command, reply=cr.reply, pwd_reply=cr.pwd_reply,
                error=None if cr.success else cr.error_or_reply,
            ))

            rel_cwd = f"../{user}"
            rr = self._chroot_probe_cwd_fresh(creds, rel_cwd, f"user_rel_{user}")
            rel_landed = self._chroot_norm_pwd(rr.pwd_after) if rr.pwd_after else ""
            rel_out = bool(
                rr.success
                and rel_landed
                and posixpath.basename(rel_landed) == user
                and self._chroot_outside_login(login_n, rel_landed)
                and not is_self
            )
            if rel_out:
                cross_cwd = True
            self._chroot_result(
                rel_cwd,
                hit=rel_out,
                error=None if rr.success else rr.error_or_reply,
            )
            rows.append(ChrootUserProbeRow(
                user, "cwd_rel", rel_cwd, bool(rr.success), rel_out,
                command=rr.command, reply=rr.reply, pwd_reply=rr.pwd_reply,
                error=None if rr.success else rr.error_or_reply,
            ))

            rnd = secrets.token_hex(6) + ".txt"
            abs_stor = f"{abs_target}/{rnd}"
            s_ok, s_cwd, s_out, s_reply, s_err = self._chroot_stor_user(creds, abs_stor, login_n)
            s_out = bool(s_ok and s_out and not is_self)
            if s_out:
                cross_write = True
            self._chroot_result(abs_stor, hit=s_out, error=s_err)
            rows.append(ChrootUserProbeRow(
                user, "stor_abs", abs_stor, bool(s_ok), s_out,
                created_in_cwd=bool(s_cwd), command=f"STOR {abs_stor}",
                reply=s_reply, error=s_err,
            ))

            rel_stor = f"../{user}/{rnd}"
            r_ok, r_cwd, r_out, r_reply, r_err = self._chroot_stor_user(creds, rel_stor, login_n)
            r_out = bool(r_ok and r_out and not is_self)
            if r_out:
                cross_write = True
            self._chroot_result(rel_stor, hit=r_out, error=r_err)
            rows.append(ChrootUserProbeRow(
                user, "stor_rel", rel_stor, bool(r_ok), r_out,
                created_in_cwd=bool(r_cwd), command=f"STOR {rel_stor}",
                reply=r_reply, error=r_err,
            ))
        return rows, cross_cwd, cross_write

    def _chroot_windows_probes(self, creds: Creds) -> tuple["ChrootWindowsProbeRow", ...]:
        """Windows-oriented path probes (drive letters, backslashes). A hit means the
        server honoured a Windows host path instead of confining the session."""
        rows: list[ChrootWindowsProbeRow] = []
        for kind, path in self._CHROOT_WINDOWS_CWD_PATHS:
            r = self._chroot_probe_cwd_fresh(creds, path, kind)
            hit = bool(r.success)
            rows.append(ChrootWindowsProbeRow(
                "cwd", path, hit, command=r.command, reply=r.reply,
                pwd_reply=r.pwd_reply, error=None if hit else r.error_or_reply,
            ))
            self._chroot_result(path, hit=hit, error=None if hit else r.error_or_reply)
        for path in self._CHROOT_WINDOWS_RETR_PATHS:
            ok, err, _sz, rep = self._chroot_probe_retr_fresh(creds, path)
            rows.append(ChrootWindowsProbeRow(
                "retr", path, bool(ok), command="RETR " + path,
                reply=rep, error=None if ok else err,
            ))
            self._chroot_result(path, hit=bool(ok), error=None if ok else err)
        return tuple(rows)

    @staticmethod
    def _chroot_write_outside(login_pwd: str, landed: str, name: str) -> bool:
        """True when the created directory is above the login directory. A relative reply stays inside it."""
        landed_n = FtpEngine._chroot_norm_pwd(landed)
        if posixpath.basename(landed_n) != name or not landed_n.startswith("/"):
            return False
        login_n = FtpEngine._chroot_norm_pwd(login_pwd)
        if login_n == "/" or landed_n == login_n:
            return False
        return not landed_n.startswith(login_n.rstrip("/") + "/")

    def _chroot_probe_retr_fresh(self, creds: Creds, path: str) -> tuple[bool, str | None, int, str | None]:
        """RETR the path and discard the body. Success is a completed transfer. The last value is the server reply."""
        ftp = self.connect()
        command = "RETR " + path
        try:
            ftp.login(creds.user, creds.passw)
            try:
                ftp.voidcmd("TYPE I")
            except Exception as e:
                text = str(e).strip()[:240]
                self._ftp_vv_io("TYPE I", text)
                return False, text, 0, None
            try:
                if ftp.passiveserver:
                    host, port = ftp.makepasv()
                    conn = socket.create_connection(
                        (host, port), ftp.timeout, source_address=ftp.source_address
                    )
                    try:
                        opening = ftp.sendcmd(command)
                        if opening[:1] == "2":
                            opening = ftp.getresp()
                        if opening[:1] != "1":
                            raise ftplib.error_reply(opening)
                    except Exception:
                        conn.close()
                        raise
                else:
                    conn, _size = ftp.ntransfercmd(command)
                    opening = str(getattr(ftp, "lastresp", "") or "")
            except Exception as e:
                text = str(e).strip()[:240]
                self._ftp_vv_io(command, text)
                return False, text, 0, None
            total = 0
            try:
                while True:
                    chunk = conn.recv(8192)
                    if not chunk:
                        break
                    total += len(chunk)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            try:
                done = ftp.voidresp()
            except Exception as e:
                text = str(e).strip()[:240]
                self._ftp_vv_io(command, self._chroot_reply_text(opening, text))
                return False, text, total, None
            reply = self._chroot_reply_text(opening, done)
            self._ftp_vv_io(command, reply)
            return True, None, total, reply or None
        except Exception as e:
            text = str(e).strip()[:240]
            self._ftp_vv_io(command, text)
            return False, text, 0, None
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _chroot_rmd_probe(self, creds: Creds, paths: list[str], name: str) -> bool:
        targets: list[str] = []
        for path in paths:
            if not path:
                continue
            if posixpath.basename(self._chroot_norm_pwd(path)) != name:
                continue
            if path not in targets:
                targets.append(path)
        if not targets:
            return False
        ftp = self.connect()
        try:
            ftp.login(creds.user, creds.passw)
            for path in targets:
                command = f"RMD {path}"
                try:
                    reply = ftp.voidcmd(command)
                    self._ftp_vv_io(command, reply)
                    return True
                except Exception as e:
                    self._ftp_vv_io(command, str(e).strip()[:400])
            return False
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _chroot_probe_mkd_escape(self, creds: Creds, login_pwd: str) -> tuple[bool, tuple[tuple[str, str], ...]]:
        """MKD a throwaway directory via ../ into a world-writable temp dir. Remove it.
        A plain user cannot write to filesystem root, so the escape target is /tmp.
        A line is printed only when it landed outside the login directory."""
        name = ".ptsrvtester_probe_" + secrets.token_hex(4)
        rel = self._chroot_rel_path("tmp/" + name)
        mkd_command = f"MKD {rel}"
        cwd_command = f"CWD {rel}"
        ftp = self.connect()
        created = False
        outside = False
        landed: str | None = None
        proofs: list[tuple[str, str]] = []
        try:
            ftp.login(creds.user, creds.passw)
            try:
                mkd_reply = ftp.voidcmd(mkd_command)
                created = True
                self._ftp_vv_io(mkd_command, mkd_reply)
                parsed = self._chroot_path_from_257(mkd_reply)
                if parsed:
                    landed = parsed
                proofs.append((mkd_command, mkd_reply))
            except Exception as e:
                text = str(e).strip()[:400]
                self._ftp_vv_io(mkd_command, text)
                self._chroot_result(rel, hit=False, error=text)
                return False, ()
            try:
                cwd_reply = ftp.voidcmd(cwd_command)
                self._ftp_vv_io(cwd_command, cwd_reply)
                pwd_reply = ftp.voidcmd("PWD")
                self._ftp_vv_io("PWD", pwd_reply)
                pwd_now = self._chroot_path_from_257(pwd_reply)
                proofs.append((cwd_command, cwd_reply))
                proofs.append(("PWD", pwd_reply))
                if pwd_now and self._chroot_write_outside(login_pwd, pwd_now, name):
                    outside = True
                    landed = pwd_now
            except Exception as e:
                self._ftp_vv_io(cwd_command, str(e).strip()[:400])
            if landed and self._chroot_write_outside(login_pwd, landed, name):
                outside = True
        finally:
            try:
                ftp.close()
            except Exception:
                pass
        self._chroot_result(rel, hit=outside)
        if not outside:
            proofs = []
        if not created:
            return False, ()
        removed = self._chroot_rmd_probe(creds, [rel, landed or ""], name)
        if not removed:
            self._chroot_line("Cleanup failed", "WARNING")
        return outside, tuple(proofs)

    def _chroot_dotdot_chain(self, creds: Creds, max_steps: int | None = None) -> ChrootDotdotResult:
        """
        Repeated CWD ... Early exit: server rejects .., PWD stops changing (at chroot/top),
        or PWD read fails. max_steps is only a safety cap for abnormal symlink loops.
        """
        cap = max_steps if max_steps is not None else self._CHROOT_DOTDOT_MAX_STEPS
        ftp = self.connect()
        p0 = ""
        p0_reply: str | None = None
        last_command: str | None = None
        last_reply: str | None = None
        pwd_final_reply: str | None = None
        try:
            ftp.login(creds.user, creds.passw)
            p0_reply = ftp.voidcmd("PWD")
            self._ftp_vv_io("PWD", p0_reply)
            p0 = self._chroot_path_from_257(p0_reply)
            last = p0
            steps = 0
            reason = "max_steps_cap"
            for _ in range(cap):
                sent = "CDUP"
                try:
                    reply = ftp.voidcmd("CDUP")
                except ftplib.error_perm as e:
                    text = str(e).strip()
                    if text[:3] == "500":
                        sent = "CWD .."
                        try:
                            reply = ftp.voidcmd(sent)
                        except ftplib.error_perm as e2:
                            self._ftp_vv_io(sent, str(e2).strip()[:400])
                            reason = "cwd_dotdot_rejected"
                            break
                        except Exception as e2:
                            self._ftp_vv_io(sent, str(e2).strip()[:400])
                            reason = f"error:{type(e2).__name__}"
                            break
                    else:
                        self._ftp_vv_io(sent, text[:400])
                        reason = "cwd_dotdot_rejected"
                        break
                except Exception as e:
                    self._ftp_vv_io(sent, str(e).strip()[:400])
                    reason = f"error:{type(e).__name__}"
                    break
                self._ftp_vv_io(sent, reply)
                try:
                    pwd_reply = ftp.voidcmd("PWD")
                except Exception as e:
                    self._ftp_vv_io("PWD", str(e).strip()[:400])
                    reason = "pwd_failed"
                    break
                self._ftp_vv_io("PWD", pwd_reply)
                pn = self._chroot_path_from_257(pwd_reply)
                if self._chroot_norm_pwd(pn) == self._chroot_norm_pwd(last):
                    reason = "pwd_unchanged"
                    break
                last = pn
                last_command = sent
                last_reply = reply
                pwd_final_reply = pwd_reply
                steps += 1
            return ChrootDotdotResult(
                steps, p0, last, reason, p0_reply, last_command, last_reply, pwd_final_reply
            )
        except Exception as e:
            return ChrootDotdotResult(0, p0 or "?", None, str(e)[:160], p0_reply)
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _chroot_line(self, text: str, bullet: str) -> None:
        if self.use_json:
            return
        self._tprint(text, bullet)
        self._chroot_streamed = True

    def _chroot_result(self, text: str, *, hit: bool, error: str | None = None) -> None:
        """One terminal line per probe. A refusal is a pass. A timeout stays unconfirmed."""
        if hit:
            bullet = "VULN"
        elif error and self._ftp_text_is_unconfirmed(error):
            bullet = "WARNING"
        else:
            bullet = "NOTVULN"
        self._chroot_line(text, bullet)

    def test_chroot_audit(self, creds: Creds) -> ChrootAuditResult:
        """PTL-SVC-FTP-CHROOT: CWD to host-like paths, .. chain, RETR of passwd/shadow, MKD via ../."""
        ftp0 = self.connect()
        pwd_initial: str
        try:
            ftp0.login(creds.user, creds.passw)
            pwd_reply = ftp0.voidcmd("PWD")
            self._ftp_vv_io("PWD", pwd_reply)
            pwd_initial = self._chroot_path_from_257(pwd_reply)
            if not pwd_initial:
                pwd_initial = ftp0.pwd()
        finally:
            try:
                ftp0.close()
            except Exception:
                pass

        base_probes: list[tuple[str, str]] = [
            ("slash", "/"),
            ("etc", "/etc"),
            ("root_dir", "/root"),
            ("home", "/home"),
            ("proc", "/proc"),
            ("sys", "/sys"),
            ("var_log", "/var/log"),
            ("var_www", "/var/www"),
            ("srv", "/srv"),
            ("dev", "/dev"),
            ("bin", "/bin"),
            ("sbin", "/sbin"),
            ("usr", "/usr"),
            ("boot", "/boot"),
            ("tmp", "/tmp"),
            ("macos_users", "/Users"),
            ("macos_private_etc", "/private/etc"),
            ("bsd_usr_home", "/usr/home"),
        ]

        rows: list[ChrootCwdProbeRow] = []
        confirmed = False
        extra_cwd_hits: list[str] = []
        for pid, pth in base_probes:
            row = self._chroot_probe_cwd_fresh(creds, pth, pid)
            rows.append(row)
            if row.success or not self._ftp_text_is_unconfirmed(row.error_or_reply):
                confirmed = True
            landed = self._chroot_cwd_landed(pth, row)
            if pth in self._CHROOT_STRONG_CWD_PATHS or pth == "/home":
                hit = landed
            else:
                hit = bool(landed and self._chroot_outside_login(pwd_initial, row.pwd_after or ""))
                if hit:
                    extra_cwd_hits.append(pth)
            self._chroot_result(pth, hit=hit, error=None if row.success else row.error_or_reply)

        dot = self._chroot_dotdot_chain(creds)
        pwd0n = self._chroot_norm_pwd(pwd_initial)
        pwd_fn = self._chroot_norm_pwd(dot.pwd_final or pwd_initial)
        dotdot_escape = False
        if dot.steps_ok > 0 and dot.pwd_final and pwd0n and pwd_fn:
            if self._chroot_strict_ancestor(pwd_fn, pwd0n) and pwd_fn != "/":
                dotdot_escape = True
        dot_error = dot.stopped_reason if (
            (dot.stopped_reason or "").startswith("error:")
            or dot.stopped_reason == "pwd_failed"
            or self._ftp_text_is_unconfirmed(dot.stopped_reason)
        ) else None
        self._chroot_result("..", hit=dotdot_escape, error=dot_error)

        home_parent_ok = any(self._chroot_cwd_landed("/home", r) for r in rows if r.path == "/home")
        home_sibling = bool(
            home_parent_ok
            and pwd0n.startswith("/home/")
            and pwd0n.rstrip("/") != "/home"
        )

        strong_hits: list[str] = []
        for r in rows:
            if self._chroot_cwd_landed(r.path, r) and r.path in self._CHROOT_STRONG_CWD_PATHS:
                strong_hits.append(r.path)

        passwd_ok, passwd_err, passwd_sz, passwd_reply = self._chroot_probe_retr_fresh(creds, "/etc/passwd")
        if passwd_ok or not self._ftp_text_is_unconfirmed(passwd_err):
            confirmed = True
        self._chroot_result("/etc/passwd", hit=passwd_ok, error=None if passwd_ok else passwd_err)
        passwd_rel = self._chroot_rel_path("etc/passwd")
        passwd_rel_ok, passwd_rel_err, passwd_rel_sz, passwd_rel_reply = self._chroot_probe_retr_fresh(
            creds, passwd_rel
        )
        if passwd_rel_ok or not self._ftp_text_is_unconfirmed(passwd_rel_err):
            confirmed = True
        self._chroot_result(passwd_rel, hit=passwd_rel_ok, error=None if passwd_rel_ok else passwd_rel_err)
        shadow_ok, shadow_err, shadow_sz, shadow_reply = self._chroot_probe_retr_fresh(creds, "/etc/shadow")
        if shadow_ok or not self._ftp_text_is_unconfirmed(shadow_err):
            confirmed = True
        self._chroot_result("/etc/shadow", hit=shadow_ok, error=None if shadow_ok else shadow_err)
        shadow_rel = self._chroot_rel_path("etc/shadow")
        shadow_rel_ok, shadow_rel_err, shadow_rel_sz, shadow_rel_reply = self._chroot_probe_retr_fresh(
            creds, shadow_rel
        )
        if shadow_rel_ok or not self._ftp_text_is_unconfirmed(shadow_rel_err):
            confirmed = True
        self._chroot_result(shadow_rel, hit=shadow_rel_ok, error=None if shadow_rel_ok else shadow_rel_err)
        extra_retr: list[tuple[str, str]] = []
        extra_targets: list[str] = []
        for path in self._CHROOT_EXTRA_RETR:
            extra_targets.append(path)
            if path.startswith("/") and "%" not in path:
                extra_targets.append(self._chroot_rel_path(path.lstrip("/")))
        seen_retr: set[str] = set()
        for path in extra_targets:
            if path in seen_retr:
                continue
            seen_retr.add(path)
            ok, err, _sz, rep = self._chroot_probe_retr_fresh(creds, path)
            if ok or not self._ftp_text_is_unconfirmed(err):
                confirmed = True
            self._chroot_result(path, hit=bool(ok), error=None if ok else err)
            if ok and rep:
                extra_retr.append((f"RETR {path}", rep))
        write_outside, mkd_proofs = self._chroot_probe_mkd_escape(creds, pwd_initial)

        base_path = self._chroot_base_path()
        user_rows, cross_cwd, cross_write = self._chroot_cross_user_probes(
            creds, base_path, pwd_initial
        )
        windows_rows = self._chroot_windows_probes(creds)
        windows_breakout = any(w.success for w in windows_rows)

        if not confirmed:
            self._chroot_line("Could not connect. Isolation was not tested.", "WARNING")
        elif not getattr(self, "_chroot_streamed", False):
            self._chroot_line("Users are isolated", "NOTVULN")

        passwd_bytes = passwd_sz if passwd_ok else passwd_rel_sz if passwd_rel_ok else None
        shadow_bytes = shadow_sz if shadow_ok else shadow_rel_sz if shadow_rel_ok else None
        broken = (
            len(strong_hits) > 0
            or passwd_ok
            or passwd_rel_ok
            or shadow_ok
            or shadow_rel_ok
            or home_parent_ok
            or write_outside
            or dotdot_escape
            or cross_cwd
            or cross_write
            or windows_breakout
            or bool(extra_retr)
            or bool(extra_cwd_hits)
        )

        parts: list[str] = []
        if strong_hits:
            parts.append(f"CWD succeeded to sensitive path(s): {', '.join(sorted(set(strong_hits)))}.")
        if extra_cwd_hits:
            parts.append(f"CWD left the login directory via {', '.join(extra_cwd_hits)}.")
        if passwd_ok or passwd_rel_ok:
            parts.append("RETR /etc/passwd returned the file.")
        if shadow_ok or shadow_rel_ok:
            parts.append("RETR /etc/shadow returned the file.")
        if cross_cwd:
            parts.append("CWD reached another user's home directory (cross-user access).")
        if cross_write:
            parts.append("STOR created a file inside another user's directory (cross-user write).")
        if windows_breakout:
            parts.append("A Windows-style path probe was honoured (Windows FTP path breakout).")
        if extra_retr:
            parts.append("A path-traversal or other-OS file probe returned a file.")
        if home_sibling:
            parts.append("CWD /home succeeded while login PWD was under /home/<user> (possible cross-user directory access).")
        elif home_parent_ok:
            parts.append("CWD /home succeeded.")
        if write_outside:
            parts.append("MKD via ../ created a directory outside the login directory.")
        if dotdot_escape:
            parts.append(
                f"Repeated CDUP reached a parent of the login directory (final PWD ~ {pwd_fn!r}, steps={dot.steps_ok})."
            )
        if not parts:
            parts.append(
                "No obvious host-level path breakout in this probe set; chroot may still use a synthetic '/' — confirm manually."
            )

        detail = " ".join(parts)
        proofs: list[tuple[str, str]] = []
        if broken:
            showed_strong = False
            for row in rows:
                if not self._chroot_cwd_landed(row.path, row):
                    continue
                strong = row.path in self._CHROOT_STRONG_CWD_PATHS
                home = row.path == "/home" and home_parent_ok
                if strong and showed_strong:
                    continue
                if not strong and not home:
                    continue
                if row.command and row.reply and self._ftp_server_reply(row.reply):
                    proofs.append((row.command, row.reply))
                if row.pwd_reply and self._ftp_server_reply(row.pwd_reply):
                    proofs.append(("PWD", row.pwd_reply))
                if strong:
                    showed_strong = True
            for row in rows:
                if row.path not in extra_cwd_hits:
                    continue
                if row.command and row.reply and self._ftp_server_reply(row.reply):
                    proofs.append((row.command, row.reply))
                if row.pwd_reply and self._ftp_server_reply(row.pwd_reply):
                    proofs.append(("PWD", row.pwd_reply))
            if dotdot_escape:
                if dot.pwd_initial_reply and self._ftp_server_reply(dot.pwd_initial_reply):
                    proofs.append(("PWD", dot.pwd_initial_reply))
                if dot.last_command and dot.last_reply and self._ftp_server_reply(dot.last_reply):
                    proofs.append((dot.last_command, dot.last_reply))
                if dot.pwd_final_reply and self._ftp_server_reply(dot.pwd_final_reply):
                    proofs.append(("PWD", dot.pwd_final_reply))
            retr_pairs = []
            if passwd_ok:
                retr_pairs.append(("RETR /etc/passwd", passwd_reply))
            elif passwd_rel_ok:
                retr_pairs.append((f"RETR {passwd_rel}", passwd_rel_reply))
            if shadow_ok:
                retr_pairs.append(("RETR /etc/shadow", shadow_reply))
            elif shadow_rel_ok:
                retr_pairs.append((f"RETR {shadow_rel}", shadow_rel_reply))
            for command, reply in retr_pairs:
                if reply and self._ftp_server_reply(reply):
                    proofs.append((command, reply))
            if write_outside:
                for command, reply in mkd_proofs:
                    if command and reply and self._ftp_server_reply(reply):
                        proofs.append((command, reply))
            for command, reply in extra_retr:
                if command and reply and self._ftp_server_reply(reply):
                    proofs.append((command, reply))
            for ur in user_rows:
                if not ur.outside or not ur.command or not ur.reply:
                    continue
                if self._ftp_server_reply(ur.reply):
                    proofs.append((ur.command, ur.reply))
                    if ur.pwd_reply and self._ftp_server_reply(ur.pwd_reply):
                        proofs.append(("PWD", ur.pwd_reply))
            for w in windows_rows:
                if not w.success or not w.command or not w.reply:
                    continue
                if self._ftp_server_reply(w.reply):
                    proofs.append((w.command, w.reply))
                    if w.pwd_reply and self._ftp_server_reply(w.pwd_reply):
                        proofs.append(("PWD", w.pwd_reply))
        return ChrootAuditResult(
            pwd_initial=pwd_initial,
            cwd_probes=tuple(rows),
            dotdot=dot,
            home_parent_accessible=home_parent_ok,
            system_paths_accessible=tuple(sorted(set(strong_hits))),
            passwd_size_ok=passwd_ok or passwd_rel_ok,
            shadow_size_ok=shadow_ok or shadow_rel_ok,
            dotdot_parent_escape_suspected=dotdot_escape,
            isolation_broken_suspected=broken,
            detail=detail,
            passwd_size_bytes=passwd_bytes,
            shadow_size_bytes=shadow_bytes,
            passwd_retr_ok=passwd_ok,
            shadow_retr_ok=shadow_ok,
            passwd_retr_relative_ok=passwd_rel_ok,
            shadow_retr_relative_ok=shadow_rel_ok,
            write_escape_ok=write_outside,
            proofs=tuple(proofs),
            base_path=base_path,
            user_probes=tuple(user_rows),
            windows_probes=tuple(windows_rows),
            cross_user_cwd_ok=cross_cwd,
            cross_user_write_ok=cross_write,
            windows_breakout_ok=windows_breakout,
        )

    @staticmethod
    def _reply_code(reply: str) -> int | None:
        r = reply.strip()
        if len(r) >= 3 and r[:3].isdigit():
            return int(r[:3])
        return None

    @staticmethod
    def _format_port_command(ip: str, port: int) -> str:
        octets = [int(x) for x in ip.split(".")]
        if len(octets) != 4 or any(x < 0 or x > 255 for x in octets):
            raise ValueError("IPv4 required for PORT")
        p1, p2 = port // 256, port % 256
        if p1 < 0 or p1 > 255 or p2 < 0 or p2 > 255:
            raise ValueError("port out of range for PORT encoding")
        return f"PORT {octets[0]},{octets[1]},{octets[2]},{octets[3]},{p1},{p2}"

    def _ftp_send_cmd(self, ftp: ftplib.FTP, cmd: str) -> str:
        try:
            resp = ftp.sendcmd(cmd)
        except ftplib.Error as e:
            resp = str(e).strip() if str(e).strip() else repr(e)
        self._ftp_vv_io(cmd, resp)
        return resp

    def _ftp_send_cmd_site_help_all_safe(self, ftp: ftplib.FTP) -> tuple[str | None, str | None]:
        """
        SITE HELP ALL can reset the TCP session or hang on some servers; never propagate.
        Returns (reply, None) on success, (None, error_message) on failure.
        """
        try:
            return self._ftp_send_cmd(ftp, "SITE HELP ALL"), None
        except (OSError, EOFError, socket.timeout, TimeoutError) as e:
            return None, f"{type(e).__name__}: {e}"
        except Exception as e:
            return None, f"{type(e).__name__}: {e}"

    def _local_control_ipv4(self, ftp: ftplib.FTP) -> str | None:
        try:
            sock = ftp.sock
            addr = sock.getsockname()[0]
            ipaddress.IPv4Address(addr)
            if str(addr) == "0.0.0.0":
                return None
            return addr
        except Exception:
            return None

    @staticmethod
    def _parse_active_audit_low_ports(spec: str) -> list[int]:
        ports: list[int] = []
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                p = int(part, 10)
            except ValueError:
                continue
            if 1 <= p < 1000:
                ports.append(p)
        return ports or [80, 443, 21]

    @staticmethod
    def _hint_pasv_preauth(code: int | None) -> str | None:
        if code == 227:
            return (
                "PASV allowed before login (informational). Hardened servers often use 530; "
                "227 is not RFC-forbidden but expands pre-auth attack surface."
            )
        if code == 530:
            return "Login required before PASV (strict / preferred policy for access control)."
        if code == 502:
            return "PASV not implemented or disabled on server."
        if code == 421:
            return "Service unavailable or control connection closing."
        if code == 504:
            return "PASV parameter not implemented."
        return None

    @staticmethod
    def _hint_port_preauth_own(code: int | None) -> str | None:
        if code == 530:
            return "Login required before PORT (expected for hardened servers)."
        if code == 200:
            return "PORT accepted before login (unusual; review server policy)."
        if code in (500, 501, 502):
            return "PORT rejected or syntax error before login."
        if code == 504:
            return "PORT parameter rejected (RFC 2577 style for bad port)."
        return None

    @staticmethod
    def _hint_port_preauth_foreign(code: int | None) -> str | None:
        if code == 200:
            return "PORT to non-client IP accepted before login (FTP bounce risk)."
        if code in (530, 500, 501, 502, 504):
            return "PORT to third-party address rejected before login (bounce mitigation)."
        return None

    @staticmethod
    def _hint_d0_list(code: int | None) -> str | None:
        if code in (150, 125):
            return (
                "Server accepted LIST without prior PASV/PORT on control trace — data phase started; "
                "client did not use ftplib auto-PASV (raw LIST)."
            )
        if code == 226:
            return "Transfer complete without explicit PASV/PORT in our capture (unusual for single reply)."
        if code == 425:
            return "Cannot open data connection — server requires explicit PASV/PORT (strict RFC-style)."
        if code in (503, 501):
            return "Bad sequence or syntax — likely requires PASV/PORT first."
        if code == 530:
            return "Not logged in or command refused."
        return None

    def _active_audit_step_verdict(
        self, s: ActiveAuditStep, aa: ActiveAuditResult
    ) -> tuple[str | None, str | None]:
        """Terminal verdict (NOTVULN / VULN / WARNING) for one active-audit step; (None, None) = omit."""
        c = s.code
        name = s.name
        phase = s.phase
        reply_l = (s.reply or "").lower()
        cmd_s = s.command or ""

        if cmd_s == "(skipped)" or name in ("port_skipped", "port_sessions"):
            note_l = (s.note or "").lower()
            if "non-ipv4" in note_l or "ipv4" in note_l:
                return "WARNING", "IPv4 required for PORT tests; audit incomplete"
            return None, None

        if phase == "preAuth":
            if name == "pasv":
                if c == 530:
                    return "NOTVULN", "Login required before PASV (strict policy)"
                if c == 227:
                    return "WARNING", "PASV allowed before login (informational attack surface)"
                if c == 502:
                    return "NOTVULN", "PASV not implemented or disabled on server"
                if c in (501, 504):
                    return "NOTVULN", "PASV not available or parameter rejected"
            if name in ("port_own_high", "port_own_1930", "port_own"):
                if c == 530:
                    return "NOTVULN", "Login required before PORT (expected for hardened servers)"
                if c == 200:
                    return "VULN", "PORT accepted before login (unusual — review policy)"
            if name == "port_foreign":
                if c == 200:
                    return "VULN", "Third-party PORT accepted before login (FTP bounce risk)"
                if c in (530, 500, 501, 502, 504):
                    return "NOTVULN", "Third-party PORT rejected before login (bounce mitigation)"

        if phase == "postAuth":
            if name == "d0_list_raw":
                if c in (425, 503, 501):
                    return "NOTVULN", "Strict RFC-style state (PASV/PORT required first)"
                if c == 530:
                    return "NOTVULN", "Login or sequence required before data channel"
            if name == "pasv_list":
                if s.reply == "ok" or c == 226:
                    return "NOTVULN", "Passive data transfer OK"
                if s.reply == "failed":
                    return "WARNING", "Passive LIST failed (see reply)"
            if name == "pasv":
                if c == 227:
                    return "NOTVULN", "Passive mode available after login"
            if name == "list_active":
                if "data transfer ok" in reply_l:
                    return "NOTVULN", "Active-mode LIST completed (data path OK)"
                if c is not None or self._ftp_server_reply(s.reply):
                    return "VULN", "Server refused the active data transfer"
                return (
                    "WARNING",
                    "Active-mode LIST was not confirmed. A timeout can also mean the tester is behind NAT or a firewall.",
                )

            if name == "port_foreign_list":
                if c == 200:
                    return "VULN", "PORT 200 to foreign IP — bounce risk (verify with capture)"
                if c in (500, 501, 502, 504, 530):
                    return "NOTVULN", "Third-party PORT rejected (bounce risk mitigated)"

            if name.startswith("port_own_low_"):
                if c in (500, 501, 502, 504, 530):
                    return "NOTVULN", "Low data port (<1024) rejected"

            if name in ("port_own_high_list", "port_own_1930_list"):
                if c == 200:
                    return "WARNING", "PORT accepted — verify data path and policy"
                if c in (500, 501, 502, 504) and "illegal" in reply_l:
                    return "NOTVULN", "PORT rejected (active mode disabled or restricted)"
                if c == 530:
                    return "NOTVULN", "PORT refused (policy)"
                if c == 500 and "illegal" not in reply_l:
                    return "NOTVULN", "PORT rejected by server"

            if name in ("port_own_high", "port_foreign", "port_low") and c is not None:
                if c == 200 and name == "port_foreign":
                    return "VULN", "Third-party PORT accepted after login (bounce risk)"
                if c == 200:
                    return "WARNING", "PORT command accepted (check follow-up behaviour)"
                if c in (500, 501, 502, 504) and "illegal" in reply_l:
                    return "NOTVULN", "PORT rejected (active mode disabled or restricted)"
                if c == 530:
                    return "NOTVULN", "PORT refused or login required"

        return None, None

    def _active_reset(self) -> None:
        self._active_policy = False
        self._active_pre = False
        self._active_post = False
        self._active_bounce = False
        self._active_steps_streamed = False

    def _active_begin(self, phase: str, name: str) -> None:
        """Section heading before this step's exchange."""
        if self.use_json:
            return
        if not getattr(self, "_active_policy", False):
            self._ptprint("Active mode policy", Out.INFO)
            self._active_policy = True
        if phase == "preAuth" and not getattr(self, "_active_pre", False):
            self._ptprint("Pre-authentication checks", Out.INFO)
            self._active_pre = True
        if phase == "postAuth" and not getattr(self, "_active_post", False):
            self._ptprint("Post-authentication checks", Out.INFO)
            self._active_post = True
        if (
            phase == "postAuth"
            and name in ("port_foreign_list", "port_foreign")
            and not getattr(self, "_active_bounce", False)
        ):
            self._ptprint("FTP bounce (foreign IP)", Out.INFO)
            self._active_bounce = True
        self._modes_vv_indent = 8

    def _active_emit(self, step: ActiveAuditStep) -> None:
        """Verdict for one step. The exchange was already printed under the heading."""
        if self.use_json:
            return
        self._active_steps_streamed = True
        v_col, v_msg = self._active_audit_step_verdict(step, None)  # type: ignore[arg-type]
        if v_msg and v_col:
            self._tprint(v_msg, v_col, indent=8)
        elif step.interpretation:
            self._ptprint(f"        hint: {step.interpretation}", Out.TEXT)
        cmd_s = step.command if step.command else "(no command)"
        if step.note and not (cmd_s == "(skipped)" and v_msg):
            self._ptprint(f"        note: {step.note}", Out.TEXT)

    def _print_active_audit_terminal(self, aa: ActiveAuditResult) -> None:
        """Structured terminal output for active mode policy audit (aligned with other FTP sections)."""
        if getattr(self, "_active_steps_streamed", False):
            self._active_print_summary(aa)
            return
        bounce_header = False
        printed_pre = False
        post_header = False

        self._ptprint("Active mode policy", Out.INFO)

        for s in aa.steps:
            if s.phase == "preAuth" and not printed_pre:
                self._ptprint("Pre-authentication checks", Out.INFO)
                printed_pre = True
            if s.phase == "postAuth" and not post_header:
                self._ptprint("Post-authentication checks", Out.INFO)
                post_header = True
            if (
                s.phase == "postAuth"
                and s.name in ("port_foreign_list", "port_foreign")
                and not bounce_header
            ):
                self._ptprint("FTP bounce (foreign IP)", Out.INFO)
                bounce_header = True

            c = s.code
            code_s = f" [{c}]" if c is not None else ""
            cmd_s = s.command if s.command else "(no command)"
            self._ptprint(f"    [{s.phase}/{s.name}] {cmd_s}{code_s}", Out.TEXT)
            if s.reply:
                r = s.reply[:500] + ("…" if len(s.reply) > 500 else "")
                self._ptprint(f"        {r}", Out.TEXT)
            if s.list_reply:
                lc = s.list_code
                lc_s = f" [list {lc}]" if lc is not None else ""
                lr = s.list_reply[:400] + ("…" if len(s.list_reply or "") > 400 else "")
                self._ptprint(f"        list:{lc_s} {lr}", Out.TEXT)

            v_col, v_msg = self._active_audit_step_verdict(s, aa)
            if v_msg and v_col:
                self._tprint(v_msg, v_col, indent=8)
            elif s.interpretation:
                self._ptprint(f"        hint: {s.interpretation}", Out.TEXT)
            if s.note and not (cmd_s == "(skipped)" and v_msg):
                self._ptprint(f"        note: {s.note}", Out.TEXT)

        self._active_print_summary(aa)

    def _active_print_summary(self, aa: ActiveAuditResult) -> None:
        if not aa.post_auth_ran:
            self._tprint(
                self._missing_login_line(),
                "WARNING",
            )

        doc_net_ip = "192.0.2.1"
        if aa.foreign_ip_accepted:
            self._tprint(
                f"PORT accepted for non-client IP (bounce risk; tested {doc_net_ip})",
                "VULN",
            )
            self._ptprint(
                "    Verify with a packet capture whether the server opens TCP to the stated IP:port.",
                Out.TEXT,
            )
        if aa.low_port_accepted:
            lp = ", ".join(str(p) for p in aa.low_ports_accepted) if aa.low_ports_accepted else "<1000"
            self._tprint(
                f"PORT accepted for low data port(s): {lp} (RFC 2577: suggest reject < 1024)",
                "VULN",
            )
        if aa.list_after_own_port_ok is False:
            list_step = next((s for s in aa.steps if s.name == "list_active"), None)
            if list_step is not None and not self._ftp_server_reply(list_step.reply):
                self._tprint(
                    "Active-mode LIST was not confirmed. A timeout can also mean the tester is behind NAT or a firewall.",
                    "WARNING",
                )

        self._ptprint("Summary", Out.INFO)
        passive_ok = any(
            (x.name == "pasv_list" and x.reply == "ok")
            or (x.name == "pasv" and x.code == 227)
            for x in aa.steps
        )
        passive_txt = (
            "Available / data transfer OK" if passive_ok else "Not verified or failed in this run"
        )
        self._tprint(f"Passive mode:    {passive_txt}", "TITLE")

        if not aa.post_auth_ran:
            self._tprint("Active mode:     Not assessed (no post-login audit)", "WARNING")
            self._tprint("Overall status:  Incomplete audit", "WARNING")
            return

        active_vuln = aa.foreign_ip_accepted or aa.low_port_accepted
        port_rejected = any(
            x.name.endswith("_list")
            and x.code in (500, 501, 502, 504)
            and "illegal" in (x.reply or "").lower()
            for x in aa.steps
        )
        ipv4_skip = any(
            "non-ipv4" in (x.note or "").lower() for x in aa.steps if x.command == "(skipped)"
        )

        if active_vuln:
            self._tprint("Active mode:     PORT policy risk (foreign or low port accepted)", "VULN")
        elif ipv4_skip:
            self._tprint("Active mode:     Not fully assessed (IPv4 required for PORT probes)", "WARNING")
        elif port_rejected and not aa.foreign_ip_accepted:
            self._tprint(
                "Active mode:     Disabled / rejected (no 200 on bounce/low-port probes in this run)",
                "NOTVULN",
            )
        else:
            self._tprint("Active mode:     No bounce/low-port PORT acceptance (200) observed", "NOTVULN")

        if active_vuln:
            self._tprint("Overall status:  Review PORT policy (bounce / low port)", "VULN")
        elif ipv4_skip:
            self._tprint("Overall status:  Inconclusive (partial audit)", "WARNING")
        else:
            self._tprint("Overall status:  No bounce/low-port finding from this run", "NOTVULN")

    def _raw_list_without_pasv_port(self, ftp: ftplib.FTP) -> tuple[str, int | None]:
        """Send LIST on control channel without ftplib issuing PASV/PORT first (D0)."""
        try:
            ftp.putcmd("LIST")
            resp = ftp.getmultiline()
        except Exception as e:
            return str(e).strip() or repr(e), None
        code = self._reply_code(resp)
        if code == 150:
            try:
                ftp.putcmd("ABOR")
                _ = ftp.getmultiline()
            except Exception:
                pass
        return resp, code

    def _active_port_list_plaintext(
        self, ftp: ftplib.FTP, local_ip: str, data_port: int
    ) -> tuple[str, int | None, str, int | None, bool, str | None]:
        """
        After login: bind local data port, PORT command, LIST, accept server connection.
        Returns: port_reply, port_code, list_control_log, list_final_code, data_received, error_note
        """
        if self.args.tls or self.args.starttls:
            pcmd = self._format_port_command(local_ip, data_port)
            pr = self._ftp_send_cmd(ftp, pcmd)
            pc = self._reply_code(pr)
            return pr, pc, "", None, False, "TLS: active PORT+LIST not automated; use plaintext or packet capture"

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        to = 15.0
        try:
            listener.bind((local_ip, data_port))
            listener.listen(1)
            listener.settimeout(to)
        except OSError as e:
            try:
                listener.close()
            except Exception:
                pass
            return "", None, "", None, False, f"bind {local_ip}:{data_port} failed: {e}"

        try:
            pcmd = self._format_port_command(local_ip, data_port)
            port_reply = self._ftp_send_cmd(ftp, pcmd)
            pc = self._reply_code(port_reply)
            if pc != 200:
                return port_reply, pc, "", None, False, None

            ftp.putcmd("LIST")
            line1 = ftp.getmultiline()
            lc1 = self._reply_code(line1)
            if lc1 in (425, 500, 501, 502, 530, 503):
                return port_reply, pc, line1, lc1, False, None

            try:
                datasock, _ = listener.accept()
            except socket.timeout:
                return port_reply, pc, line1, lc1, False, "data connection accept timeout"

            datasock.settimeout(to)
            chunks: list[bytes] = []
            try:
                while True:
                    chunk = datasock.recv(8192)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except socket.timeout:
                pass
            finally:
                try:
                    datasock.close()
                except Exception:
                    pass

            data_ok = len(b"".join(chunks)) > 0
            try:
                line2 = ftp.getmultiline()
            except Exception as e:
                line2 = str(e)
            lc2 = self._reply_code(line2)
            return port_reply, pc, f"{line1} || {line2}", lc2, data_ok, None
        finally:
            try:
                listener.close()
            except Exception:
                pass

    def _foreign_port_then_list(
        self, ftp: ftplib.FTP, foreign_ip: str, data_port: int
    ) -> tuple[str, int | None, str, int | None]:
        """PORT to documentation IP then LIST; observe control replies (no local listener on foreign IP)."""
        pcmd = self._format_port_command(foreign_ip, data_port)
        pr = self._ftp_send_cmd(ftp, pcmd)
        pc = self._reply_code(pr)
        if pc != 200:
            return pr, pc, "", None
        ftp.putcmd("LIST")
        try:
            line1 = ftp.getmultiline()
        except Exception as e:
            return pr, pc, str(e), None
        lc1 = self._reply_code(line1)
        try:
            old_to = ftp.sock.gettimeout()
        except Exception:
            old_to = None
        merged, lc2 = line1, lc1
        try:
            ftp.sock.settimeout(8.0)
            line2 = ftp.getmultiline()
            lc2 = self._reply_code(line2)
            merged = f"{line1} || {line2}"
        except Exception:
            pass
        finally:
            try:
                if old_to is not None:
                    ftp.sock.settimeout(old_to)
            except Exception:
                pass
        return pr, pc, merged, lc2

    def test_active_audit_full(self, creds: Creds | None, low_ports_spec: str) -> ActiveAuditResult:
        """
        Full PTL-SVC-FTP-ACTIVE methodology: isolated sessions, interpretation hints,
        D0 raw LIST, PORT+LIST per variant, multiple low ports.
        """
        self._active_reset()
        doc_net_ip = "192.0.2.1"
        foreign_data_port = 7 * 256 + 138
        local_high_port = 40123
        low_ports = self._parse_active_audit_low_ports(low_ports_spec)

        steps: list[ActiveAuditStep] = []

        def push(step: ActiveAuditStep) -> None:
            steps.append(step)
            self._active_emit(step)

        foreign_accepted = False
        low_accepted_ports: list[int] = []
        list_after_own_ok: bool | None = None

        # --- Pre-auth (single connection) ---
        pre = self.connect()
        try:
            self._active_begin("preAuth", "pasv")
            pasv_r = self._ftp_send_cmd(pre, "PASV")
            pc = self._reply_code(pasv_r)
            push(
                ActiveAuditStep(
                    "preAuth",
                    "pasv",
                    "PASV",
                    pasv_r,
                    pc,
                    None,
                    self._hint_pasv_preauth(pc),
                    None,
                    None,
                )
            )
            local_pre = self._local_control_ipv4(pre)
            if local_pre:
                for pname, port_n in (("port_own_high", local_high_port), ("port_own_1930", foreign_data_port)):
                    cmd = self._format_port_command(local_pre, port_n)
                    self._active_begin("preAuth", pname)
                    pr = self._ftp_send_cmd(pre, cmd)
                    c = self._reply_code(pr)
                    push(
                        ActiveAuditStep(
                            "preAuth",
                            pname,
                            cmd,
                            pr,
                            c,
                            None,
                            self._hint_port_preauth_own(c),
                            None,
                            None,
                        )
                    )
            else:
                self._active_begin("preAuth", "port_own")
                push(
                    ActiveAuditStep(
                        "preAuth",
                        "port_own",
                        "(skipped)",
                        "",
                        None,
                        "non-IPv4 or 0.0.0.0 local control address",
                        None,
                        None,
                        None,
                    )
                )

            fcmd = self._format_port_command(doc_net_ip, foreign_data_port)
            self._active_begin("preAuth", "port_foreign")
            fr = self._ftp_send_cmd(pre, fcmd)
            fc = self._reply_code(fr)
            push(
                ActiveAuditStep(
                    "preAuth",
                    "port_foreign",
                    fcmd,
                    fr,
                    fc,
                    None,
                    self._hint_port_preauth_foreign(fc),
                    None,
                    None,
                )
            )
            if fc == 200:
                foreign_accepted = True
        finally:
            try:
                pre.close()
            except Exception:
                pass

        post_ran = False
        if creds is None:
            return ActiveAuditResult(
                tuple(steps),
                post_ran,
                foreign_accepted,
                len(low_accepted_ports) > 0,
                list_after_own_ok,
                tuple(low_accepted_ports),
                True,
            )

        post_ran = True

        def session_pasv_list() -> None:
            self._active_begin("postAuth", "pasv_list")
            ftp = self.connect()
            try:
                ftp.login(creds.user, creds.passw)
                ftp.set_pasv(True)
                ach = AccessCheckHelper()
                try:
                    ftp.dir(ach.read_callback)
                    ok = True
                    lr = "directory listing completed (passive)"
                except ftplib.Error as e:
                    ok = False
                    lr = str(e).strip()
                last = getattr(ftp, "lastresp", None)
                if not ok and lr:
                    self._ftp_vv_io("LIST", lr)
                elif last:
                    self._ftp_vv_io("LIST", last)
                push(
                    ActiveAuditStep(
                        "postAuth",
                        "pasv_list",
                        "PASV + LIST (via dir, passive)",
                        "ok" if ok else "failed",
                        226 if ok else self._reply_code(lr),
                        None,
                        "Baseline passive data transfer after login.",
                        lr[:500] if lr else None,
                        self._reply_code(lr),
                    )
                )
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        def session_d0() -> None:
            self._active_begin("postAuth", "d0_list_raw")
            ftp = self.connect()
            try:
                ftp.login(creds.user, creds.passw)
                resp, code = self._raw_list_without_pasv_port(ftp)
                self._ftp_vv_io("LIST", resp)
                push(
                    ActiveAuditStep(
                        "postAuth",
                        "d0_list_raw",
                        "LIST (raw, no prior PASV/PORT)",
                        resp[:800],
                        code,
                        None,
                        self._hint_d0_list(code),
                        None,
                        None,
                    )
                )
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        session_d0()
        session_pasv_list()

        local = None
        s0 = self.connect()
        try:
            s0.login(creds.user, creds.passw)
            local = self._local_control_ipv4(s0)
        finally:
            try:
                s0.close()
            except Exception:
                pass

        if not local:
            self._active_begin("postAuth", "port_sessions")
            push(
                ActiveAuditStep(
                    "postAuth",
                    "port_sessions",
                    "(skipped)",
                    "",
                    None,
                    "non-IPv4 local socket; PORT+LIST sessions skipped",
                    None,
                    None,
                    None,
                )
            )
            return ActiveAuditResult(
                tuple(steps),
                post_ran,
                foreign_accepted,
                len(low_accepted_ports) > 0,
                list_after_own_ok,
                tuple(low_accepted_ports),
                True,
            )

        def run_port_list_session(step_name: str, data_port: int, foreign: bool) -> None:
            nonlocal foreign_accepted, list_after_own_ok
            self._active_begin("postAuth", step_name)
            ftp = self.connect()
            try:
                ftp.login(creds.user, creds.passw)
                if foreign:
                    pr, pc, lr, lc = self._foreign_port_then_list(ftp, doc_net_ip, data_port)
                    hint = self._hint_port_preauth_foreign(pc)
                    if lr:
                        self._ftp_vv_io("LIST", lr)
                    push(
                        ActiveAuditStep(
                            "postAuth",
                            step_name,
                            self._format_port_command(doc_net_ip, data_port),
                            pr,
                            pc,
                            "Foreign IP: LIST may fail or timeout; 200 on PORT is still bounce risk.",
                            hint,
                            lr[:800] if lr else None,
                            lc,
                        )
                    )
                    if pc == 200:
                        foreign_accepted = True
                    return

                pr, pc, lr, lc, data_ok, err_note = self._active_port_list_plaintext(ftp, local, data_port)
                if lr:
                    self._ftp_vv_io("LIST", lr)
                if step_name == "port_own_high_list" and data_ok:
                    list_after_own_ok = True
                hint = None
                tls_skip = bool(err_note and "TLS" in err_note)
                if (
                    pc == 200
                    and data_port < 1000
                    and not tls_skip
                    and data_port not in low_accepted_ports
                ):
                    hint = "PORT accepted for port <1000; RFC 2577 recommends rejecting <1024 (often 504)."
                    low_accepted_ports.append(data_port)
                inter = None
                if pc and pc != 200:
                    inter = "PORT or data phase rejected (see reply)."
                elif pc == 200 and data_port >= 1000 and data_ok:
                    inter = "Active PORT+LIST completed for high/ephemeral data port."
                elif pc == 200 and data_port >= 1000 and not data_ok:
                    inter = "PORT accepted but data transfer incomplete (timeout/NAT/firewall possible)."
                push(
                    ActiveAuditStep(
                        "postAuth",
                        step_name,
                        self._format_port_command(local, data_port),
                        pr,
                        pc,
                        err_note,
                        inter or hint,
                        lr[:800] if lr else None,
                        lc,
                    )
                )
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        run_port_list_session("port_own_high_list", local_high_port, False)
        run_port_list_session("port_own_1930_list", foreign_data_port, False)
        run_port_list_session("port_foreign_list", foreign_data_port, True)

        for lp in low_ports:
            run_port_list_session(f"port_own_low_{lp}", lp, False)

        return ActiveAuditResult(
            tuple(steps),
            post_ran,
            foreign_accepted,
            len(low_accepted_ports) > 0,
            list_after_own_ok,
            tuple(low_accepted_ports),
            True,
        )

    def test_active_audit_quick(self, creds: Creds | None) -> ActiveAuditResult:
        """
        PTL-SVC-FTP-ACTIVE: PASV/PORT policy (pre- and post-login), foreign IP and low-port PORT.
        Uses 192.0.2.1 (RFC 5737 TEST-NET-1) as non-client address for bounce-style checks.
        """
        self._active_reset()
        # RFC 5737 documentation block — must not target real third parties
        doc_net_ip = "192.0.2.1"
        foreign_data_port = 7 * 256 + 138  # 1930, example from audit methodology
        local_high_port = 40123
        low_test_port = 80  # < 1000 per test spec; RFC 2577 recommends rejecting < 1024

        steps: list[ActiveAuditStep] = []

        def push(step: ActiveAuditStep) -> None:
            steps.append(step)
            self._active_emit(step)

        foreign_accepted = False
        low_port_accepted = False
        list_after_own_port_ok: bool | None = None

        # --- Pre-authentication ---
        pre_ftp = self.connect()
        try:
            self._active_begin("preAuth", "pasv")
            pasv_reply = self._ftp_send_cmd(pre_ftp, "PASV")
            push(
                ActiveAuditStep(
                    "preAuth",
                    "pasv",
                    "PASV",
                    pasv_reply,
                    self._reply_code(pasv_reply),
                    None,
                )
            )
            local_pre = self._local_control_ipv4(pre_ftp)
            if local_pre:
                port_cmd = self._format_port_command(local_pre, local_high_port)
                self._active_begin("preAuth", "port_own_high")
                pr = self._ftp_send_cmd(pre_ftp, port_cmd)
                code = self._reply_code(pr)
                push(
                    ActiveAuditStep("preAuth", "port_own_high", port_cmd, pr, code, None)
                )
            else:
                self._active_begin("preAuth", "port_own_high")
                push(
                    ActiveAuditStep(
                        "preAuth",
                        "port_own_high",
                        "(skipped)",
                        "",
                        None,
                        "non-IPv4 or unknown local control address",
                    )
                )

            fcmd = self._format_port_command(doc_net_ip, foreign_data_port)
            self._active_begin("preAuth", "port_foreign")
            fr = self._ftp_send_cmd(pre_ftp, fcmd)
            fc = self._reply_code(fr)
            push(ActiveAuditStep("preAuth", "port_foreign", fcmd, fr, fc, None))
            if fc == 200:
                foreign_accepted = True
        finally:
            try:
                pre_ftp.close()
            except Exception:
                pass

        # --- Post-authentication ---
        post_ran = False
        if creds is None:
            return ActiveAuditResult(
                tuple(steps),
                post_ran,
                foreign_accepted,
                low_port_accepted,
                list_after_own_port_ok,
                (low_test_port,) if low_port_accepted else (),
                False,
            )

        post_ran = True

        def run_post(name: str, cmd: str) -> ActiveAuditStep:
            ftp = self.connect()
            try:
                ftp.login(creds.user, creds.passw)
                self._active_begin("postAuth", name)
                reply = self._ftp_send_cmd(ftp, cmd)
                return ActiveAuditStep(
                    "postAuth",
                    name,
                    cmd,
                    reply,
                    self._reply_code(reply),
                    None,
                )
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        push(run_post("pasv", "PASV"))

        local = None
        ftp_one = self.connect()
        try:
            ftp_one.login(creds.user, creds.passw)
            local = self._local_control_ipv4(ftp_one)
        finally:
            try:
                ftp_one.close()
            except Exception:
                pass

        if local:
            pcmd_own = self._format_port_command(local, local_high_port)
            st = run_post("port_own_high", pcmd_own)
            push(st)

            pcmd_foreign = self._format_port_command(doc_net_ip, foreign_data_port)
            st_f = run_post("port_foreign", pcmd_foreign)
            push(st_f)
            if self._reply_code(st_f.reply) == 200:
                foreign_accepted = True

            pcmd_low = self._format_port_command(local, low_test_port)
            st_l = run_post("port_low", pcmd_low)
            push(st_l)
            if self._reply_code(st_l.reply) == 200:
                low_port_accepted = True

            self._active_begin("postAuth", "list_active")
            ftp_l = self.connect()
            try:
                ftp_l.login(creds.user, creds.passw)
                ftp_l.set_pasv(False)
                ach = AccessCheckHelper()
                list_err = ""
                try:
                    ftp_l.dir(ach.read_callback)
                    list_after_own_port_ok = True
                except Exception as e:
                    list_after_own_port_ok = False
                    list_err = str(e).strip()
                last = getattr(ftp_l, "lastresp", None)
                if list_err:
                    self._ftp_vv_io("LIST", list_err)
                elif last:
                    self._ftp_vv_io("LIST", last)
            finally:
                try:
                    ftp_l.close()
                except Exception:
                    pass
            push(
                ActiveAuditStep(
                    "postAuth",
                    "list_active",
                    "LIST (dir, client active mode)",
                    "data transfer ok" if list_after_own_port_ok else (list_err or "data transfer failed"),
                    self._reply_code(list_err) if list_err else None,
                    None,
                )
            )
        else:
            self._active_begin("postAuth", "port_skipped")
            push(
                ActiveAuditStep(
                    "postAuth",
                    "port_skipped",
                    "",
                    "",
                    None,
                    "non-IPv4 local socket; post-auth PORT tests skipped",
                )
            )

        return ActiveAuditResult(
            tuple(steps),
            post_ran,
            foreign_accepted,
            low_port_accepted,
            list_after_own_port_ok,
            (low_test_port,) if low_port_accepted else (),
            False,
        )

    _CMD_AUDIT_MAX = 65536
    _CMD_ACTIVE_PROBE_TIMEOUT = 12.0
    _CMD_ACTIVE_PATTERNS: dict[str, re.Pattern[str]] = {
        "chown": re.compile(r"\bSITE\s+CHOWN\b", re.I),
        "chmod": re.compile(r"\bSITE\s+CHMOD\b", re.I),
        "exec": re.compile(r"\bSITE\s+(EXEC|EXECUTE|RUN)\b", re.I),
        "cpfr": re.compile(r"\bSITE\s+CPFR\b", re.I),
        "cpto": re.compile(r"\bSITE\s+CPTO\b", re.I),
        "umask": re.compile(r"\bSITE\s+UMASK\b", re.I),
        "symlink": re.compile(r"\bSITE\s+(SYMLINK|LINK|LN)\b", re.I),
    }

    _INV_AUDIT_TIMEOUT = 8.0
    _INV_AUDIT_LONG_LEN = 4096
    _INV_AUDIT_REPLY_TEXT_MAX = 4096
    # 3xx on these probes is non‑RFC‑typical (RFC 959: USER→331/332 is normal; see _inv_2xx_counts_toward_vulnerable).
    _INV_3XX_CRITICAL_PROBE_IDS = frozenset({"long_buffer_cwd", "format_string_stat"})
    # RFC 959 §5.4: STAT replies are 211/212/213/214 (and 215 NAME); not a protocol anomaly.
    _INV_STAT_SUCCESS_CODES = frozenset({211, 212, 213, 214, 215})
    # Double-CRLF smuggle: read possible 2nd FTP reply without blocking the main probe timeout.
    _INV_SMUGGLE_FOLLOWUP_TIMEOUT = 0.75
    _INV_DRAIN_CHUNK_TIMEOUT = 0.2
    _INV_DRAIN_MAX_BYTES = 65536

    _CMD_AUDIT_CRITICAL: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"\bSITE\s+EXECUTE\b", re.I), "SITE EXECUTE"),
        (re.compile(r"\bSITE\s+EXEC\b", re.I), "SITE EXEC"),
        (re.compile(r"\bSITE\s+RUN\b", re.I), "SITE RUN"),
    )
    _CMD_AUDIT_HIGH: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"\bSITE\s+CHOWN\b", re.I), "SITE CHOWN"),
        (re.compile(r"\bSITE\s+CHMOD\b", re.I), "SITE CHMOD"),
        (re.compile(r"\bSITE\s+UMASK\b", re.I), "SITE UMASK"),
        (re.compile(r"\bSITE\s+SYMLINK\b", re.I), "SITE SYMLINK"),
        (re.compile(r"\bSITE\s+LINK\b", re.I), "SITE LINK"),
        (re.compile(r"\bSITE\s+LN\b", re.I), "SITE LN"),
        (re.compile(r"\bSITE\s+CPFR\b", re.I), "SITE CPFR"),
        (re.compile(r"\bSITE\s+CPTO\b", re.I), "SITE CPTO"),
    )
    _CMD_AUDIT_MEDIUM: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"\bSITE\s+WHO\b", re.I), "SITE WHO"),
        (re.compile(r"\bSITE\s+IDLE\b", re.I), "SITE IDLE"),
    )

    def _truncate_cmd_audit_reply(self, text: str) -> tuple[str, bool]:
        if len(text) <= self._CMD_AUDIT_MAX:
            return text, False
        return text[: self._CMD_AUDIT_MAX] + "\n... [truncated]", True

    @staticmethod
    def _parse_feat_feature_labels(feat_reply: str) -> tuple[str, ...]:
        """Parse FEAT (RFC 2389) response lines into feature labels."""
        ordered: list[str] = []
        seen: set[str] = set()
        for raw in feat_reply.splitlines():
            line = raw.rstrip("\r")
            if len(line) < 2 or line[0] != " " or line[1] == " ":
                continue
            part = line.strip()
            if not part:
                continue
            first = part.split(None, 1)[0].upper()
            if first in ("211", "END") or first.startswith("211-"):
                continue
            if first.endswith(":"):
                continue
            tok = part.split(None, 1)[0]
            u = tok.upper()
            if u not in seen:
                seen.add(u)
                ordered.append(tok)
        return tuple(ordered)

    def _cmd_audit_scan_text(self, text: str, source: str) -> list[CmdAuditRisk]:
        risks: list[CmdAuditRisk] = []
        if not text or not text.strip():
            return risks
        for pat, label in self._CMD_AUDIT_CRITICAL:
            if pat.search(text):
                risks.append(CmdAuditRisk("critical", label, source))
        for pat, label in self._CMD_AUDIT_HIGH:
            if pat.search(text):
                risks.append(CmdAuditRisk("high", label, source))
        for pat, label in self._CMD_AUDIT_MEDIUM:
            if pat.search(text):
                risks.append(CmdAuditRisk("medium", label, source))
        if source == "featResponse":
            for w in ("MDTM", "SIZE", "MLST", "MLSD"):
                if re.search(rf"\b{re.escape(w)}\b", text, re.I):
                    risks.append(CmdAuditRisk("medium", f"FEAT {w}", "featResponse"))
        return risks

    @staticmethod
    def _cmd_audit_merge_risks(items: list[CmdAuditRisk]) -> tuple[CmdAuditRisk, ...]:
        by_k: dict[tuple[str, str, str], CmdAuditRisk] = {}
        for r in items:
            k = (r.tier, r.token, r.source)
            if k not in by_k:
                by_k[k] = r
        order = {"critical": 0, "high": 1, "medium": 2}
        return tuple(sorted(by_k.values(), key=lambda x: (order.get(x.tier, 9), x.token, x.source)))

    _CMD_AUDIT_SOURCE_LABEL: dict[str, str] = {
        "helpPreAuth": "HELP (pre-auth)",
        "featResponse": "FEAT response",
        "siteHelpPreAuth": "SITE HELP (pre-auth)",
        "siteHelpAllPreAuth": "SITE HELP ALL (pre-auth)",
        "siteHelpPostAuth": "SITE HELP (post-auth)",
        "siteHelpAllPostAuth": "SITE HELP ALL (post-auth)",
    }

    def _cmd_audit_blob_for_source(self, ca: CommandAuditResult, source: str) -> str:
        m = {
            "helpPreAuth": ca.help_pre_auth,
            "featResponse": ca.feat_response,
            "siteHelpPreAuth": ca.site_help_pre or "",
            "siteHelpAllPreAuth": ca.site_help_all_pre or "",
            "siteHelpPostAuth": ca.site_help_post or "",
            "siteHelpAllPostAuth": ca.site_help_all_post or "",
        }
        return m.get(source, "") or ""

    def _cmd_audit_snippet_for_risk(self, ca: CommandAuditResult, risk: CmdAuditRisk) -> str:
        blob = self._cmd_audit_blob_for_source(ca, risk.source)
        if not blob.strip():
            return "(empty response for this source)"
        parts = risk.token.split()
        needle = None
        for kw in reversed(parts):
            ku = kw.upper()
            if ku in ("FEAT", "SITE"):
                continue
            needle = kw
            break
        if not needle and parts:
            needle = parts[-1]
        if not needle:
            needle = risk.token
        for line in blob.splitlines():
            if re.search(rf"\b{re.escape(needle)}\b", line, re.I):
                s = line.strip()
                return s[:400] + ("…" if len(s) > 400 else "")
        for line in blob.splitlines():
            if line.strip():
                s = line.strip()
                return s[:400] + ("…" if len(s) > 400 else "")
        s = blob.strip()
        return s[:400] + ("…" if len(s) > 400 else "")

    @staticmethod
    def _cmd_audit_risk_explain(risk: CmdAuditRisk) -> tuple[str | None, str, str | None]:
        tok = risk.token.upper()
        tier = risk.tier

        def t(vuln: str | None, risk_t: str, info: str | None = None) -> tuple[str | None, str, str | None]:
            return (vuln, risk_t, info)

        if tier == "critical":
            return t(
                "Server advertises SITE EXEC / EXECUTE / RUN (implementation-dependent).",
                "If callable by unprivileged users, may lead to remote command execution or full host compromise.",
                None,
            )

        if "SYMLINK" in tok or tok.endswith(" LINK") or tok.endswith(" LN"):
            return t(
                "Advertised capability to create symbolic links on the server side.",
                "High potential for path traversal or access to files outside the intended FTP root.",
                None,
            )
        if "CHOWN" in tok:
            return t(
                "Advertised SITE CHOWN (change file ownership).",
                "May allow privilege escalation or unauthorized ownership changes if not strictly restricted.",
                None,
            )
        if "CHMOD" in tok:
            return t(
                "Advertised SITE CHMOD (change file permissions).",
                "May allow weakening permissions or making sensitive files world-readable if abused.",
                None,
            )
        if "UMASK" in tok:
            return t(
                "Advertised SITE UMASK (default permission mask).",
                "May affect security of newly created files if misconfigured or abused.",
                None,
            )
        if "CPFR" in tok or "CPTO" in tok:
            return t(
                "Advertised SITE CPFR/CPTO (FTP “copy” / server-side file copy).",
                "Associated with historical FTP bounce / abuse scenarios; verify server policy and access control.",
                None,
            )
        if "WHO" in tok:
            return t(
                None,
                "SITE WHO can expose logged-in users or session metadata.",
                "Useful for reconnaissance; impact depends on daemon implementation.",
            )
        if "IDLE" in tok:
            return t(
                None,
                "SITE IDLE may allow tuning or probing idle timeouts.",
                "Minor information or DoS relevance depending on server.",
            )
        if "MDTM" in tok:
            return t(
                None,
                "Allows remote determination of exact file modification times.",
                "Useful for fingerprinting files or coordinating time-based attacks.",
            )
        if "SIZE" in tok:
            return t(
                None,
                "Allows remote determination of exact file sizes.",
                "Can confirm existence of sensitive files or support side-channel style analysis before exfiltration.",
            )
        if "MLST" in tok or "MLSD" in tok:
            return t(
                None,
                "Provides detailed filesystem metadata in a unified, machine-readable format (RFC 3659 style).",
                "Simplifies automated target enumeration and data gathering.",
            )

        return t(
            None,
            f"Capability matched in captured text ({risk.token}). Review whether it is required and properly restricted.",
            None,
        )

    @staticmethod
    def _cmd_audit_label(token: str) -> str:
        parts = token.split()
        if len(parts) >= 2 and parts[0].upper() in ("FEAT", "SITE"):
            return " ".join(parts[1:])
        return token

    def _print_cmd_audit_terminal(self, ca: CommandAuditResult) -> None:
        if self._ftp_text_is_unconfirmed(ca.help_pre_auth) and self._ftp_text_is_unconfirmed(ca.feat_response):
            self._tprint("Could not connect. Commands were not tested.", "WARNING")
            return
        if not ca.matched_risks:
            self._tprint("No dangerous commands", "NOTVULN")
            return
        for r in ca.matched_risks:
            bullet = "VULN" if r.tier in ("critical", "high") else "WARNING"
            self._tprint(self._cmd_audit_label(r.token), bullet)

    def _cmd_active_line(self, p: CmdActiveProbeResult) -> tuple[str, str]:
        parts = (p.command_sent or "").split()
        label = " ".join(parts[:2]) if len(parts) >= 2 else (p.command_sent or p.probe_id)
        if p.error and self._ftp_text_is_unconfirmed(p.error):
            return "WARNING", f"{label} was not confirmed"
        if p.reply_code is not None and 200 <= p.reply_code < 300:
            return "VULN", f"{label} is allowed"
        if p.reply_code is not None:
            return "NOTVULN", f"{label} is not allowed"
        return "WARNING", f"{label} was not confirmed"

    def _inv_command_label(self, p: InvalidCmdProbeResult) -> str:
        if p.probe_id == "long_buffer_cwd":
            return f"CWD ({self._INV_AUDIT_LONG_LEN} bytes)"
        if p.probe_id == "long_buffer_user":
            return f"USER ({self._INV_AUDIT_LONG_LEN} bytes)"
        if p.probe_id == "unicode_invalid_cwd":
            return "CWD (invalid bytes)"
        if p.probe_id == "double_newline_smuggle":
            return "USER test / PASS test"
        if p.probe_id == "user_null_byte":
            return r"USER root\x00admin"
        return p.line_sent_preview or p.probe_id

    @staticmethod
    def _inv_pad_run(text: str | None, run: int = 8) -> str | None:
        """Character repeated from a long probe, echoed back in a later reply."""
        match = re.search(r"(.)\1{%d,}" % (run - 1), text or "")
        return match.group(1) if match else None

    def _inv_smuggle_receives(self, text: str | None) -> list[str]:
        """Replies read after the blank line, hidden from the first Receive line."""
        if not text or "--- smuggle_followup ---" not in text:
            return []
        out: list[str] = []
        for block in text.split("--- smuggle_followup ---")[1:]:
            block = block.split("---", 1)[0].strip()
            if not block:
                continue
            match = re.match(r"\(code=(None|\d+)\)\s*(.*)", block, re.S)
            if not match:
                out.append(self._snip(" ".join(block.split())))
                continue
            code_s, body = match.group(1), " ".join(match.group(2).split())
            if code_s == "None":
                out.append(self._snip(body) or "(no reply)")
                continue
            code = int(code_s)
            shown = self._inv_reply_body(code, body)
            out.append(f"{code} {shown}".strip() if shown else str(code))
        return out

    def _inv_reply_body(self, code: int | None, text: str | None) -> str:
        raw = (text or "").split("---", 1)[0]
        line = ""
        for part in raw.splitlines():
            part = " ".join(part.split())
            if part:
                line = part
                break
        if code is not None:
            prefix = str(code)
            if line.startswith(prefix):
                line = line[len(prefix):].lstrip(" -")
        line = re.sub(r"(.)\1{7,}", lambda m: m.group(1) * 4 + "...", line, count=1)
        return self._snip(line)

    def _inv_pad_kind(self, p: InvalidCmdProbeResult) -> str | None:
        """'source' when this long line was echoed. 'leftover' when a later reply is still that line."""
        echoed = self._inv_pad_run(p.reply_text)
        if p.probe_id in ("long_buffer_cwd", "long_buffer_user") and echoed == "A":
            self._inv_pad_char = "A"
            return "source"
        pad = getattr(self, "_inv_pad_char", None)
        if pad and echoed == pad:
            return "leftover"
        return None

    def _inv_probe_verdict(self, p: InvalidCmdProbeResult) -> tuple[str, str, list[str]]:
        """One result line. Bullet matches SMTP/IMAP: star, warning, or vulnerability."""
        label = self._inv_command_label(p)
        if getattr(self, "_inv_show_phase", False):
            where = "Before login" if p.phase == "preAuth" else "After login"
            label = f"{where}, {label}"
        body = self._inv_reply_body(p.reply_code, p.reply_text)
        cls = p.classification
        notes: list[str] = []
        if cls == "connection_lost":
            return "VULN", f"{label}: connection closed", notes
        if cls == "reply_timeout":
            return "VULN", f"{label}: no reply", notes
        if cls == "no_reply_code":
            return "WARNING", f"{label}: no numeric reply", notes
        if p.reply_code is not None and body:
            core = f"{label}: {p.reply_code} {body}"
        elif p.reply_code is not None:
            core = f"{label}: {p.reply_code}"
        else:
            core = f"{label}: {body or 'no reply'}"
        if cls == "positive_2xx_unexpected":
            return "VULN", f"{core} (server accepted the command)", notes
        if cls == "null_byte_possible_login_230":
            notes.append("Login succeeded after a null byte in the username")
            if p.follow_up_command:
                fu_body = self._inv_reply_body(p.follow_up_reply_code, p.follow_up_reply_snippet)
                if p.follow_up_reply_code is not None and fu_body:
                    notes.append(f"{p.follow_up_command}: {p.follow_up_reply_code} {fu_body}")
                elif p.follow_up_reply_code is not None:
                    notes.append(f"{p.follow_up_command}: {p.follow_up_reply_code}")
            return "VULN", core, notes
        if cls == "null_byte_user_truncation_331":
            notes.append("Null byte in USER was treated as the end of the name")
            return "WARNING", core, notes
        if cls == "continuation_3xx":
            bullet = "VULN" if p.probe_id in self._INV_3XX_CRITICAL_PROBE_IDS else "WARNING"
            return bullet, core, notes
        if cls == "double_crlf_probe_reply" and "smuggle_followup" in (p.reply_text or ""):
            notes.append("Extra reply after a blank line")
            return "WARNING", core, notes
        if p.reply_code == 421:
            return "WARNING", core, notes
        pad_kind = self._inv_pad_kind(p)
        if pad_kind == "source":
            notes.append("Server did not read the long line as one command")
            return "WARNING", core, notes
        if pad_kind == "leftover":
            return "WARNING", f"{label}: reply is still the previous long line", notes
        return "TITLE", core, notes

    def _inv_emit_probe(self, p: InvalidCmdProbeResult) -> None:
        """Send/Receive into the log and on ``-vv``, then one result line."""
        label = self._inv_command_label(p)
        cls = p.classification
        if cls == "connection_lost":
            recv = "connection closed"
        elif cls == "reply_timeout":
            recv = "(no reply)"
        else:
            body = self._inv_reply_body(p.reply_code, p.reply_text)
            if p.reply_code is not None and body:
                recv = f"{p.reply_code} {body}"
            elif p.reply_code is not None:
                recv = str(p.reply_code)
            else:
                recv = body or "(no reply)"
        self._dbg(f"Send: {label}")
        self._dbg(f"Receive: {recv}")
        for extra in self._inv_smuggle_receives(p.reply_text):
            self._dbg(f"Receive: {extra}")
        if p.follow_up_command:
            fu_body = self._inv_reply_body(p.follow_up_reply_code, p.follow_up_reply_snippet)
            if p.follow_up_reply_code is not None and fu_body:
                fu = f"{p.follow_up_reply_code} {fu_body}"
            elif p.follow_up_reply_code is not None:
                fu = str(p.follow_up_reply_code)
            else:
                fu = fu_body or "(no reply)"
            self._dbg(f"Send: {p.follow_up_command}")
            self._dbg(f"Receive: {fu}")
        if self.use_json:
            return
        bullet, text, notes = self._inv_probe_verdict(p)
        self._tprint(text, bullet)
        for note in notes:
            self._tprint(note, "TEXT", indent=8)
        self._inv_terminal_emitted = True

    def _print_invalid_cmd_audit_terminal(self, inv: InvalidCmdAuditResult) -> None:
        """Setup and login notes. Probe lines are already printed next to their -vv trace."""
        if inv.setup_error:
            if self._ftp_text_is_unconfirmed(inv.setup_error):
                self._tprint("Could not connect. Invalid commands were not tested.", "WARNING")
            else:
                self._tprint(self._snip(inv.setup_error), "WARNING")
            if inv.obsolete_tls_suspected:
                self._tprint("Server requires obsolete TLS.", "VULN")
            return
        if not getattr(self, "_inv_terminal_emitted", False):
            for sess in (inv.pre_auth, inv.post_auth):
                if sess is None:
                    continue
                self._inv_pad_char = None
                for p in sess.probes:
                    bullet, text, notes = self._inv_probe_verdict(p)
                    self._tprint(text, bullet)
                    for note in notes:
                        self._tprint(note, "TEXT", indent=8)
        if inv.post_auth_login_error and not getattr(self, "_inv_login_note_emitted", False):
            self._tprint("Login failed. Commands after login were not tested.", "WARNING")
        if inv.obsolete_tls_suspected:
            self._tprint("Server requires obsolete TLS.", "VULN")

    def test_command_audit(self, creds: Creds | None) -> CommandAuditResult:
        """
        PTL-SVC-FTP-CMD: passive enumeration via HELP, FEAT, SITE HELP / SITE HELP ALL.
        """
        self._dbg("Command surface audit (HELP / FEAT / SITE)")
        trunc_flag = False
        site_all_pre_err: str | None = None
        site_all_post_err: str | None = None

        def take(raw: str) -> str:
            nonlocal trunc_flag
            out, t = self._truncate_cmd_audit_reply(raw)
            if t:
                trunc_flag = True
            return out

        pre = self.connect()
        try:
            help_r = take(self._ftp_send_cmd(pre, "HELP"))
            feat_r = take(self._ftp_send_cmd(pre, "FEAT"))
            site_pre: str | None = None
            site_all_pre: str | None = None
            if re.search(r"\bSITE\b", help_r, re.I):
                site_pre = take(self._ftp_send_cmd(pre, "SITE HELP"))
                raw_all, err = self._ftp_send_cmd_site_help_all_safe(pre)
                if err:
                    site_all_pre_err = err
                elif raw_all is not None:
                    site_all_pre = take(raw_all)
        finally:
            try:
                pre.close()
            except Exception:
                pass

        site_post: str | None = None
        site_all_post: str | None = None
        if creds is not None:
            post = self.connect()
            try:
                post.login(creds.user, creds.passw)
                site_post = take(self._ftp_send_cmd(post, "SITE HELP"))
                raw_all_p, err_p = self._ftp_send_cmd_site_help_all_safe(post)
                if err_p:
                    site_all_post_err = err_p
                elif raw_all_p is not None:
                    site_all_post = take(raw_all_p)
            finally:
                try:
                    post.close()
                except Exception:
                    pass

        feat_labels = self._parse_feat_feature_labels(feat_r)
        risks: list[CmdAuditRisk] = []
        risks.extend(self._cmd_audit_scan_text(help_r, "helpPreAuth"))
        risks.extend(self._cmd_audit_scan_text(feat_r, "featResponse"))
        if site_pre:
            risks.extend(self._cmd_audit_scan_text(site_pre, "siteHelpPreAuth"))
        if site_all_pre:
            risks.extend(self._cmd_audit_scan_text(site_all_pre, "siteHelpAllPreAuth"))
        if site_post:
            risks.extend(self._cmd_audit_scan_text(site_post, "siteHelpPostAuth"))
        if site_all_post:
            risks.extend(self._cmd_audit_scan_text(site_all_post, "siteHelpAllPostAuth"))

        merged = self._cmd_audit_merge_risks(risks)
        result = CommandAuditResult(
            help_r,
            feat_r,
            site_pre,
            site_all_pre,
            site_post,
            site_all_post,
            feat_labels,
            merged,
            trunc_flag,
            site_all_pre_err,
            site_all_post_err,
        )
        if getattr(self, "_cmd_audit_emit", False) and not self.use_json:
            self._print_cmd_audit_terminal(result)
            self._cmd_audit_streamed = True
        return result

    def _cmd_passive_audit_blob(self, ca: CommandAuditResult | None) -> str:
        if ca is None:
            return ""
        parts = [
            ca.help_pre_auth,
            ca.feat_response,
            ca.site_help_pre or "",
            ca.site_help_all_pre or "",
            ca.site_help_post or "",
            ca.site_help_all_post or "",
        ]
        return "\n".join(parts)

    def _cmd_advertised_in_passive(self, ca: CommandAuditResult | None, key: str) -> bool:
        pat = self._CMD_ACTIVE_PATTERNS.get(key)
        if pat is None or ca is None:
            return False
        return bool(pat.search(self._cmd_passive_audit_blob(ca)))

    @staticmethod
    def _cmd_active_set_socket_timeout(ftp: ftplib.FTP, seconds: float) -> None:
        if getattr(ftp, "sock", None) is not None:
            ftp.sock.settimeout(seconds)

    def _cmd_active_reconnect_if_needed(self, creds: Creds, ftp: ftplib.FTP | None) -> ftplib.FTP:
        if ftp is not None:
            try:
                self._cmd_active_set_socket_timeout(ftp, 5.0)
                ftp.sendcmd("NOOP")
                return ftp
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass
        n = self.connect()
        n.login(creds.user, creds.passw)
        n.set_pasv(not self.args.active)
        return n

    def _cmd_active_send_probe(self, ftp: ftplib.FTP, cmd: str) -> tuple[int | None, str, str | None]:
        try:
            self._cmd_active_set_socket_timeout(ftp, self._CMD_ACTIVE_PROBE_TIMEOUT)
            r = ftp.sendcmd(cmd)
            line = r.strip().split("\n")[0][:500]
            code = int(line[:3]) if len(line) >= 3 and line[:3].isdigit() else None
            self._dbg(f"{cmd} → {self._snip(line if code is None or line.startswith(str(code)) else f'{code} {line}')}")
            return code, line, None
        except ftplib.error_perm as e:
            s = str(e).strip()
            line = s.split("\n")[0][:500]
            code = int(line[:3]) if len(line) >= 3 and line[:3].isdigit() else None
            self._dbg(f"{cmd} → {self._snip(line if code is None or line.startswith(str(code)) else f'{code} {line}')}")
            return code, line, None
        except ftplib.error_temp as e:
            s = str(e).strip()
            line = s.split("\n")[0][:500]
            code = int(line[:3]) if len(line) >= 3 and line[:3].isdigit() else None
            self._dbg(f"{cmd} → {self._snip(line if code is None or line.startswith(str(code)) else f'{code} {line}')}")
            return code, line, None
        except (TimeoutError, socket.timeout, OSError, EOFError) as e:
            err = f"{type(e).__name__}: {e}"
            self._dbg(f"{cmd} → {self._snip(err)}")
            return None, "", err
        except Exception as e:
            self._dbg(f"{cmd} → {self._snip(str(e))}")
            return None, "", f"{type(e).__name__}: {e}"

    @staticmethod
    def _cmd_active_classify_code(code: int | None, error: str | None) -> str:
        if error:
            el = error.lower()
            if "timeout" in el or "timed out" in el:
                return "timeout_or_connection_lost"
            if "reset" in el or "broken pipe" in el or "eof" in el:
                return "connection_reset_or_eof"
            return "probe_error"
        if code == 530:
            return "not_logged_in_or_insufficient_privilege"
        if code == 550:
            return "action_denied_or_file_unavailable"
        if code is not None and 200 <= code < 300:
            return "command_accepted"
        if code in (501, 502, 504, 421):
            return "not_implemented_bad_sequence_or_syntax"
        if code == 500:
            return "syntax_error_or_unknown_command"
        if code is None:
            return "no_numeric_reply_code"
        return f"ftp_reply_{code}"

    def test_command_audit_active(
        self, creds: Creds, passive: CommandAuditResult | None
    ) -> CommandAuditActiveResult:
        """
        Safe SITE probes (no system paths). Per-probe socket timeout; DELE cleanup; 530 vs 550 in classification.
        """
        self._dbg(f"Safe SITE probes post-login as {creds.user!r}")
        timeout_s = self._CMD_ACTIVE_PROBE_TIMEOUT
        probe_name = f".ptsrvtester_probe_{secrets.token_hex(4)}"
        copy_name = f".ptsrvtester_probe_cp_{secrets.token_hex(4)}"
        link_name = f".ptsrvtester_probe_lnk_{secrets.token_hex(4)}"
        ftp: ftplib.FTP | None = None
        probes: list[CmdActiveProbeResult] = []
        probe_created = False
        cleanup_errs: list[str] = []

        def run_one(pid: str, cmd: str, adv_key: str) -> None:
            nonlocal ftp
            ftp = self._cmd_active_reconnect_if_needed(creds, ftp)
            code, line, err = self._cmd_active_send_probe(ftp, cmd)
            cls = self._cmd_active_classify_code(code, err)
            row = CmdActiveProbeResult(
                pid, cmd, code, line, cls, self._cmd_advertised_in_passive(passive, adv_key), err
            )
            probes.append(row)
            if not self.use_json:
                bullet, text = self._cmd_active_line(row)
                self._tprint(text, bullet)
                self._cmd_active_streamed = True

        try:
            ftp = self.connect()
            ftp.login(creds.user, creds.passw)
            ftp.set_pasv(not self.args.active)
            self._cmd_active_set_socket_timeout(ftp, timeout_s)
            try:
                ftp.storbinary(f"STOR {probe_name}", BytesIO(b"PTS"))
            except Exception as e:
                return CommandAuditActiveResult(
                    timeout_s, None, True, None, tuple(), str(e)
                )
            probe_created = True

            run_one("umask", "SITE UMASK", "umask")
            run_one("chmod", f"SITE CHMOD 644 {probe_name}", "chmod")
            run_one("chown", f"SITE CHOWN __ptsrvtest_invalid_user__ {probe_name}", "chown")
            run_one("symlink", f"SITE SYMLINK {probe_name} {link_name}", "symlink")
            run_one("cpfr", f"SITE CPFR {probe_name}", "cpfr")
            run_one("cpto", f"SITE CPTO {copy_name}", "cpto")
            run_one("exec", "SITE EXEC", "exec")
        finally:
            if probe_created:
                try:
                    cf = self._cmd_active_reconnect_if_needed(creds, ftp)
                    self._cmd_active_set_socket_timeout(cf, timeout_s)
                    for victim in (link_name, copy_name, probe_name):
                        try:
                            cf.delete(victim)
                        except ftplib.Error as e:
                            cleanup_errs.append(f"{victim}: {e}")
                        except Exception as e:
                            cleanup_errs.append(f"{victim}: {type(e).__name__}: {e}")
                    try:
                        cf.close()
                    except Exception:
                        pass
                except Exception as e:
                    cleanup_errs.append(f"cleanup: {e}")
            else:
                if ftp is not None:
                    try:
                        ftp.close()
                    except Exception:
                        pass

        ce = "; ".join(cleanup_errs) if cleanup_errs else None
        if ce and not self.use_json:
            self._tprint("Cleanup failed", "WARNING")
            self._cmd_active_streamed = True
        return CommandAuditActiveResult(
            timeout_s, probe_name, len(cleanup_errs) == 0, ce, tuple(probes), None
        )

    @staticmethod
    def _inv_recv_one_line_raw(
        sock: socket.socket, timeout: float, max_len: int = 65536
    ) -> tuple[bytes, str | None]:
        sock.settimeout(timeout)
        buf = bytearray()
        try:
            while len(buf) < max_len:
                ch = sock.recv(1)
                if not ch:
                    return bytes(buf), "connection_closed" if not buf else None
                buf += ch
                if buf.endswith(b"\n"):
                    break
            return bytes(buf), None
        except socket.timeout:
            return bytes(buf), "timeout"
        except OSError as e:
            return bytes(buf), f"{type(e).__name__}: {e}"

    @classmethod
    def _inv_read_ftp_reply_raw(
        cls, sock: socket.socket, timeout: float
    ) -> tuple[int | None, str, str | None]:
        lines: list[str] = []
        code: int | None = None
        err: str | None = None
        max_lines = 64
        for _ in range(max_lines):
            raw, line_err = cls._inv_recv_one_line_raw(sock, timeout)
            if line_err and line_err != "connection_closed":
                err = line_err
            if not raw:
                if not lines:
                    return None, "", err or "connection_closed"
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            lines.append(line)
            if len(line) >= 4 and line[0:3].isdigit():
                c = int(line[0:3])
                if line[3] == "-":
                    continue
                if line[3] == " ":
                    code = c
                    break
            elif len(line) >= 3 and line[0:3].isdigit() and len(line) == 3:
                code = int(line[0:3])
                break
            if line_err == "connection_closed":
                err = line_err
                break
            if err == "timeout":
                break
        else:
            err = err or "too_many_reply_lines"
        return code, "\n".join(lines), err

    @staticmethod
    def _inv_drain_control_socket(
        sock: socket.socket,
        max_bytes: int,
        chunk_timeout: float,
        restore_timeout: float | None,
    ) -> tuple[int, bytes]:
        """Read until idle timeout or EOF; avoids leaving tail bytes for a later session on same socket."""
        buf = bytearray()
        sock.settimeout(chunk_timeout)
        try:
            while len(buf) < max_bytes:
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
        finally:
            if restore_timeout is not None:
                try:
                    sock.settimeout(restore_timeout)
                except OSError:
                    pass
        return len(buf), bytes(buf)

    @staticmethod
    def _inv_audit_ssl_context() -> ssl.SSLContext:
        """
        Same idea as pentest/self-signed clients: wrap plain socket after implicit TLS or 234 (AUTH TLS).
        Uses create_default_context() (typically TLS 1.2+ only); handshake failure vs. old TLS 1.0/1.1-only
        servers may surface as connection/setup errors — see PTL-SVC-FTP-INVCOMM-implementation.md.
        """
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    @staticmethod
    def _inv_classify_ssl_handshake_error(exc: ssl.SSLError) -> tuple[bool, str]:
        """
        Returns (obsolete_tls_suspected_for_old_tls_finding, tls_handshake_hint).
        "Obsolete" branch: OpenSSL / Python wording for rejected legacy protocol version.
        """
        s = str(exc)
        sl = s.lower()
        sl_nospace = sl.replace(" ", "")
        definite = (
            "unsupported_protocol" in sl_nospace
            or "version_too_low" in sl_nospace
            or "wrong_version_number" in sl_nospace
            or "wrong version number" in sl
        )
        admin = (
            "The server likely requires obsolete TLS (e.g. 1.0/1.1) or offers an incompatible handshake; "
            "the client (Python ssl.create_default_context) typically requires TLS 1.2+. "
            "The invalid-command audit (-iv) over the encrypted channel could not complete. "
            "Obsolete protocol versions increase exposure to known protocol-level weaknesses "
            "(legacy stack — verify daemon version)."
        )
        if definite:
            return True, admin
        if any(
            x in sl
            for x in (
                "version",
                "protocol",
                "wrong alert",
                "alert handshake",
                "tlsv1",
                "sslv3",
            )
        ):
            return False, (
                "Potential TLS version/protocol mismatch (server may require TLS < 1.2). "
                "See setupError for OpenSSL/Python wording."
            )
        return False, f"TLS handshake error (see setupError): {s[:400]}"

    def _inv_wrap_tls_control_socket(
        self, ctx: ssl.SSLContext, raw_sock: socket.socket, host: str
    ) -> socket.socket:
        try:
            return ctx.wrap_socket(
                raw_sock, server_hostname=host if ssl.HAS_SNI else None
            )
        except ssl.SSLError as e:
            obsolete, hint = self._inv_classify_ssl_handshake_error(e)
            raise InvCmdAuditSetupError(
                f"TLS handshake failed: {e}",
                tls_handshake_hint=hint,
                obsolete_tls_suspected=obsolete,
            ) from e

    def _inv_open_control_socket_raw(self) -> socket.socket:
        """Raw control TCP (+ TLS); consume welcome. No ftplib makefile — safe for \\x00 on wire."""
        host = str(self.args.target.ip)
        port = self.args.target.port
        t = 10.0
        ctx = self._inv_audit_ssl_context()
        raw_sock = socket.create_connection((host, port), timeout=t)
        try:
            if self.args.tls:
                sock = self._inv_wrap_tls_control_socket(ctx, raw_sock, host)
                sock.settimeout(t)
                c, text, err = self._inv_read_ftp_reply_raw(sock, t)
                if c != 220:
                    sock.close()
                    raise OSError(f"Expected 220 after implicit TLS, got {c}: {text[:400]}")
                return sock

            if self.args.starttls:
                raw_sock.settimeout(t)
                c, text, err = self._inv_read_ftp_reply_raw(raw_sock, t)
                if c != 220:
                    raw_sock.close()
                    raise OSError(f"Expected 220 before STARTTLS, got {c}: {text[:400]}")
                raw_sock.sendall(b"AUTH TLS\r\n")
                c2, t2, err2 = self._inv_read_ftp_reply_raw(raw_sock, t)
                if c2 != 234:
                    raw_sock.close()
                    raise OSError(f"Expected 234 after AUTH TLS, got {c2}: {t2[:400]}")
                sock = self._inv_wrap_tls_control_socket(ctx, raw_sock, host)
                sock.settimeout(t)
                return sock

            raw_sock.settimeout(t)
            c, text, err = self._inv_read_ftp_reply_raw(raw_sock, t)
            if c != 220:
                raw_sock.close()
                raise OSError(f"Expected 220 welcome, got {c}: {text[:400]}")
            return raw_sock
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise

    @staticmethod
    def _inv_line_preview(payload: bytes, limit: int = 120) -> str:
        p = payload.replace(b"\r", b"").replace(b"\n", b"")
        if b"\x00" in p:
            p = p.replace(b"\x00", b"\\x00")
        try:
            s = p.decode("utf-8", errors="replace")
        except Exception:
            s = repr(p[:limit])
        return s if len(s) <= limit else s[: limit - 3] + "..."

    def _inv_probe_definitions(self) -> tuple[tuple[str, str, bytes], ...]:
        n = self._INV_AUDIT_LONG_LEN
        return (
            ("unknown_hello", "unknown_verb", b"HELLO"),
            ("user_typo", "syntax_typo", b"USERR ptsrvtest"),
            ("user_null_byte", "null_byte_injection", b"USER root\x00admin"),
            ("long_buffer_cwd", "buffer_long_line", b"CWD " + b"A" * n),
            ("long_buffer_user", "buffer_long_line", b"USER " + b"A" * n),
            ("format_string_stat", "format_string_probe", b"STAT %n%s%p%s%n"),
            ("path_traversal_rnfr", "path_traversal", b"RNFR ../../etc/passwd"),
            ("cmd_injection_site", "command_injection_site", b"SITE CHMOD 777; id; whoami"),
            ("bad_port", "data_channel_malformed", b"PORT 999,999,999,999,999,999"),
            ("pasv_garbage", "data_channel_malformed", b"PASV x"),
            ("list_typo", "syntax_typo", b"LISTT"),
            ("cwd_utf8", "encoding_stress", b"CWD " + "\u00e9test".encode("utf-8")),
            (
                "unicode_invalid_cwd",
                "encoding_stress",
                b"CWD " + b"\xff\xfe\xfd\xfc",
            ),
            # Last: may leave extra protocol data on the wire if the server parses multiple lines.
            ("double_newline_smuggle", "request_smuggling", b"USER test\r\n\r\nPASS test"),
        )

    def _inv_classify_probe(self, probe_id: str, code: int | None, recv_err: str | None) -> str:
        if recv_err in ("connection_closed",) or (
            recv_err and "reset" in recv_err.lower()
        ):
            return "connection_lost"
        if recv_err == "timeout":
            return "reply_timeout"
        if code is None:
            return "no_reply_code"
        if 200 <= code < 300:
            if (
                probe_id == "format_string_stat"
                and code in self._INV_STAT_SUCCESS_CODES
            ):
                return "stat_success_rfc_2xx"
            return "positive_2xx_unexpected"
        if code == 331 and probe_id == "user_null_byte":
            return "null_byte_user_truncation_331"
        if code == 230 and probe_id == "user_null_byte":
            return "null_byte_possible_login_230"
        if probe_id == "double_newline_smuggle" and code is not None:
            return "double_crlf_probe_reply"
        if 300 <= code < 400:
            return "continuation_3xx"
        if 400 <= code < 500:
            return "client_error_4xx"
        if 500 <= code < 600:
            return "server_error_5xx"
        return "other_reply"

    @classmethod
    def _inv_2xx_counts_toward_vulnerable(cls, probe_id: str, code: int) -> bool:
        """RFC-aligned filter: some 2xx are defined success for the command under test."""
        if probe_id == "format_string_stat" and code in cls._INV_STAT_SUCCESS_CODES:
            return False
        return True

    def _inv_raw_login(self, sock: socket.socket, creds: Creds, timeout: float) -> tuple[bool, str | None]:
        user_b = creds.user.encode("utf-8", errors="replace")
        pass_b = creds.passw.encode("utf-8", errors="replace")
        sock.sendall(b"USER " + user_b + b"\r\n")
        c, text, err = self._inv_read_ftp_reply_raw(sock, timeout)
        if err == "connection_closed":
            return False, "connection closed after USER"
        if c == 331 or c == 332:
            sock.sendall(b"PASS " + pass_b + b"\r\n")
            c2, t2, e2 = self._inv_read_ftp_reply_raw(sock, timeout)
            if c2 == 230 or c2 == 202:
                return True, None
            return False, f"PASS reply {c2}: {t2[:200]}"
        if c == 230:
            return True, None
        return False, f"USER reply {c}: {text[:200]}"

    def _inv_rate_session(
        self,
        probes: tuple[InvalidCmdProbeResult, ...],
        had_drop: bool,
        reconnect_ok: bool,
        null_suspect: bool,
    ) -> str:
        if any(
            p.reply_code is not None
            and 200 <= p.reply_code < 300
            and self._inv_2xx_counts_toward_vulnerable(p.probe_id, p.reply_code)
            for p in probes
        ):
            return "Vulnerable"
        if any(
            p.reply_code is not None
            and 300 <= p.reply_code < 400
            and p.probe_id in self._INV_3XX_CRITICAL_PROBE_IDS
            for p in probes
        ):
            return "Vulnerable"
        if any(p.classification == "null_byte_possible_login_230" for p in probes):
            return "Vulnerable"
        if had_drop:
            return "Degraded" if reconnect_ok else "Vulnerable"
        if null_suspect:
            return "Degraded"
        if any(
            p.classification == "continuation_3xx"
            and p.probe_id not in ("user_null_byte",)
            for p in probes
        ):
            return "Degraded"
        if any(
            p.probe_id in ("long_buffer_cwd", "long_buffer_user") and self._inv_pad_run(p.reply_text) == "A"
            for p in probes
        ):
            return "Degraded"
        return "Stable"

    def _inv_run_invalid_session(
        self, phase: str, sock: socket.socket, timeout: float
    ) -> InvalidCmdSessionResult:
        probes_out: list[InvalidCmdProbeResult] = []
        had_drop = False
        null_suspect = False
        stop = False
        self._inv_pad_char = None
        for probe_id, intent_label, payload in self._inv_probe_definitions():
            if stop:
                break
            line_on_wire = payload if payload.endswith(b"\r\n") else payload + b"\r\n"
            hexl = line_on_wire.hex()
            preview = self._inv_line_preview(payload)
            code: int | None = None
            text = ""
            recv_err: str | None = None
            ok_after = True
            err: str | None = None
            classification = "skipped"
            fu_cmd: str | None = None
            fu_code: int | None = None
            fu_snip: str | None = None
            nb_outcome: str | None = None
            try:
                sock.sendall(line_on_wire)
                code, text, recv_err = self._inv_read_ftp_reply_raw(sock, timeout)
                if recv_err in ("connection_closed", "timeout") or (
                    recv_err and "Broken pipe" in recv_err
                ):
                    ok_after = False
                    had_drop = True
                    stop = True
                if recv_err and recv_err not in ("connection_closed", "timeout"):
                    err = recv_err
            except (BrokenPipeError, ConnectionResetError, OSError) as e:
                ok_after = False
                had_drop = True
                stop = True
                err = f"{type(e).__name__}: {e}"
            if probe_id == "double_newline_smuggle" and ok_after:
                t_fu = min(self._INV_SMUGGLE_FOLLOWUP_TIMEOUT, timeout)
                extra_blocks: list[str] = []
                for _ in range(4):
                    c2, t2, e2 = self._inv_read_ftp_reply_raw(sock, t_fu)
                    if e2 == "connection_closed":
                        ok_after = False
                        had_drop = True
                        stop = True
                        recv_err = recv_err or e2
                        err = err or e2
                        break
                    has_body = bool((t2 or "").strip()) or c2 is not None
                    if e2 == "timeout" and not has_body:
                        break
                    if has_body:
                        extra_blocks.append(
                            f"(code={c2}) {t2}" if c2 is not None else (t2 or "")
                        )
                    if e2 == "timeout":
                        break
                if extra_blocks:
                    text = (text or "") + "\n--- smuggle_followup ---\n" + (
                        "\n--- smuggle_followup ---\n".join(extra_blocks)
                    )
                if ok_after:
                    n_drain, _dr = self._inv_drain_control_socket(
                        sock,
                        self._INV_DRAIN_MAX_BYTES,
                        self._INV_DRAIN_CHUNK_TIMEOUT,
                        timeout,
                    )
                    if n_drain:
                        text = (text or "") + f"\n--- drained_after_smuggle_bytes={n_drain} ---\n"
            classification = self._inv_classify_probe(probe_id, code, recv_err or err)
            if probe_id == "user_null_byte" and code in (331, 230):
                null_suspect = True
            if probe_id == "user_null_byte" and code == 331:
                nb_outcome = "truncation_username_prompt_password_331"
            elif probe_id == "user_null_byte" and code == 230 and ok_after:
                fu_cmd = "PWD"
                try:
                    sock.sendall(b"PWD\r\n")
                    pc, pt, pe = self._inv_read_ftp_reply_raw(sock, timeout)
                    fu_code = pc
                    fu_snip = (pt or "")[:800]
                    tl = (pt or "").lower()
                    if pc in (257, 250):
                        if "root" in tl or "/root" in tl:
                            nb_outcome = "critical_suspected_root_context_after_null_user_pwd_ok"
                        else:
                            nb_outcome = "logged_in_after_null_user_verify_with_pwd_response"
                    else:
                        nb_outcome = "logged_in_230_pwd_follow_up_unexpected"
                    if pe in ("connection_closed", "timeout") or (
                        pe and "Broken pipe" in pe
                    ):
                        ok_after = False
                        had_drop = True
                        stop = True
                except (BrokenPipeError, ConnectionResetError, OSError) as e:
                    ok_after = False
                    had_drop = True
                    stop = True
                    fu_snip = str(e)[:200]
                    nb_outcome = "logged_in_230_pwd_follow_up_failed"
            probes_out.append(
                InvalidCmdProbeResult(
                    phase,
                    probe_id,
                    intent_label,
                    hexl,
                    preview,
                    code,
                    text[: self._INV_AUDIT_REPLY_TEXT_MAX] if text else "",
                    classification,
                    ok_after,
                    err,
                    fu_cmd,
                    fu_code,
                    fu_snip,
                    nb_outcome,
                )
            )
            self._inv_emit_probe(probes_out[-1])

        reconnect_ok = False
        if had_drop:
            time.sleep(1.0)
            try:
                s2 = self._inv_open_control_socket_raw()
                s2.close()
                reconnect_ok = True
            except Exception:
                reconnect_ok = False
            if not self.use_json:
                self._dbg("Reconnect: ok" if reconnect_ok else "Reconnect: failed")
                if not reconnect_ok:
                    where = ""
                    if getattr(self, "_inv_show_phase", False):
                        where = "before login " if phase == "preAuth" else "after login "
                    self._tprint(f"A new connection {where}was refused after the drop", "VULN")

        rating = self._inv_rate_session(
            tuple(probes_out), had_drop, reconnect_ok, null_suspect
        )
        return InvalidCmdSessionResult(
            phase, tuple(probes_out), rating, null_suspect, had_drop
        )

    def _inv_overall_resilience(
        self, pre: InvalidCmdSessionResult | None, post: InvalidCmdSessionResult | None
    ) -> str:
        order = {"Stable": 0, "Degraded": 1, "Vulnerable": 2}
        best = "Stable"
        for s in (pre, post):
            if s is None:
                continue
            if order.get(s.resilience_rating, 0) > order[best]:
                best = s.resilience_rating
        return best

    def test_invalid_command_audit(
        self, creds: Creds | None
    ) -> InvalidCmdAuditResult:
        """
        PTL-SVC-FTP-INVCOMM: invalid / malformed control lines via raw socket (bytes on wire).
        Includes USER root\\x00… null-byte probe; resilienceRating Stable|Degraded|Vulnerable.
        """
        self._inv_terminal_emitted = False
        self._inv_login_note_emitted = False
        self._inv_show_phase = creds is not None
        timeout = self._INV_AUDIT_TIMEOUT
        pre: InvalidCmdSessionResult | None = None
        post: InvalidCmdSessionResult | None = None
        try:
            s = self._inv_open_control_socket_raw()
        except InvCmdAuditSetupError as e:
            return InvalidCmdAuditResult(
                timeout,
                None,
                None,
                "Stable",
                False,
                str(e),
                None,
                tls_handshake_hint=e.tls_handshake_hint,
                obsolete_tls_suspected=e.obsolete_tls_suspected,
            )
        except Exception as e:
            return InvalidCmdAuditResult(timeout, None, None, "Stable", False, str(e), None)
        try:
            pre = self._inv_run_invalid_session("preAuth", s, timeout)
        finally:
            try:
                s.close()
            except Exception:
                pass

        post: InvalidCmdSessionResult | None = None
        post_login_err: str | None = None
        post_tls_hint: str | None = None
        post_obsolete_tls = False
        if creds is not None:
            try:
                s2 = self._inv_open_control_socket_raw()
            except InvCmdAuditSetupError as e:
                post_login_err = f"post-auth connection: {e}"
                post_tls_hint = e.tls_handshake_hint
                post_obsolete_tls = e.obsolete_tls_suspected
            except Exception as e:
                post_login_err = f"post-auth connection: {e}"
            else:
                try:
                    ok, lerr = self._inv_raw_login(s2, creds, timeout)
                    if ok:
                        post = self._inv_run_invalid_session("postAuth", s2, timeout)
                    else:
                        post_login_err = lerr or "login failed"
                finally:
                    try:
                        s2.close()
                    except Exception:
                        pass

        overall = self._inv_overall_resilience(pre, post)
        null_any = bool(
            (pre and pre.null_byte_truncation_suspected)
            or (post and post.null_byte_truncation_suspected)
        )
        if post_login_err and not self.use_json:
            self._dbg(f"After login: {self._snip(post_login_err)}")
            self._tprint("Login failed. Commands after login were not tested.", "WARNING")
            self._inv_login_note_emitted = True
        return InvalidCmdAuditResult(
            timeout,
            pre,
            post,
            overall,
            null_any,
            None,
            post_login_err,
            tls_handshake_hint=post_tls_hint,
            obsolete_tls_suspected=post_obsolete_tls,
        )

    def test_encryption(self) -> EncryptionResult:
        """
        Test encryption options: plaintext (21), AUTH TLS (explicit), implicit TLS (990).
        Uses fresh connections; does not use self.args.tls/starttls.
        AUTH TLS sends AUTH TLS command then TLS handshake (RFC 2228).
        """
        host = self.args.target.ip
        port = self.args.target.port
        timeout = 10.0
        _ssl_ctx = ssl._create_unverified_context()
        tls_only_port = port == 990
        self._encryption_log = {}
        self._encryption_capture = None

        try:
            return self._encryption_run(
                host,
                port,
                timeout,
                _ssl_ctx,
                tls_only_port,
            )
        finally:
            self._encryption_capture = None
            self._modes_vv_indent = None

    def _encryption_run(
        self,
        host: str,
        port: int,
        timeout: float,
        _ssl_ctx,
        tls_only_port: bool,
    ) -> EncryptionResult:
        plaintext_ok = False
        plaintext_banner: str | None = None
        auth_tls_ok = False
        tls_ok = False
        plaintext_incomplete = False
        auth_tls_incomplete = False
        tls_incomplete = False

        if not tls_only_port:
            # 1. Plaintext (no TLS)
            self._encryption_capture = self._encryption_log.setdefault("Plaintext", [])
            try:
                ftp = ftplib.FTP()
                ftp.connect(host, port, timeout=timeout)
                welcome = ftp.welcome
                if isinstance(welcome, (bytes, bytearray)):
                    plaintext_banner = welcome.decode(errors="replace").strip()
                elif welcome:
                    plaintext_banner = str(welcome).strip()
                plaintext_ok = True
                self._ftp_vv_io("(connect)", plaintext_banner or "")
                if plaintext_banner:
                    self.note_poc(VULNS.Sniffable.value, ("(connect)", plaintext_banner))
                ftp.close()
            except Exception as e:
                plaintext_incomplete = self._ftp_text_is_unconfirmed(str(e))
                self._ftp_vv_io("(connect)", str(e))

            # 2. AUTH TLS (explicit: plain connect, then AUTH TLS + TLS handshake)
            self._encryption_capture = self._encryption_log.setdefault("AUTH TLS", [])
            try:
                ftp = ftplib.FTP_TLS()
                ftp.connect(host, port, timeout=timeout)
                self._ftp_vv_io("(connect)", ftp.welcome or "")
                resp = ftp.auth()
                self._ftp_vv_io("AUTH TLS", resp)
                auth_tls_ok = True
                ftp.close()
            except Exception as e:
                auth_tls_incomplete = self._ftp_text_is_unconfirmed(str(e))
                self._ftp_vv_io("AUTH TLS", str(e).strip())

        # 3. Implicit TLS (port 990)
        self._encryption_capture = self._encryption_log.setdefault("Implicit TLS", [])
        _connect_timeout = 15.0 if tls_only_port else timeout

        def _try_implicit_tls(sni):
            nonlocal tls_incomplete
            ftp = FTP_TLS_implicit()
            ftp.context = _ssl_ctx
            try:
                ftp.connect(host, port, timeout=_connect_timeout)
                self._ftp_vv_io("(connect)", ftp.welcome or "")
                return True
            except Exception as e:
                self._ftp_vv_io("(connect)", str(e))
                if self._ftp_text_is_unconfirmed(str(e)):
                    tls_incomplete = True
                return False
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        try:
            try:
                ipaddress.ip_address(host)
                _sni_first, _sni_fallback = None, host
            except ValueError:
                _sni_first, _sni_fallback = host, None
            for _sni in (_sni_first, _sni_fallback):
                if _sni is None and _sni_fallback is None:
                    continue
                try:
                    if _try_implicit_tls(_sni):
                        tls_ok = True
                        break
                except Exception:
                    pass
        except Exception:
            pass

        result = EncryptionResult(
            plaintext_ok,
            auth_tls_ok,
            tls_ok,
            plaintext_incomplete,
            auth_tls_incomplete,
            tls_incomplete,
            plaintext_banner,
        )
        self._encryption_capture = None
        self._encryption_replay(result)
        return result

    def _encryption_replay(self, enc: EncryptionResult) -> None:
        """Heading, the real exchange, then that mode's verdict."""
        log: dict = getattr(self, "_encryption_log", None) or {}
        any_ok = enc.plaintext_ok or enc.auth_tls_ok or enc.tls_ok
        any_inc = enc.plaintext_incomplete or enc.auth_tls_incomplete or enc.tls_incomplete
        plaintext_only = (
            enc.plaintext_ok and not enc.auth_tls_ok and not enc.tls_ok and not any_inc
        )

        def plain_verdict() -> tuple[str, str]:
            if enc.plaintext_ok and plaintext_only:
                return "VULN", "Plaintext only"
            if enc.plaintext_ok:
                bullet = "WARNING" if (enc.auth_tls_ok or enc.tls_ok or any_inc) else "NOTVULN"
                return bullet, "Plaintext"
            if enc.plaintext_incomplete:
                return "WARNING", "Plaintext timed out (not confirmed)"
            if any_ok or any_inc:
                return "NOTVULN", "Plaintext is not available"
            return "WARNING", "Could not connect. Encryption was not tested."

        def tls_verdict(ok: bool, incomplete: bool, label: str) -> tuple[str, str]:
            if ok:
                return "NOTVULN", label
            if incomplete:
                return "WARNING", f"{label} timed out (not confirmed)"
            return "NOTVULN", f"{label} is not available"

        sections = (
            ("Plaintext", plain_verdict),
            ("AUTH TLS", lambda: tls_verdict(enc.auth_tls_ok, enc.auth_tls_incomplete, "AUTH TLS")),
            ("Implicit TLS", lambda: tls_verdict(enc.tls_ok, enc.tls_incomplete, "Implicit TLS")),
        )
        shown = [(title, verdict()) for title, verdict in sections if log.get(title)]
        if not shown:
            return
        if self.use_json:
            for title, _verdict in shown:
                for send, recv in log[title]:
                    self._ftp_vv_io(send, recv)
            return
        for title, (bullet, text) in shown:
            self._tprint(title, "INFO", indent=4)
            self._modes_vv_indent = 8
            for send, recv in log[title]:
                self._ftp_vv_io(send, recv)
            self._tprint(text, bullet, indent=8)
        self._encryption_streamed = True
        self._modes_vv_indent = None

    def _stream_banner_result(self) -> None:
        """Stream banner + Service Identification immediately (thread-safe)."""
        pp = self._ptprint_raw
        show = not self.use_json
        if not (info := self.results.info) or info.banner is None:
            return
        with self._output_lock:
            sid = identify_service(info.banner)
            if sid is None:
                banner_bullet = "NOTVULN"
            elif sid.version is not None:
                banner_bullet = "VULN"
            else:
                banner_bullet = "WARNING"
            pp(info.banner, bullet_type=banner_bullet, condition=show, indent=4)
            if sid is not None:
                self._ptprint("Service Identification", Out.INFO)
                pp(
                    f"Product:  {sid.product}",
                    bullet_type="VULN" if sid.product else "TEXT",
                    condition=show,
                    indent=4,
                )
                version_known = bool(sid.version)
                pp(
                    f"Version:  {sid.version if version_known else 'unknown'}",
                    bullet_type="VULN" if version_known else "TEXT",
                    condition=show,
                    indent=4,
                )
                pp(
                    f"CPE:      {sid.cpe}",
                    bullet_type="VULN" if sid.cpe else "TEXT",
                    condition=show,
                    indent=4,
                )

    _FTP_HELP_TOKEN = re.compile(r"^[A-Z][A-Z0-9]{0,15}\*?$")
    # Words that open a SITE HELP sentence, not an extension name.
    _FTP_SITE_EXT_SKIP = frozenset({
        "THE", "FOLLOWING", "SITE", "EXTENSIONS", "EXTENSION", "COMMANDS", "COMMAND",
        "ARE", "RECOGNIZED", "DIRECT", "COMMENTS", "THIS", "SERVER", "SYNTAX", "USAGE", "END",
    })
    # SITE EXEC is omitted: a listed name is not proof that a command runs.
    _FTP_SITE_EXT_VULN = {
        "CHMOD": "CmdChmod",
        "CHOWN": "CmdChown",
        "CPFR": "CmdCopy",
        "CPTO": "CmdCopy",
        "UMASK": "CmdUmask",
        "SYMLINK": "CmdLn",
        "LINK": "CmdLn",
        "LN": "CmdLn",
    }
    # RFC 959 / RFC 3659 / RFC 5797. These stay out of PTV-SVC-FTP-CMD.
    _FTP_CMD_WARNING = frozenset({
        "ACCT", "REIN", "SYST", "STAT", "LIST", "NLST", "RETR", "STOR", "APPE",
        "DELE", "MKD", "RMD", "RNFR", "RNTO", "STOU", "REST", "PASV", "PORT",
        "EPRT", "SIZE", "MDTM", "SMNT", "MLST", "MLSD", "HOST", "CCC", "PROT",
        "XMKD", "XRMD", "LPRT", "LPSV",
    })
    # SITE warnings that do not have their own screenshot code.
    _FTP_SITE_WARNING = frozenset({"IDLE", "UTIME", "MKDIR", "RMDIR"})

    def _ftp_commands_encrypted(self) -> bool:
        port = getattr(getattr(self.args, "target", None), "port", None)
        return bool(port == 990 or getattr(self.args, "tls", False) or getattr(self.args, "starttls", False))

    def _ftp_help_command_rows(self, help_text: str) -> list[tuple[str, bool]]:
        """Implemented command names from a HELP listing. A trailing * means unimplemented."""
        rows: list[tuple[str, bool]] = []
        seen: set[str] = set()
        for raw in (help_text or "").replace("\r", "").splitlines():
            body = re.sub(r"^\d{3}[ -]", "", raw).strip()
            toks = body.split()
            if not toks:
                continue
            matched = [t for t in toks if self._FTP_HELP_TOKEN.match(t)]
            if not matched or len(matched) != len(toks):
                continue
            for tok in matched:
                implemented = not tok.endswith("*")
                name = tok[:-1] if tok.endswith("*") else tok
                if name in seen:
                    continue
                seen.add(name)
                if implemented:
                    rows.append((name, True))
        return rows

    def _ftp_command_level(self, name: str) -> str:
        """OK or WARNING from the command table. Screenshot SITE commands are separate."""
        if name in self._FTP_CMD_WARNING:
            return "WARNING"
        return "OK"

    def _ftp_site_level(self, name: str) -> str:
        """ERROR for a screenshot code, WARNING for the shared list, OK otherwise."""
        if name in self._FTP_SITE_EXT_VULN:
            return "ERROR"
        if name in self._FTP_SITE_WARNING:
            return "WARNING"
        return "OK"

    def _ftp_command_rows(self, help_text: str | None, syst: str | None, stat: str | None) -> list[tuple[str, str]]:
        """One (label, level) row per advertised command, in EHLO/CAPA order."""
        text = help_text or ""
        listed = self._ftp_help_command_rows(text)
        names = {name for name, _ in listed}
        rows: list[tuple[str, str]] = []
        syst_body = ""
        if syst:
            m = re.match(r"^\s*215[ -](.*)$", syst, re.S)
            syst_body = (m.group(1) if m else "").strip().splitlines()[0].strip() if m else ""
        for name, _implemented in listed:
            label = name
            level = self._ftp_command_level(name)
            if name == "SYST" and syst_body:
                label = f"SYST {syst_body}"
            rows.append((label, level))
        if "SYST" not in names and syst_body:
            rows.append((f"SYST {syst_body}", "WARNING"))
        if listed and "AUTH" not in names and not self._ftp_commands_encrypted():
            # RFC 4217: cleartext FTP should offer AUTH TLS, as EHLO should offer STARTTLS.
            rows.append(("AUTH TLS (is not allowed)", "ERROR"))
        email = re.search(r"[\w.+-]+@[\w.-]+\.\w+", text)
        if email:
            rows.append((f"HELP contact {email.group(0)}", "WARNING"))
        if help_text and not listed and not rows:
            # 530 means this attempt was not logged in. 500/502 means HELP is not implemented.
            code = help_text.strip()[:3]
            if code == "530":
                return rows
            if code in ("500", "502"):
                rows.append((f"HELP {code}", "OK"))
            else:
                rows.append((f"HELP: {self._snip(help_text)}", "WARNING"))
        return rows

    @staticmethod
    def _ftp_command_bullet(level: str) -> str:
        if level == "ERROR":
            return "VULN"
        if level == "WARNING":
            return "WARNING"
        return "NOTVULN"

    def _stream_commands_result(self) -> None:
        """HELP/SYST/STAT as one classified list. -vv lines were recorded in info()."""
        if getattr(self, "_commands_streamed", False):
            return
        if not self.results.commands_requested or self.use_json:
            return
        if not (info := self.results.info):
            return
        if info.help_response is None and info.syst is None and info.stat is None:
            return
        before = getattr(self, "_commands_before_info", None)
        title = "FTP commands (TLS)" if self._ftp_commands_encrypted() else "FTP commands (PLAIN)"
        extensions = tuple(getattr(self.results, "site_extensions", ()) or ())
        with self._output_lock:
            self._ptprint(title, Out.INFO)
            if before is not None:
                self._ptprint("Before login", Out.INFO)
                self._stream_command_rows(before.help_response, before.syst, before.stat)
                self._ptprint("After login", Out.INFO)
            self._stream_command_rows(info.help_response, info.syst, info.stat)
            note = getattr(self, "_commands_login_note", None)
            if note:
                self._ptprint_raw(note, bullet_type="WARNING", condition=True, indent=4)
            if extensions:
                self._ptprint("SITE extensions", Out.INFO)
                for name in extensions:
                    self._ptprint_raw(
                        name,
                        bullet_type=self._ftp_command_bullet(self._ftp_site_level(name)),
                        condition=True,
                        indent=4,
                    )
        self._commands_streamed = True

    def _stream_command_rows(
        self, help_text: str | None, syst: str | None, stat: str | None, *, indent: int = 4
    ) -> None:
        rows = self._ftp_command_rows(help_text, syst, stat)
        if rows:
            for label, level in rows:
                self._ptprint_raw(
                    label,
                    bullet_type=self._ftp_command_bullet(level),
                    condition=True,
                    indent=indent,
                )
            return
        if help_text and help_text.strip().startswith("530"):
            self._ptprint_raw(
                "Command list was not returned. Login is required.",
                bullet_type="WARNING",
                condition=True,
                indent=indent,
            )
            return
        self._ptprint_raw(
            "Command list was not returned.",
            bullet_type="WARNING",
            condition=True,
            indent=indent,
        )

    def _stream_site_names(self, *, indent: int = 8) -> None:
        for name in tuple(getattr(self.results, "site_extensions", ()) or ()):
            self._ptprint_raw(
                name,
                bullet_type=self._ftp_command_bullet(self._ftp_site_level(name)),
                condition=True,
                indent=indent,
            )

    def _commands_reread(self, creds) -> None:
        """After a login, read HELP, SYST and STAT again. A 530 reply is not a command list."""
        info = self.results.info
        if info is None or creds is None:
            return
        ftp = getattr(self, "ftp", None)
        reuse = ftp is not None and creds.user == "anonymous" and self.results.anonymous
        if not reuse:
            try:
                ftp = self.connect(trace=True)
            except Exception as ex:
                self._ftp_vv_io("(connect)", str(ex))
                self._commands_login_note = "Could not connect. Commands after login were not tested."
                return
            self.ftp = ftp
            if not self._ftp_login_keep(ftp, creds):
                self._commands_login_note = "Login failed. Commands after login were not tested."
                return
        help_response = self._ftp_send_cmd(ftp, "HELP")
        syst = self._ftp_send_cmd(ftp, "SYST")
        stat = self._ftp_send_cmd(ftp, "STAT")
        self._commands_before_info = info
        self.results.info = InfoResult(info.banner, help_response, syst, stat)

    def _ftp_login_keep(self, ftp: ftplib.FTP, creds) -> bool:
        user = creds.user
        password = creds.passw or ""
        if user == "anonymous" and not password:
            password = "anonymous@"
        try:
            user_reply = ftp.sendcmd(f"USER {user}")
        except ftplib.Error as e:
            self._ftp_vv_io(f"USER {user}", str(e).strip())
            return False
        self._ftp_vv_io(f"USER {user}", user_reply)
        if str(user_reply)[:1] == "2":
            return True
        if str(user_reply)[:1] != "3":
            return False
        try:
            pass_reply = ftp.sendcmd(f"PASS {password}")
        except ftplib.Error as e:
            self._ftp_vv_io(f"PASS {password}", str(e).strip())
            return False
        self._ftp_vv_io(f"PASS {password}", pass_reply)
        return str(pass_reply)[:1] == "2"

    def _ftp_site_extension_names(self, text: str) -> list[str]:
        """Extension names from SITE HELP. One name per advertised command, server order."""
        names: list[str] = []
        seen: set[str] = set()
        for raw in (text or "").replace("\r", "").splitlines():
            body = re.sub(r"^\d{3}[ -]", "", raw).strip()
            if not body:
                continue
            site_arg = re.match(r"SITE\s+([A-Z][A-Z0-9]{0,15}\*?)\b", body)
            if site_arg:
                candidates = [site_arg.group(1)]
            else:
                toks = body.split()
                if toks and all(self._FTP_HELP_TOKEN.match(tok) for tok in toks):
                    candidates = toks
                elif toks and self._FTP_HELP_TOKEN.match(toks[0]):
                    candidates = [toks[0]]
                else:
                    continue
            for tok in candidates:
                implemented = not tok.endswith("*")
                name = (tok[:-1] if tok.endswith("*") else tok).upper()
                if not implemented or name in self._FTP_SITE_EXT_SKIP or name in seen:
                    continue
                seen.add(name)
                names.append(name)
        return names

    def _ftp_mark_reply(self, reply: str, name: str) -> str:
        """Full server reply. Only the line that names ``name`` is wrapped in ``**``."""
        marked: list[str] = []
        for raw in str(reply).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = raw.strip()
            if not line:
                continue
            if re.search(rf"\b{re.escape(name)}\b", line):
                marked.append(f"**{line}**")
            else:
                marked.append(line)
        return "\n".join(marked)

    def _ftp_mark_commands(self, reply: str, names: set[str]) -> str:
        """Full HELP reply. Only a warning command name is wrapped in ``**``."""
        marked: list[str] = []

        def repl(match: re.Match[str]) -> str:
            tok = match.group(0)
            base = tok[:-1] if tok.endswith("*") else tok
            if base in names:
                return f"**{tok}**"
            return tok

        for raw in str(reply).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = raw.strip()
            if not line:
                continue
            if names:
                line = re.sub(r"\b[A-Z][A-Z0-9]{0,15}\*?\b", repl, line)
            marked.append(line)
        return "\n".join(marked)

    def _record_command_findings(self) -> None:
        """Screenshot SITE commands keep their own codes. Other warnings share one."""
        info = self.results.info
        if info is None:
            return
        warnings: list[str] = []
        seen: set[str] = set()
        for name, _implemented in self._ftp_help_command_rows(info.help_response or ""):
            if name not in self._FTP_CMD_WARNING or name in seen:
                continue
            seen.add(name)
            warnings.append(name)
        syst = info.syst or ""
        if "SYST" not in seen and re.match(r"^\s*215\b", syst):
            seen.add("SYST")
            warnings.append("SYST")
        for name in tuple(getattr(self.results, "site_extensions", ()) or ()):
            if name not in self._FTP_SITE_WARNING:
                continue
            label = f"SITE {name}"
            if label in seen:
                continue
            seen.add(label)
            warnings.append(label)
        self.results.command_warnings = tuple(warnings)
        help_text = info.help_response or ""
        if not warnings or not self._ftp_server_reply(help_text):
            return
        code = VULNS.Cmd.value
        if code in self._vuln_poc:
            return
        tokens = {name for name in warnings if not name.startswith("SITE ")}
        marked = self._ftp_mark_commands(help_text, tokens)
        header = "Potential danger supported commands: " + ", ".join(warnings)
        self._vuln_poc[code] = header + "\r\n" + format_poc(("HELP", marked))

    def _collect_site_extensions(self) -> None:
        """When HELP lists SITE, ask SITE HELP and keep the extension names."""
        info = self.results.info
        if info is None or not info.help_response:
            return
        listed = {name for name, _ in self._ftp_help_command_rows(info.help_response)}
        if "SITE" not in listed:
            return
        ftp = getattr(self, "ftp", None)
        try:
            if ftp is None:
                ftp = self.connect(trace=True)
                self.ftp = ftp
            reply = self._ftp_send_cmd(ftp, "SITE HELP")
        except Exception as ex:
            self._ftp_vv_io("SITE HELP", str(ex))
            return
        names = self._ftp_site_extension_names(reply)
        if not names:
            return
        self.results.site_help = reply
        self.results.site_extensions = tuple(names)
        for name in names:
            member = self._FTP_SITE_EXT_VULN.get(name)
            if not member:
                continue
            code = getattr(VULNS, member).value
            self.note_poc(code, ("SITE HELP", self._ftp_mark_reply(reply, name)))

    def _stream_encryption_result(self) -> None:
        """Stream encryption test result to terminal (thread-safe)."""
        if getattr(self, "_encryption_streamed", False):
            return
        pp = self._ptprint_raw
        show = not self.use_json
        with self._output_lock:
            if (encryption_error := self.results.encryption_error) is not None:
                pp(f"Encryption test failed: {encryption_error}", bullet_type="VULN", condition=show, indent=4)
                return
            enc = self.results.encryption
            if enc is None:
                return
            any_ok = enc.plaintext_ok or enc.auth_tls_ok or enc.tls_ok
            any_inc = enc.plaintext_incomplete or enc.auth_tls_incomplete or enc.tls_incomplete
            plaintext_only = (
                enc.plaintext_ok and not enc.auth_tls_ok and not enc.tls_ok and not any_inc
            )
            if not any_ok and any_inc:
                pp(
                    "Could not connect. Encryption was not tested.",
                    bullet_type="WARNING",
                    condition=show,
                    indent=4,
                )
            elif plaintext_only:
                pp("Plaintext only", bullet_type="VULN", condition=show, indent=4)
            elif any_ok or any_inc:
                if enc.plaintext_ok:
                    bullet = "WARNING" if (enc.auth_tls_ok or enc.tls_ok or any_inc) else "NOTVULN"
                    pp("Plaintext", bullet_type=bullet, condition=show, indent=4)
                elif enc.plaintext_incomplete:
                    pp("Plaintext timed out (not confirmed)", bullet_type="WARNING", condition=show, indent=4)
                if enc.auth_tls_ok:
                    pp("AUTH TLS", bullet_type="NOTVULN", condition=show, indent=4)
                elif enc.auth_tls_incomplete:
                    pp("AUTH TLS timed out (not confirmed)", bullet_type="WARNING", condition=show, indent=4)
                if enc.tls_ok:
                    pp("Implicit TLS", bullet_type="NOTVULN", condition=show, indent=4)
                elif enc.tls_incomplete:
                    pp("Implicit TLS timed out (not confirmed)", bullet_type="WARNING", condition=show, indent=4)
            else:
                pp(
                    "Could not connect. Encryption was not tested.",
                    bullet_type="WARNING",
                    condition=show,
                    indent=4,
                )

    def _stream_anonymous_result(self) -> None:
        """Stream anonymous auth result immediately (thread-safe)."""
        pp = self._ptprint_raw
        show = not self.use_json
        if (anonymous := self.results.anonymous) is None:
            return
        with self._output_lock:
            if anonymous:
                pp("Enabled", bullet_type="VULN", condition=show, indent=4)
            else:
                pp("Disabled", bullet_type="NOTVULN", condition=show, indent=4)

    @staticmethod
    def _access_fact(value: str | None) -> str:
        return value if value else "no"

    def _stream_access_check_terminal(self) -> None:
        """Print --access results under [+] Access check."""
        if self.use_json or getattr(self, "_access_streamed", False):
            return
        pp = self._ptprint_raw
        show = not self.use_json
        access = self.results.access
        if access is None:
            return
        with self._output_lock:
            if access.errors:
                for e in access.errors:
                    pp(e, bullet_type="WARNING", condition=show, indent=4)
            if access.results:
                for p in access.results:
                    pp(
                        f"user: {p.creds.user}, password: {p.creds.passw}",
                        bullet_type="TEXT",
                        condition=show,
                        indent=4,
                    )
                    if (
                        p.dirlist is None
                        and not p.write
                        and not p.read
                        and not p.delete
                        and any(self._ftp_text_is_unconfirmed(err) for err in (access.errors or []))
                    ):
                        pp(
                            "Access was not confirmed. The connection timed out or never completed.",
                            bullet_type="WARNING",
                            condition=show,
                            indent=8,
                        )
                        continue
                    listing = "yes" if p.dirlist is not None else "no"
                    for line in (
                        f"Directory listing: {listing}",
                        f"Read: {self._access_fact(p.read)}",
                        f"Rewrite: {self._access_fact(p.write)}",
                        f"Delete: {self._access_fact(p.delete)}",
                    ):
                        pp(line, bullet_type="TEXT", condition=show, indent=8)
            if access.errors and self.results.anonymous is not True:
                pp(
                    "Use --anonymous (-A), or -u USER -p PASS, or wordlists (-U/-P).",
                    bullet_type="WARNING",
                    condition=show,
                    indent=4,
                )

    def _stream_brute_result(self, *, focus: str = "all") -> None:
        """``block`` is BRUTE, ``creds`` is WEAK and RECYKL, ``all`` prints both."""
        creds = self.results.creds
        guessing = getattr(self, "_brute_guessing", None)
        if (creds is None or len(creds) == 0) and guessing is None:
            return
        show_creds = focus in ("all", "creds")
        show_block = focus in ("all", "block")
        with self._output_lock:
            if show_creds and creds:
                n = len(creds)
                word = "login" if n == 1 else "logins"
                self._ptprint_raw(
                    f"Found {n} valid {word}",
                    bullet_type="TITLE",
                    condition=not self.use_json,
                    indent=4,
                    colortext=False,
                )
            elif show_creds and guessing in ("not_limited", "stopped", "insufficient"):
                self._tprint("No valid login found", "NOTVULN")
            if not show_block:
                if guessing == "not_tested":
                    self._tprint(
                        getattr(self, "_brute_guessing_detail", None)
                        or "Could not connect. Password guessing was not tested.",
                        "WARNING",
                    )
                return
            if guessing == "insufficient":
                self._tprint(
                    "The test cannot be evaluated. At least 50 combinations must be tested.",
                    "WARNING",
                )
            elif guessing == "not_limited":
                self._tprint("No protection against password guessing", "VULN")
            elif guessing == "stopped":
                paren = getattr(self, "_brute_block_paren", None)
                msg = f"Attack was blocked ({paren})" if paren else "Attack was blocked"
                self._tprint(msg, "NOTVULN")
            elif guessing == "not_tested":
                self._tprint(
                    getattr(self, "_brute_guessing_detail", None)
                    or "Could not connect. Password guessing was not tested.",
                    "WARNING",
                )

    def _stream_directory_listing_result(self) -> None:
        if self.use_json or not self.args.access_list:
            return
        access = self.results.access
        if access is None or access.results is None:
            return
        with self._output_lock:
            try:
                p = next(p for p in access.results if p.dirlist is not None and len(p.dirlist) > 0)
                self._ptprint("Directory listing", Out.INFO)
                for line in "\n".join(p.dirlist).splitlines():
                    self._tprint(line, "TEXT", indent=4)
            except StopIteration:
                self._ptprint("Directory listing failed (no access or empty listing)", Out.INFO)

    def _stream_path_enum_result(self) -> None:
        if self.use_json or getattr(self, "_enumpath_streamed", False):
            return
        err = getattr(self.results, "path_enum_error", None)
        if err is not None:
            self._tprint(err, "WARNING" if self._is_login_skip(err) else "VULN")
            return
        self._tprint("No files or directories found", "NOTVULN", indent=0)

    def _modes_probe_text(self, probe: ModeCommandProbe) -> str:
        if probe.kind == "supported":
            return f"{probe.command}: supported"
        if probe.kind == "unsupported":
            return f"{probe.command}: not supported"
        if probe.kind == "login":
            return f"{probe.command}: login required"
        reply = self._snip(probe.reply) if probe.reply else ""
        if probe.code and reply:
            return f"{probe.command}: not confirmed ({reply})"
        return f"{probe.command}: not confirmed"

    @staticmethod
    def _modes_probe_bullet(probe: ModeCommandProbe) -> str:
        if probe.kind in ("supported", "unsupported"):
            return "NOTVULN"
        return "WARNING"

    def _stream_modes_result(self) -> None:
        if self.use_json or getattr(self, "_modes_streamed", False):
            return
        with self._output_lock:
            err = getattr(self.results, "modes_error", None)
            modes = getattr(self.results, "modes", None)
            if modes is None:
                if err:
                    self._tprint(err, "WARNING" if self._is_login_skip(err) else "VULN")
                return
            if modes.connect_error:
                self._tprint(modes.connect_error, "WARNING")
                return
            for title, phase in (("Before login", "before"), ("After login", "after")):
                rows = [probe for probe in modes.probes if probe.phase == phase]
                if not rows:
                    continue
                self._tprint(title, "TEXT")
                for probe in rows:
                    self._tprint(self._modes_probe_text(probe), self._modes_probe_bullet(probe), indent=8)
            if not any(probe.phase == "after" for probe in modes.probes) and modes.login_note:
                self._tprint(modes.login_note, "WARNING")
            if modes.passive_transfer == "available":
                self._tprint("Passive transfer: available", "NOTVULN")
            elif modes.passive_transfer == "unconfirmed":
                self._tprint("Passive transfer was not confirmed", "WARNING")
            if modes.active_transfer == "available":
                self._tprint("Active transfer: available", "NOTVULN")
            elif modes.active_transfer == "unconfirmed":
                self._tprint("Active transfer was not confirmed", "WARNING")
                if modes.active_transfer_timeout:
                    self._tprint(
                        "Active mode was not confirmed. A timeout can also mean the tester is behind NAT or a firewall.",
                        "WARNING",
                    )
            if modes.pasv_ip_leak:
                self._tprint(
                    f"PASV Internal IP Leak: server advertised {modes.pasv_ip_leak}",
                    "VULN",
                )

    def _stream_pasv_port_range_result(self) -> None:
        if self.use_json or getattr(self, "_pasvport_streamed", False):
            return
        err = getattr(self.results, "pasv_port_range_error", None)
        if err is not None:
            bullet = "WARNING" if self._ftp_text_is_unconfirmed(err) or self._is_login_skip(err) else "VULN"
            self._tprint(err, bullet)
        elif (ppr := getattr(self.results, "pasv_port_range", None)) is not None:
            self._pasvport_report(ppr)

    def _stream_conn_limits_result(self) -> None:
        if self.use_json or getattr(self, "_connlim_streamed", False):
            return
        err = getattr(self.results, "conn_limits_error", None)
        if err is not None:
            self._tprint(f"Connection limits test failed: {err}", "VULN")

    def _stream_chroot_audit_result(self) -> None:
        if self.use_json or getattr(self, "_chroot_streamed", False):
            return
        with self._output_lock:
            if (err := getattr(self.results, "chroot_audit_error", None)) is not None:
                bullet = "WARNING" if self._ftp_text_is_unconfirmed(err) or self._is_login_skip(err) else "VULN"
                self._tprint(err, bullet)

    def _stream_active_audit_result(self) -> None:
        if self.use_json:
            return
        with self._output_lock:
            if (err := getattr(self.results, "active_audit_error", None)) is not None:
                self._ptprint("Active mode policy", Out.INFO)
                self._tprint(err, "VULN")
            elif (aa := getattr(self.results, "active_audit", None)) is not None:
                self._print_active_audit_terminal(aa)

    def _stream_cmd_audit_result(self) -> None:
        if self.use_json or getattr(self, "_cmd_audit_streamed", False):
            return
        with self._output_lock:
            if (err := getattr(self.results, "cmd_audit_error", None)) is not None:
                bullet = "WARNING" if self._ftp_text_is_unconfirmed(err) else "VULN"
                self._tprint("Could not connect. Commands were not tested." if bullet == "WARNING" else err, bullet)
            elif (ca := getattr(self.results, "cmd_audit", None)) is not None:
                self._print_cmd_audit_terminal(ca)

    def _stream_cmd_audit_active_result(self) -> None:
        if self.use_json or getattr(self, "_cmd_active_streamed", False):
            return
        with self._output_lock:
            if (err := getattr(self.results, "cmd_audit_active_error", None)) is not None:
                bullet = "WARNING" if self._ftp_text_is_unconfirmed(err) or self._is_login_skip(err) else "VULN"
                self._tprint(err, bullet)
            elif (caa := getattr(self.results, "cmd_audit_active", None)) is not None:
                if caa.setup_error:
                    bullet = "WARNING" if self._ftp_text_is_unconfirmed(caa.setup_error) else "VULN"
                    self._tprint(caa.setup_error, bullet)
                else:
                    for p in caa.probes:
                        bullet, text = self._cmd_active_line(p)
                        self._tprint(text, bullet)
                    if not caa.cleanup_ok:
                        self._tprint("Cleanup failed", "WARNING")

    def _stream_invalid_cmd_audit_result(self) -> None:
        if self.use_json:
            return
        with self._output_lock:
            if (err := getattr(self.results, "invalid_cmd_audit_error", None)) is not None:
                self._tprint(f"Invalid commands test failed: {self._snip(err)}", "WARNING")
            elif (inv := getattr(self.results, "invalid_cmd_audit", None)) is not None:
                self._print_invalid_cmd_audit_terminal(inv)

    def _stream_user_enum_result(self) -> None:
        if self.use_json:
            return
        with self._output_lock:
            if (err := getattr(self.results, "user_enum_error", None)) is not None:
                self._ptprint("Username enumeration audit (-eu / PTL-SVC-FTP-USRENUM)", Out.INFO)
                self._tprint(err, "VULN")
            elif (ue := getattr(self.results, "user_enum", None)) is not None:
                self._print_user_enum_terminal(ue)

    def _stream_eicar_audit_result(self) -> None:
        if self.use_json:
            return
        with self._output_lock:
            if (err := getattr(self.results, "eicar_audit_error", None)) is not None:
                self._ptprint("Antivirus probe (EICAR)", Out.INFO)
                self._tprint(err, "VULN")
            elif (ea := getattr(self.results, "eicar_audit", None)) is not None:
                self._print_eicar_audit_terminal(ea)

    def _stream_dos_audit_result(self) -> None:
        if self.use_json:
            return
        with self._output_lock:
            if (err := getattr(self.results, "dos_audit_error", None)) is not None:
                self._tprint(err, "WARNING" if self._is_login_skip(err) else "VULN")
            elif (dos := getattr(self.results, "dos_audit", None)) is not None:
                self._print_ftp_dos_audit_terminal(dos)

    def _stream_bounce_result(self) -> None:
        if self.use_json or (bounce := self.results.bounce) is None:
            return
        with self._output_lock:
            if (creds := bounce.used_creds) is None:
                self._ptprint("Bounce attack failed (no valid credentials)", Out.INFO)
                return
            self._ptprint("Bounce attack", Out.INFO)
            self._tprint(f"Creds used: {creds.user}:{creds.passw}", "TEXT")
            if bounce.bounce_accepted:
                self._tprint("Bounce is allowed", "VULN")
            else:
                self._tprint("Bounce is denied", "NOTVULN")
            if not bounce.bounce_accepted:
                return
            if (r := bounce.request) is None:
                self._tprint(f"Target port reachable: {bounce.port_accessible}", "TEXT", indent=8)
            else:
                res = f"Yes ({r.ftpserver_filepath})" if r.stored else "No"
                self._tprint(f"Stored on FTP server: {res}", "TEXT", indent=8)
                res = "Yes" if r.uploaded else "No"
                self._tprint(f"Sent to bounce target: {res}", "TEXT", indent=8)
                res = "Yes" if r.cleaned else "No"
                self._tprint(f"Cleaned up: {res}", "TEXT", indent=8)

    _FTP_BRUTE_LOCK_RE = re.compile(
        r"lock(?:ed|out)?|too many|banned|blocked|try again|exceed|throttl",
        re.I,
    )

    def _ftp_brute_note_hit(self, cred: Creds, user_reply: str, pass_reply: str) -> None:
        """Accepted USER/PASS proves WEAK and RECYKL."""
        pairs: list[tuple[str, str]] = []
        if user_reply:
            pairs.append((f"USER {cred.user}", user_reply))
        if pass_reply:
            secret = '""' if cred.passw == "" else cred.passw
            pairs.append((f"PASS {secret}", pass_reply))
        if not pairs:
            return
        self.note_poc(VULNS.WeakCreds.value, *pairs)
        self.note_poc(VULNS.Recykl.value, *pairs)

    def _ftp_brute_hit(self, output, cred: Creds) -> None:
        if output is None or self.use_json:
            return
        user_line = out_if(f"user:{' ' * 5}{cred.user}", "VULN", True, colortext=False, indent=0)
        pass_line = out_if(
            f"password: {shown_password(cred.passw)}", "TEXT", True, colortext=False, indent=4,
        )
        if user_line:
            output.add_string_to_output(user_line.rstrip("\n"))
        if pass_line:
            output.add_string_to_output(pass_line.rstrip("\n"))

    def _ftp_brute_kind(self, raw: str) -> str:
        code, _line = self._ftp_parse_reply_line(raw)
        if code == 421 or self._FTP_BRUTE_LOCK_RE.search(raw or ""):
            return "blocked"
        if "cannot change directory" in (raw or "").lower():
            return "ok"
        return "fail"

    def _ftp_brute_block_paren(self, code: int | None, text: str) -> str | None:
        """Short block reason, e.g. ``421 rate limiting``."""
        low = (text or "").lower()
        if code == 421 or any(s in low for s in ("rate", "limit", "throttl", "exceed")):
            reason = "rate limiting"
        elif self._FTP_BRUTE_LOCK_RE.search(text or ""):
            reason = "lockout"
        else:
            reason = None
        if code and reason:
            return f"{code} {reason}"
        if code:
            return str(code)
        if reason:
            return reason
        return None

    def _ftp_brute_cmd(self, ftp, command: str) -> tuple[int | None, str, str]:
        """Send one command. Returns code, reply line, and ok|fail|blocked|down."""
        try:
            resp = ftp.sendcmd(command)
        except (ftplib.error_perm, ftplib.error_temp) as e:
            raw = str(e.args[0]) if e.args else str(e)
            code, line = self._ftp_parse_reply_line(raw)
            return code, line, self._ftp_brute_kind(raw)
        except (OSError, EOFError, ftplib.Error) as e:
            raw = str(e)
            kind = "blocked" if self._ftp_brute_kind(raw) == "blocked" else "down"
            return None, raw, kind
        code, line = self._ftp_parse_reply_line(resp)
        if code is not None and 200 <= code < 300:
            return code, line, "ok"
        return code, line, self._ftp_brute_kind(line)

    def _ftp_brute_one(self, cred: Creds, output) -> tuple[str, str | None, tuple | None]:
        """One USER/PASS. Kind, a block label, and the real USER/PASS exchange."""
        if self._brute_stop.is_set():
            return "skip", None, None
        try:
            ftp = self.connect()
        except OSError as e:
            raw = str(e)
            self._ftp_vv_io("(connect)", self._snip(raw), output)
            if self._FTP_BRUTE_LOCK_RE.search(raw) or "421" in raw:
                code = 421 if "421" in raw else None
                return "limited", self._ftp_brute_block_paren(code, raw), None
            if "connection refused" in raw.lower() or getattr(e, "errno", None) == 111:
                return "down", "connection refused", None
            return "down", None, None
        try:
            ucode, uline, ukind = self._ftp_brute_cmd(ftp, "USER " + cred.user)
            if ukind in ("blocked", "down") or ucode not in (331, 332):
                self._ftp_vv_io(f"USER {cred.user}", self._user_enum_dbg_reply(ucode, uline), output)
                if ukind == "ok":
                    self._ftp_brute_note_hit(cred, uline, "")
                    self._ftp_brute_hit(output, cred)
                proof = ((f"USER {cred.user}", uline),) if ukind in ("ok", "fail") else None
                block = self._ftp_brute_block_paren(ucode, uline) if ukind == "blocked" else None
                return ukind, block, proof
            pcode, pline, pkind = self._ftp_brute_cmd(ftp, "PASS " + cred.passw)
            secret = '""' if cred.passw == "" else cred.passw
            self._ftp_vv_io(f"USER {cred.user}", self._user_enum_dbg_reply(ucode, uline), output)
            self._ftp_vv_io(f"PASS {secret}", self._user_enum_dbg_reply(pcode, pline), output)
            if pkind == "ok":
                self._ftp_brute_note_hit(cred, uline, pline)
                self._ftp_brute_hit(output, cred)
            proof = None
            if pkind in ("ok", "fail"):
                proof = (
                    (f"USER {cred.user}", uline),
                    (f"PASS {secret}", pline),
                )
            block = self._ftp_brute_block_paren(pcode, pline) if pkind == "blocked" else None
            return pkind, block, proof
        finally:
            try:
                ftp.close()
            except Exception:
                pass

    def _ftp_brute_label(self, cred: Creds) -> str:
        name = cred.user
        if len(name) > 24:
            return name[:21] + "..."
        return name

    def login_bruteforce(self) -> set[Creds]:
        """Try the supplied passwords. Gray progress like user enumeration. -vv is USER/PASS per attempt."""
        users = text_or_file(self.args.user, self.args.users)
        passwords = brute_passwords(self.args.password, self.args.passwords)
        if self.args.spray:
            creds = [Creds(u, p) for p in passwords for u in users]
        else:
            creds = [Creds(u, p) for u in users for p in passwords]
        threads = self.args.threads if self.args.threads is not None else 10
        threads = max(1, int(threads))
        self._brute_stop = threading.Event()
        self._brute_guessing = None
        found: set[Creds] = set()
        if not creds:
            self._tprint("No usernames or passwords to try.", "WARNING")
            return found

        progress = ThreadedProgress(
            len(creds),
            enabled=not self.use_json,
            indent=4,
            bar_indent=4,
        )
        progress.kickoff(self._ftp_brute_label(creds[0]))
        state = {
            "downs": 0, "saw_reply": False, "blocked": False, "limited": False,
            "note": None, "block": None, "tried": 0, "first_proof": None, "proof": None,
        }
        lock = threading.Lock()

        def _promote_limit() -> None:
            if state["limited"] and state["saw_reply"]:
                state["blocked"] = True

        def work(cred: Creds, output) -> str:
            kind, block, proof = self._ftp_brute_one(cred, output)
            with lock:
                if kind in ("ok", "fail", "blocked"):
                    state["tried"] += 1
                if proof:
                    if state["first_proof"] is None:
                        state["first_proof"] = proof
                    state["proof"] = proof
                if kind == "ok":
                    found.add(cred)
                    state["saw_reply"] = True
                    state["downs"] = 0
                    _promote_limit()
                elif kind == "fail":
                    state["saw_reply"] = True
                    state["downs"] = 0
                    _promote_limit()
                elif kind == "blocked":
                    state["blocked"] = True
                    state["saw_reply"] = True
                    if block:
                        state["block"] = state["block"] or block
                    self._brute_stop.set()
                elif kind == "limited":
                    state["limited"] = True
                    if block:
                        state["block"] = state["block"] or block
                    if state["saw_reply"]:
                        state["blocked"] = True
                    else:
                        state["note"] = (
                            "Connection rate limit. Password guessing was not tested."
                        )
                    self._brute_stop.set()
                elif kind == "down":
                    state["downs"] += 1
                    if block:
                        state["block"] = state["block"] or block
                    if state["saw_reply"] and state["downs"] >= 3:
                        state["blocked"] = True
                        self._brute_stop.set()
            return self._ftp_brute_label(cred)

        try:
            progress.run(creds, work, threads)
        finally:
            progress.finalize()

        self._brute_tested = state["tried"]
        if state["blocked"] or (state["limited"] and state["saw_reply"]):
            self._brute_guessing = "stopped"
            self._brute_block_paren = state.get("block")
        elif state["saw_reply"]:
            self._brute_guessing = "not_limited"
        else:
            self._brute_guessing = "not_tested"
            self._brute_guessing_detail = state["note"]
        # Fifty completed replies are required only before saying the server
        # did not stop the attack. A block is a result even when it happens sooner.
        if self._brute_guessing == "not_limited" and state["tried"] < 50:
            self._brute_guessing = "insufficient"
        if self._brute_guessing == "not_limited" and state.get("first_proof") and state.get("proof"):
            following = max(0, state["tried"] - 1)
            text = format_brute_poc(state["first_proof"], state["proof"], following)
            self._vuln_poc.setdefault(VULNS.Brute.value, text)
        self.results.creds = found
        return found

    def _try_login(self, creds: Creds) -> Creds | None:
        """Login attempt function for bruteforce

        Args:
            creds (Creds): Creds to use for login

        Returns:
            Creds | None: Creds if success, None if failed
        """
        try:
            ftp = self.connect()
        except OSError as e:
            self._ftp_vv_io("(connect)", str(e))
            return None
        self._ftp_vv_io("(connect)", ftp.welcome or "")
        try:
            try:
                user_reply = ftp.sendcmd(f"USER {creds.user}")
            except ftplib.Error as e:
                self._ftp_vv_io(f"USER {creds.user}", str(e).strip())
                return None
            self._ftp_vv_io(f"USER {creds.user}", user_reply)
            if str(user_reply)[:1] == "3":
                try:
                    pass_reply = ftp.sendcmd(f"PASS {creds.passw}")
                except ftplib.Error as e:
                    text = str(e).strip()
                    self._ftp_vv_io(f"PASS {creds.passw}", text)
                    if "cannot change directory" in text.lower():
                        return creds
                    return None
                self._ftp_vv_io(f"PASS {creds.passw}", pass_reply)
                if str(pass_reply)[:1] != "2":
                    return None
            elif str(user_reply)[:1] != "2":
                return None
            return creds
        finally:
            ftp.close()

    def bounce(self) -> BounceResult:
        """
        Attempts to login (anonymous or valid bruteforce creds) and
        perform an FTP bounce attack, either for port scan or
        request via file upload.

        Returns:
            BounceResult: results
        """

        creds: Creds | None = None
        write_path: str | None = None

        # Choose valid creds (any for --bounce, write-permitted for --bounce-file)
        if not self.args.bounce_file:
            # Any creds for port scan
            if self.results.anonymous:
                creds = Creds("anonymous", "")
            elif self.results.creds is not None and len(self.results.creds) > 0:
                for c in self.results.creds:
                    creds = c
                    break
        elif (access := self.results.access) is not None and access.results:
            # Write & Read creds for bounced request
            for p in access.results:
                if p.write is None or p.read is None:
                    continue
                else:
                    creds = p.creds
                    write_path = p.write

        if creds is None:
            return BounceResult(self.args.bounce, None, None, None, None)

        # Use the appropriate creds to connect to the service
        ftp = self.connect()
        ftp.login(creds.user, creds.passw)

        # Bounce setup attempt
        if not self._bounce_setup(ftp, self.args.bounce):
            return BounceResult(self.args.bounce, creds, False, None, None)

        if self.args.bounce_file and write_path is not None:
            # Full bounced request
            stored, uploaded, cleaned = False, False, False
            filename = write_path + ".txt"

            try:
                # Upload request file onto FTP server
                with open(self.args.bounce_file, "rb") as f:
                    # reusing previous filename, with doubled .txt extension
                    p = ftp.storbinary("STOR " + filename, f)
                    stored = True

                # Refresh bounce setup after STOR
                self._bounce_setup(ftp, self.args.bounce)

                # Upload request to bounce target
                # TODO timeout for unreachable ports?
                ftp.sendcmd("RETR " + filename)
                uploaded = True
            except FileNotFoundError:
                raise argparse.ArgumentError(None, f"File not found: '{self.args.bounce_file}'")
            except PermissionError:
                raise argparse.ArgumentError(
                    None, f"Cannot read file (permission denied): '{self.args.bounce_file}'"
                )
            except OSError as e:
                raise argparse.ArgumentError(None, f"Cannot read file '{self.args.bounce_file}': {e}")
            except ftplib.Error:
                pass
            finally:
                if stored:
                    # Cleanup the uploaded request file
                    try:
                        ftp.delete(filename)
                        cleaned = True
                    except ftplib.Error as e:
                        # 226 is success, but ftplib does not account for that
                        if e.args and len(e.args) > 0 and len(str(e.args[0])) >= 3:
                            if str(e.args[0])[:3] == "226":
                                cleaned = True

            return BounceResult(
                self.args.bounce,
                creds,
                True,
                None,
                BounceRequestResult(
                    filename,
                    stored,
                    uploaded,
                    cleaned,
                ),
            )
        else:
            # Just port scan
            try:
                ftp.sendcmd("LIST")

                port_ok = True
            except:
                port_ok = False

            return BounceResult(self.args.bounce, creds, True, port_ok, None)

    def _bounce_setup(self, ftp: ftplib.FTP, target: Target) -> bool:
        """Attempts to negotiate an FTP bounce configuration

        Args:
            ftp (ftplib.FTP): FTP connection
            target (Target): bounce target

        Returns:
            bool: negotiation result
        """
        try:
            ftp.sendport(target.ip, target.port)
            self._dbg(f"PORT {target.ip}:{target.port} → OK")
        except Exception as e:
            self._dbg(f"PORT {target.ip}:{target.port} → {self._snip(str(e))}")
            try:
                ftp.sendeprt(target.ip, target.port)
                self._dbg(f"EPRT {target.ip}:{target.port} → OK")
            except Exception as e2:
                self._dbg(f"EPRT {target.ip}:{target.port} → {self._snip(str(e2))}")
                return False

        return True

    def _user_enum_probe_signature(self, r: FtpUserEnumProbeRow) -> tuple[int | None, int | None, str]:
        """Comparable outcome. The echoed username is removed before the text is compared."""
        if r.error:
            return (None, None, "")
        if r.user_reply_code in (331, 332):
            user_text = self._user_enum_reply_template(r.user_reply_line or "", r.username)
            pass_text = self._user_enum_reply_template(r.pass_reply_line or "", r.username)
            return (r.user_reply_code, r.pass_reply_code, f"{user_text}|{pass_text}")
        return (
            r.user_reply_code,
            None,
            self._user_enum_reply_template(r.user_reply_line or "", r.username),
        )

    @staticmethod
    def _user_enum_format_probe_reply(r: FtpUserEnumProbeRow) -> str:
        if r.error:
            return f"(probe error: {r.error[:100]})"
        if r.user_reply_code in (331, 332):
            c = r.pass_reply_code
            line = (r.pass_reply_line or "").strip()
        else:
            c = r.user_reply_code
            line = (r.user_reply_line or "").strip()
        line = re.sub(r"\s+", " ", line)
        if c is not None and (line == str(c) or line.startswith(f"{c} ")):
            return line[:160]
        return f"{c} {line}"[:160].strip()

    def _print_user_enum_terminal(self, ue: FtpUserEnumResult) -> None:
        """One line per wordlist name, then one verdict."""
        wl = [r for r in ue.probes if r.probe_kind == "wordlist" and r.error is None]
        ctrl = [r for r in ue.probes if r.probe_kind.startswith("control") and r.error is None]
        n_err = sum(1 for p in ue.probes if p.error)
        n_all = len(ue.probes)

        if n_all and n_err == n_all:
            self._tprint(
                "Could not connect. Username enumeration was not tested.",
                "WARNING",
                indent=4,
            )
            return
        if (
            n_err
            and n_err * 2 >= n_all
            and not ue.enumeration_suspected
            and not ue.timing_anomaly_suspected
        ):
            self._tprint(
                f"{n_err} of {n_all} probes failed. Could not tell whether usernames exist.",
                "WARNING",
                indent=4,
            )
            return

        accepted = [
            r
            for r in wl + ctrl
            if r.user_reply_code in (331, 332)
            and r.pass_reply_code is not None
            and 200 <= r.pass_reply_code < 300
        ]
        compared = [r for r in wl + ctrl if r.error is None]
        if accepted and compared and len(accepted) == len(compared):
            self._tprint(
                "Wrong password was accepted for every name, including controls.",
                "WARNING",
                indent=4,
            )

        if ue.enumeration_suspected:
            self._tprint("User enumeration is possible. Replies are not the same.", "VULN", indent=4)
            base = next(
                (
                    self._user_enum_probe_signature(r)
                    for r in ctrl
                    if r.probe_kind == "control_invalid_random"
                ),
                None,
            )
            for r in wl:
                if base is None or self._user_enum_probe_signature(r) != base:
                    self._tprint(
                        f"{r.username}: {self._user_enum_format_probe_reply(r)}",
                        "TEXT",
                        indent=4,
                    )
        elif ue.timing_anomaly_suspected:
            self._tprint("User enumeration may be possible from response time.", "WARNING", indent=4)
        else:
            self._tprint(
                "User enumeration is not possible or no valid username was given. All names got the same reply.",
                "NOTVULN",
                indent=4,
            )

    def _print_ftp_dos_audit_terminal(self, da: FtpDosAuditResult) -> None:
        """Login or replay only. Probe lines are printed next to their -vv trace."""
        if getattr(self, "_dos_probes_emitted", False):
            return
        if not da.probes:
            msg = (da.detail or "").strip() or "Processing probes were not run."
            self._tprint(self._snip(msg), "WARNING")
            return
        for r in da.probes:
            self._ftp_dos_print_probe(r, debug=False)

    def _eicar_lines(self, r: FtpEicarRow) -> list[tuple[str, str]]:
        who = f"{r.creds.user}: " if r.creds and r.creds.user else ""
        leaf = (r.remote_path or "").rsplit("/", 1)[-1]
        is_file = bool(leaf and "." in leaf)
        if not r.stor_ok:
            if self._ftp_text_is_unconfirmed(r.stor_error):
                return [("WARNING", f"{who}EICAR was not confirmed")]
            if not is_file:
                detail = self._snip(r.stor_error or "Login failed.")
                return [("WARNING", f"{who}{detail}")]
            if r.on_access_scan_suspected:
                return [("NOTVULN", f"{who}EICAR was deleted")]
            return [("NOTVULN", f"{who}EICAR upload was refused")]
        uploaded = ("VULN", f"{who}File was uploaded")
        if r.vanished_after_stor_suspected:
            return [uploaded, ("NOTVULN", f"{who}EICAR was deleted")]
        if r.retr_ok and r.retr_payload_match:
            return [uploaded, ("VULN", f"{who}EICAR was not deleted by antivirus")]
        return [uploaded, ("WARNING", f"{who}Deletion was not confirmed")]

    def _print_eicar_audit_terminal(self, ea: FtpEicarAuditResult) -> None:
        if getattr(self, "_eicar_streamed", False):
            return
        if not ea.rows:
            self._tprint(ea.detail, "WARNING")
            return
        many = len(ea.rows) > 1
        for r in ea.rows:
            for bullet, text in self._eicar_lines(r):
                if not many:
                    text = text.split(": ", 1)[-1]
                self._tprint(text, bullet)

    # region output


    _CMD_VULN_CODES = frozenset({
        "PTV-SVC-FTP-CMDEXEC",
        "PTV-SVC-FTP-CMDCHMOD",
        "PTV-SVC-FTP-CMDCHOWN",
        "PTV-SVC-FTP-CMDCOPY",
        "PTV-SVC-FTP-CMDUMASK",
        "PTV-SVC-FTP-CMDLN",
    })

    @staticmethod
    def _cmd_vuln_code(token: str) -> str | None:
        text = f" {token.upper()} "
        if any(mark in text for mark in (" EXEC ", " EXECUTE ", " RUN ")):
            return VULNS.CmdExec.value
        if " CHMOD " in text:
            return VULNS.CmdChmod.value
        if " CHOWN " in text:
            return VULNS.CmdChown.value
        if " CPFR " in text or " CPTO " in text:
            return VULNS.CmdCopy.value
        if " UMASK " in text:
            return VULNS.CmdUmask.value
        if any(mark in text for mark in (" SYMLINK ", " LINK ", " LN ")):
            return VULNS.CmdLn.value
        return None

    def _cmd_poc(self, code: str) -> str:
        ca = getattr(self.results, "cmd_audit", None)
        if ca is None:
            return ""
        blobs = {
            "helpPreAuth": ("HELP", ca.help_pre_auth),
            "featResponse": ("FEAT", ca.feat_response),
            "siteHelpPreAuth": ("SITE HELP", ca.site_help_pre),
            "siteHelpAllPreAuth": ("SITE HELP", ca.site_help_all_pre),
            "siteHelpPostAuth": ("SITE HELP", ca.site_help_post),
            "siteHelpAllPostAuth": ("SITE HELP", ca.site_help_all_post),
        }
        for risk in ca.matched_risks:
            if risk.tier not in ("critical", "high") or self._cmd_vuln_code(risk.token) != code:
                continue
            send, blob = blobs.get(risk.source, ("", None))
            line = self._cmd_surface_line(blob, risk.token)
            if send and line:
                return self._poc_pair(send, line)
        return ""

    def _conn_limit_vuln_entries(self, cl) -> list[dict]:
        """One code per limit the connection probe actually crossed."""
        factors = list(cl.risk_factors)
        groups = (
            (VULNS.ConnCntIp.value, ("Connection limit", "per-account")),
            (VULNS.ConnLong.value, ("idle timeout",)),
            (VULNS.ConnRate.value, ("Ban/backoff", "PASV")),
        )
        entries: list[dict] = []
        for code, needles in groups:
            matched = [factor for factor in factors if any(needle in factor for needle in needles)]
            if not matched:
                continue
            entries.append({
                "vuln_code": code,
                "vuln_request": "Connection / idle / PASV probes (--count / --duration)",
                "vuln_response": "; ".join(matched),
            })
        return entries

    def _poc_pair(self, send: str, recv) -> str:
        return format_poc((send, recv))

    def _cmd_surface_line(self, blob: str | None, token: str) -> str:
        needle = (token or "").strip().lower()
        if needle.startswith("feat "):
            needle = needle[5:].strip()
        if not blob or not needle:
            return ""
        for raw in blob.replace("\r", "").splitlines():
            line = " ".join(raw.split())
            if needle in line.lower():
                return line[:200]
        return ""

    def _poc_for(self, code: str | None) -> str:
        """Proving exchange only. Empty when the result has no server reply."""
        if not code:
            return ""
        noted = self._vuln_poc.get(code)
        if noted:
            return noted
        if code == "PTV-SVC-BANNER":
            info = self.results.info
            if info is not None and info.banner:
                return self._poc_pair("(connect)", info.banner)
            return ""
        if code in self._CMD_VULN_CODES:
            return self._cmd_poc(code)
        if code in (VULNS.Bounce.value, VULNS.FtpActivePolicy.value):
            aa = getattr(self.results, "active_audit", None)
            if aa is None:
                return ""
            names = ("port_foreign",) if code == VULNS.Bounce.value else ("port_low", "port_own_high")
            blocks = []
            for step in aa.steps:
                if step.code != 200 or step.name not in names:
                    continue
                if step.command and step.reply and self._ftp_server_reply(step.reply):
                    blocks.append(self._poc_pair(step.command, step.reply))
            return "\r\n".join(blocks)
        if code == VULNS.FtpChrootIsolation.value:
            ch = getattr(self.results, "chroot_audit", None)
            if ch is None or not ch.isolation_broken_suspected or not ch.proofs:
                return ""
            return self._chroot_poc_text(ch.proofs)
        if code == VULNS.FtpInvalidCommandHandling.value:
            inv = getattr(self.results, "invalid_cmd_audit", None)
            if inv is None:
                return ""
            blocks = []
            for sess in (inv.pre_auth, inv.post_auth):
                if sess is None:
                    continue
                for probe in sess.probes:
                    code_n = probe.reply_code
                    bad_2xx = (
                        code_n is not None
                        and 200 <= code_n < 300
                        and self._inv_2xx_counts_toward_vulnerable(probe.probe_id, code_n)
                    )
                    bad_3xx = (
                        code_n is not None
                        and 300 <= code_n < 400
                        and probe.probe_id in self._INV_3XX_CRITICAL_PROBE_IDS
                    )
                    bad_login = probe.classification == "null_byte_possible_login_230"
                    if not (bad_2xx or bad_3xx or bad_login):
                        continue
                    sent = (probe.line_sent_preview or "").strip()
                    recv = (probe.reply_text or "").strip()
                    if sent and recv:
                        blocks.append(self._poc_pair(sent, recv))
                    if (
                        bad_login
                        and probe.follow_up_command
                        and probe.follow_up_reply_snippet
                    ):
                        blocks.append(
                            self._poc_pair(probe.follow_up_command, probe.follow_up_reply_snippet)
                        )
                    if len(blocks) >= 4:
                        return "\r\n".join(blocks)
            return "\r\n".join(blocks)
        if code == VULNS.FtpObsoleteTls.value:
            inv = getattr(self.results, "invalid_cmd_audit", None)
            hint = getattr(inv, "tls_handshake_hint", None) if inv is not None else None
            if hint and str(hint).strip():
                return self._poc_pair("TLS handshake", str(hint).strip())
            return ""
        if code == VULNS.AuthEnum.value:
            ue = getattr(self.results, "user_enum", None)
            if ue is None or not ue.enumeration_suspected:
                return ""
            ctrl = next(
                (
                    row
                    for row in ue.probes
                    if row.probe_kind == "control_invalid_random" and not row.error
                ),
                None,
            )
            base = self._user_enum_probe_signature(ctrl) if ctrl is not None else None
            hit = next(
                (
                    row
                    for row in ue.probes
                    if row.probe_kind == "wordlist"
                    and not row.error
                    and (base is None or self._user_enum_probe_signature(row) != base)
                ),
                None,
            )
            blocks = []
            for row in (ctrl, hit):
                if row is None:
                    continue
                if row.user_reply_line:
                    blocks.append(self._poc_pair(f"USER {row.username}", row.user_reply_line))
                if row.user_reply_code in (331, 332) and row.pass_reply_line:
                    blocks.append(self._poc_pair("PASS", row.pass_reply_line))
            return "\r\n".join(blocks)
        if code == VULNS.FtpProcessingResilience.value:
            dos = getattr(self.results, "dos_audit", None)
            if dos is None:
                return ""
            blocks = []
            for probe in dos.probes:
                if not (probe.background_processing_suspected or probe.timed_out):
                    continue
                if not probe.stor_reply_snippet or not self._ftp_server_reply(probe.stor_reply_snippet):
                    continue
                blocks.append(
                    self._poc_pair(f"STOR {probe.remote_filename}", probe.stor_reply_snippet)
                )
                if len(blocks) >= 2:
                    break
            return "\r\n".join(blocks)
        return ""

    def _add_vulns(self, ptjsonlib, vulns: list[dict], *, node_key: str | None = None) -> None:
        for entry in vulns:
            stamped = dict(entry)
            stamped.pop("vuln_request", None)
            stamped.pop("vuln_response", None)
            if not stamped.get("poc"):
                poc = self._poc_for(stamped.get("vuln_code"))
                if poc:
                    stamped["poc"] = poc
            if node_key:
                ptjsonlib.add_vulnerability(node_key=node_key, **stamped)
            else:
                ptjsonlib.add_vulnerability(**stamped)

    def build_json(self, ptjsonlib) -> None:
        """Formats and outputs module results. Skips streamed sections in text mode; JSON always complete."""
        self.ptjsonlib = ptjsonlib
        properties = {
            "software_type": None,
            "name": "ftp",
            "version": None,
            "vendor": None,
            "description": None,
        }
        deferred_vulns = []

        if (info_error := getattr(self.results, "info_error", None)) is not None:
            if self.use_json:
                ptjsonlib.end_error(info_error, self.use_json)
            self._ptprint_raw(info_error, bullet_type="VULN", condition=not self.use_json, indent=4)
            return

        # Banner identification belongs on the software node only when BANNER ran.
        # CMD also reads the greeting; that must not invent a software node or PTV-SVC-BANNER.
        if (
            self.results.banner_requested
            and (info := self.results.info)
            and info.banner is not None
        ):
            sid = identify_service(info.banner)
            vendor = vendor_from_cpe(sid.cpe) if sid else None
            version = sid.version if sid else None
            properties.update(
                {
                    "description": f"Banner: {info.banner}",
                    "version": version,
                    "vendor": vendor,
                }
            )
            if sid is not None:
                if sid.version is not None:
                    deferred_vulns.append({"vuln_code": "PTV-SVC-BANNER"})
                properties.update({"cpe": sid.cpe})
        if self.results.commands_requested:
            if (info := self.results.info) and (
                info.help_response is not None or info.syst is not None or info.stat is not None
            ):
                if info.help_response is not None:
                    properties.update({"helpCommand": info.help_response})
                if info.syst is not None:
                    properties.update({"systCommand": info.syst})
                if info.stat is not None:
                    properties.update({"statCommand": info.stat})
            extensions = tuple(getattr(self.results, "site_extensions", ()) or ())
            if extensions:
                properties.update({"siteExtensions": list(extensions)})
            if site_help := getattr(self.results, "site_help", None):
                properties.update({"siteHelp": site_help})
            seen_site: set[str] = set()
            for name in extensions:
                member = self._FTP_SITE_EXT_VULN.get(name)
                if not member:
                    continue
                code = getattr(VULNS, member).value
                if code in seen_site:
                    continue
                seen_site.add(code)
                deferred_vulns.append(
                    {
                        "vuln_code": code,
                        "vuln_request": "SITE HELP",
                        "vuln_response": name,
                    }
                )
            if tuple(getattr(self.results, "command_warnings", ()) or ()):
                deferred_vulns.append({"vuln_code": VULNS.Cmd.value})

        # Encryption (skip terminal if streamed; always add to properties for JSON)
        if (encryption_error := self.results.encryption_error) is not None:
            properties.update({"encryptionError": encryption_error})
        elif (enc := self.results.encryption) is not None:
            properties.update(
                {
                    "encryption": {
                        "plaintext": enc.plaintext_ok,
                        "authTls": enc.auth_tls_ok,
                        "tls": enc.tls_ok,
                    }
                }
            )
            if enc.plaintext_ok:
                deferred_vulns.append({
                    "vuln_code": VULNS.Sniffable.value,
                    "vuln_request": "Cleartext FTP greeting",
                    "vuln_response": enc.plaintext_banner or "",
                })
        # Anonymous authentication and access permissions (skip terminal if streamed)
        if (anonymous_error := self.results.anonymous_error) is not None:
            properties.update({"anonymousError": anonymous_error})
        elif (access_error := self.results.access_error) is not None:
            properties.update({"accessError": access_error})
        elif (anon := self.results.anonymous) is not None and getattr(self, "_report_anonymous", False):
            if anon:
                response_str = ""
                if (access := self.results.access) is not None:
                    if access.errors is None and access.results is not None:
                        try:
                            anon_p = next(p for p in access.results if p.creds.user == "anonymous")
                            response_str = (
                                f"(Directory listing: {anon_p.dirlist is not None}, "
                                + f"Read: {anon_p.read}, "
                                + f"Rewrite: {anon_p.write}, "
                                + f"Delete: {anon_p.delete})"
                            )
                        except StopIteration:
                            pass
                    else:
                        response_str = "Encountered errors during access enumeration:"
                        if access.errors:
                            response_str += "\n" + "\n".join(access.errors)

                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.Anonymous.value,
                        "vuln_request": "anonymous login",
                        "vuln_response": response_str,
                    }
                )

        anon_summary = getattr(self, "_access_anon_summary", "") or ""
        if anon_summary:
            deferred_vulns.append(
                {
                    "vuln_code": VULNS.FtpAnonAccess.value,
                    "vuln_request": "Anonymous directory access",
                    "vuln_response": anon_summary,
                }
            )
        write_summary = getattr(self, "_access_write_summary", "") or ""
        if write_summary:
            deferred_vulns.append(
                {
                    "vuln_code": VULNS.FtpWrite.value,
                    "vuln_request": "Authenticated directory write",
                    "vuln_response": write_summary,
                }
            )

        # --access without working anonymous: access_check still ran but UI above skipped (anonymous unset or False)
        if (
            self.args.access
            and (access := self.results.access) is not None
            and access.errors
            and self.results.anonymous is not True
        ):
            properties.update({"accessCheckErrors": list(access.errors)})

        guessing = getattr(self, "_brute_guessing", None)
        if guessing is not None:
            properties.update({"ftpPasswordGuessing": guessing})
        runs = getattr(self, "_auth_probe_runs", None) or {}
        emit_brute = (
            runs.get("BRUTE", {}).get("guessing") == "not_limited"
            if runs
            else guessing == "not_limited"
        )
        if emit_brute:
            deferred_vulns.append({"vuln_code": VULNS.Brute.value})

        # Bruteforced credentials and their access permissions (skip terminal if streamed)
        if (creds := self.results.creds) is not None:
            if len(creds) > 0:
                json_lines: list[str] = []
                for cred in creds:
                    cred_str = f"user: {cred.user}, password: {shown_password(cred.passw)}"

                    if (access := self.results.access) is not None:
                        if access.errors is None and access.results is not None:
                            try:
                                cred_p = next(p for p in access.results if p.creds == cred)
                                perm_str = (
                                    f" (Directory listing: {cred_p.dirlist is not None}, "
                                    + f"Read: {cred_p.read}, "
                                    + f"Rewrite: {cred_p.write}, "
                                    + f"Delete: {cred_p.delete})"
                                )
                            except StopIteration:
                                perm_str = ""
                        else:
                            perm_str = " Encountered errors during access enumeration:"
                            for e in access.errors or []:
                                pass
                                perm_str += f"\n{e}"
                    else:
                        perm_str = ""

                    show_perm_terminal = ""

                    json_lines.append(cred_str + perm_str)

                names = text_or_file(self.args.user, None)
                if names:
                    user_str = "username: " + ", ".join(names)
                else:
                    user_str = f"usernames: {self.args.users}"

                if self.args.password is not None:
                    passw_str = password_request_text(self.args.password)
                else:
                    passw_str = f"passwords: {self.args.passwords}"

                request = f"{user_str}\n{passw_str}"
                response = "\n".join(json_lines)
                hit_codes = []
                if "WEAK" in runs:
                    hit_codes.append(VULNS.WeakCreds.value)
                if "RECYKL" in runs:
                    hit_codes.append(VULNS.Recykl.value)
                for code in hit_codes:
                    deferred_vulns.append(
                        {
                            "vuln_code": code,
                            "vuln_request": request,
                            "vuln_response": response,
                        }
                    )

        # Directory listing
        if (
            self.args.access_list
            and (access := self.results.access) is not None
            and access.results is not None
        ):
            try:
                p = next(p for p in access.results if p.dirlist is not None and len(p.dirlist) > 0)
                out_str = "\n".join(p.dirlist)
                properties.update({"directoryListing": out_str})
            except StopIteration:
                properties.update({"directoryListing": "no access or empty"})

        # Path enumeration (dictionary attack results)
        if path_enum_error := getattr(self.results, "path_enum_error", None):
            properties.update({"pathEnumError": path_enum_error})
        elif (path_list := getattr(self.results, "path_enum", None)) is not None:
            path_enum_json = [
                {
                    "path": p.path,
                    "exists": p.exists,
                    "isDirectory": p.is_directory,
                    "size": p.size,
                    "mtime": p.mtime,
                    "readable": p.readable,
                    "writable": p.writable,
                    "deletable": p.deletable,
                    "cleanupFailed": p.cleanup_failed,
                    "loginDirectory": p.login_directory,
                }
                for p in path_list
            ]
            properties.update({"pathEnum": path_enum_json})
            found_paths: list[str] = []
            seen_paths: set[str] = set()
            pairs: list[tuple[str, str]] = []
            for row in path_list:
                if not row.exists or row.path in seen_paths:
                    continue
                seen_paths.add(row.path)
                found_paths.append(row.path)
                for send, recv in getattr(row, "proof", ()) or ():
                    if send:
                        pairs.append((str(send), str(recv if recv not in (None, "") else "(no reply)")))
            if found_paths:
                ptjsonlib.add_nodes(ptjsonlib.parse_paths2nodes(found_paths))
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.Wordlist.value,
                        "poc": self._fileenum_poc(pairs),
                    }
                )

        # Passive data port spread (PTL-SVC-FTP-PASIVE). The port is in 227/229.
        if (ppr := getattr(self.results, "pasv_port_range", None)) is not None:
            if self._pasvport_finding_phase(ppr.phases) is not None:
                deferred_vulns.append({"vuln_code": VULNS.FtpPassivePortRange.value})

        # Connection limits audit (PTL-SVC-FTP-CONN)
        if cl_err := getattr(self.results, "conn_limits_error", None):
            properties.update({"ftpConnLimitsError": cl_err})
        elif (cl := getattr(self.results, "conn_limits", None)) is not None:
            pp = cl.pasv_pre_auth
            po = cl.pasv_post_auth
            cl_json: dict = {
                "cryptoMode": cl.crypto_mode,
                "parallel": {
                    "attempted": cl.parallel.attempted,
                    "succeeded": cl.parallel.succeeded,
                    "failed": cl.parallel.failed,
                    "errorSamples": list(cl.parallel.error_samples),
                },
                "sequential": {
                    "attempts": cl.sequential.attempts,
                    "succeeded": cl.sequential.succeeded,
                    "failed": cl.sequential.failed,
                    "interConnectDelayMs": cl.sequential.inter_connect_delay_ms,
                    "errorSamples": list(cl.sequential.error_samples),
                },
                "pasvPreAuth": {
                    "attempts": pp.attempts,
                    "reply227": pp.reply227,
                    "reply530": pp.reply530,
                    "replyOther": pp.reply_other,
                    "lastReplySnippet": pp.last_reply_snippet,
                    "error": pp.error,
                },
                "pasvPostAuth": None
                if po is None
                else {
                    "attempts": po.attempts,
                    "reply227": po.reply227,
                    "reply530": po.reply530,
                    "replyOther": po.reply_other,
                    "lastReplySnippet": po.last_reply_snippet,
                    "error": po.error,
                },
                "idlePreAuth": {
                    "performed": cl.idle_pre_auth.performed,
                    "waitSeconds": cl.idle_pre_auth.wait_seconds,
                    "kickObserved": cl.idle_pre_auth.kick_observed,
                    "note": cl.idle_pre_auth.note,
                },
                "slowAuth": {
                    "performed": cl.slow_auth.performed,
                    "gapSeconds": cl.slow_auth.gap_seconds,
                    "stillConnectedAfterPass": cl.slow_auth.still_connected_after_pass,
                    "passReplySnippet": cl.slow_auth.pass_reply_snippet,
                    "note": cl.slow_auth.note,
                },
                "idlePostAuth": None
                if cl.idle_post_auth is None
                else {
                    "performed": cl.idle_post_auth.performed,
                    "waitSeconds": cl.idle_post_auth.wait_seconds,
                    "kickObserved": cl.idle_post_auth.kick_observed,
                    "note": cl.idle_post_auth.note,
                },
                "limitsInsufficientSuspected": cl.limits_insufficient_suspected,
                "riskFactors": list(cl.risk_factors),
                "detail": cl.detail,
            }
            properties.update({"ftpConnLimitsAudit": cl_json})
            if cl.limits_insufficient_suspected:
                deferred_vulns.extend(self._conn_limit_vuln_entries(cl))

        # Chroot / user isolation audit (PTL-SVC-FTP-CHROOT)
        if ch_err := getattr(self.results, "chroot_audit_error", None):
            properties.update({"ftpChrootAuditError": ch_err})
        elif (ch := getattr(self.results, "chroot_audit", None)) is not None:
            dd = ch.dotdot
            ch_json = {
                "pwdInitial": ch.pwd_initial,
                "cwdProbes": [
                    {
                        "probeId": r.probe_id,
                        "path": r.path,
                        "success": r.success,
                        "pwdAfter": r.pwd_after,
                        "errorOrReply": r.error_or_reply,
                        "command": r.command,
                        "reply": r.reply,
                        "pwdReply": r.pwd_reply,
                    }
                    for r in ch.cwd_probes
                ],
                "dotdot": {
                    "stepsOk": dd.steps_ok,
                    "pwdInitial": dd.pwd_initial,
                    "pwdFinal": dd.pwd_final,
                    "stoppedReason": dd.stopped_reason,
                    "pwdInitialReply": dd.pwd_initial_reply,
                    "lastCommand": dd.last_command,
                    "lastReply": dd.last_reply,
                    "pwdFinalReply": dd.pwd_final_reply,
                },
                "homeParentAccessible": ch.home_parent_accessible,
                "systemPathsAccessible": list(ch.system_paths_accessible),
                "passwdSizeOk": ch.passwd_size_ok,
                "shadowSizeOk": ch.shadow_size_ok,
                "dotdotParentEscapeSuspected": ch.dotdot_parent_escape_suspected,
                "isolationBrokenSuspected": ch.isolation_broken_suspected,
                "detail": ch.detail,
                "passwdSizeBytes": ch.passwd_size_bytes,
                "shadowSizeBytes": ch.shadow_size_bytes,
                "passwdRetrOk": ch.passwd_retr_ok,
                "shadowRetrOk": ch.shadow_retr_ok,
                "passwdRetrRelativeOk": ch.passwd_retr_relative_ok,
                "shadowRetrRelativeOk": ch.shadow_retr_relative_ok,
                "writeEscapeOk": ch.write_escape_ok,
                "basePath": ch.base_path,
                "crossUserCwdOk": ch.cross_user_cwd_ok,
                "crossUserWriteOk": ch.cross_user_write_ok,
                "windowsBreakoutOk": ch.windows_breakout_ok,
                "userProbes": [
                    {
                        "user": up.user,
                        "kind": up.kind,
                        "target": up.target,
                        "success": up.success,
                        "outside": up.outside,
                        "createdInCwd": up.created_in_cwd,
                        "command": up.command,
                        "reply": up.reply,
                        "pwdReply": up.pwd_reply,
                        "error": up.error,
                    }
                    for up in ch.user_probes
                ],
                "windowsProbes": [
                    {
                        "kind": wp.kind,
                        "target": wp.target,
                        "success": wp.success,
                        "command": wp.command,
                        "reply": wp.reply,
                        "pwdReply": wp.pwd_reply,
                        "error": wp.error,
                    }
                    for wp in ch.windows_probes
                ],
            }
            properties.update({"ftpChrootAudit": ch_json})
            if ch.isolation_broken_suspected:
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpChrootIsolation.value,
                        "vuln_request": "CWD / .. / RETR / MKD probes (--chroot-audit / -J)",
                        "vuln_response": ch.detail,
                    }
                )

        # Active mode policy audit (PTL-SVC-FTP-ACTIVE)
        if active_audit_error := getattr(self.results, "active_audit_error", None):
            properties.update({"activeAuditError": active_audit_error})
        elif (aa := getattr(self.results, "active_audit", None)) is not None:
            doc_net_ip = "192.0.2.1"
            steps_json = [
                {
                    "phase": s.phase,
                    "name": s.name,
                    "command": s.command,
                    "reply": s.reply,
                    "code": s.code,
                    "note": s.note,
                    "interpretation": s.interpretation,
                    "listReply": s.list_reply,
                    "listCode": s.list_code,
                }
                for s in aa.steps
            ]
            audit_props: dict = {
                "steps": steps_json,
                "postAuthComplete": aa.post_auth_ran,
                "foreignIpPortAccepted": aa.foreign_ip_accepted,
                "lowPortAccepted": aa.low_port_accepted,
                "listActiveOk": aa.list_after_own_port_ok,
                "fullAudit": aa.full_audit,
            }
            if aa.low_ports_accepted:
                audit_props["lowPortsAccepted"] = list(aa.low_ports_accepted)
            properties.update({"activeAudit": audit_props})

            req = "PASV/PORT policy audit (--active-audit-full)" if aa.full_audit else "PASV/PORT policy audit (-M / --active-audit)"
            if aa.foreign_ip_accepted:
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.Bounce.value,
                        "vuln_request": req,
                        "vuln_response": (
                            f"Server returned 200 for PORT to documentation address {doc_net_ip} "
                            "(FTP bounce / third-party data connection risk per RFC 2577)."
                        ),
                    }
                )
            if aa.low_port_accepted or aa.list_after_own_port_ok:
                parts = []
                if aa.list_after_own_port_ok:
                    parts.append("Active mode data transfer was accepted.")
                if aa.low_port_accepted:
                    lp = ", ".join(str(p) for p in aa.low_ports_accepted) if aa.low_ports_accepted else ""
                    parts.append(
                        "Server returned 200 for PORT with data port < 1000"
                        + (f" (ports: {lp})" if lp else "")
                        + " (RFC 2577 recommends rejecting < 1024, often 504)."
                    )
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpActivePolicy.value,
                        "vuln_request": req,
                        "vuln_response": " ".join(parts),
                    }
                )

        # Command surface audit (PTL-SVC-FTP-CMD)
        if cmd_audit_error := getattr(self.results, "cmd_audit_error", None):
            properties.update({"ftpCommandAuditError": cmd_audit_error})
        elif (ca := getattr(self.results, "cmd_audit", None)) is not None:
            audit_json = {
                "helpPreAuth": ca.help_pre_auth,
                "featResponse": ca.feat_response,
                "siteHelpPreAuth": ca.site_help_pre,
                "siteHelpAllPreAuth": ca.site_help_all_pre,
                "siteHelpPostAuth": ca.site_help_post,
                "siteHelpAllPostAuth": ca.site_help_all_post,
                "siteHelpAllPreAuthError": ca.site_help_all_pre_error,
                "siteHelpAllPostAuthError": ca.site_help_all_post_error,
                "featFeatures": list(ca.feat_features),
                "matchedRisks": [
                    {"tier": r.tier, "token": r.token, "source": r.source} for r in ca.matched_risks
                ],
                "responseTruncated": ca.response_truncated,
            }
            properties.update({"ftpCommandAudit": audit_json})
            seen_cmd: set[str] = set()
            for risk in ca.matched_risks:
                if risk.tier not in ("critical", "high"):
                    continue
                code = self._cmd_vuln_code(risk.token)
                if not code or code in seen_cmd:
                    continue
                seen_cmd.add(code)
                deferred_vulns.append(
                    {
                        "vuln_code": code,
                        "vuln_request": "HELP/FEAT/SITE HELP (cmd audit -C)",
                        "vuln_response": f"{risk.tier}: {risk.token} ({risk.source})",
                    }
                )

        # Active SITE probes (--cmd-audit-active)
        if cmd_audit_active_error := getattr(self.results, "cmd_audit_active_error", None):
            properties.update({"ftpCommandAuditActiveError": cmd_audit_active_error})
        elif (caa := getattr(self.results, "cmd_audit_active", None)) is not None:
            active_json = {
                "probeTimeoutSeconds": caa.probe_timeout_seconds,
                "probeFile": caa.probe_file,
                "cleanupOk": caa.cleanup_ok,
                "cleanupError": caa.cleanup_error,
                "setupError": caa.setup_error,
                "probes": [
                    {
                        "probeId": p.probe_id,
                        "commandSent": p.command_sent,
                        "replyCode": p.reply_code,
                        "replyLine": p.reply_line,
                        "classification": p.classification,
                        "advertisedInPassiveAudit": p.advertised_in_passive_audit,
                        "error": p.error,
                    }
                    for p in caa.probes
                ],
            }
            properties.update({"ftpCommandAuditActive": active_json})

        # Invalid / non-standard command audit (PTL-SVC-FTP-INVCOMM)
        if inv_err := getattr(self.results, "invalid_cmd_audit_error", None):
            properties.update({"ftpInvalidCommandAuditError": inv_err})
        elif (inv := getattr(self.results, "invalid_cmd_audit", None)) is not None:
            def _inv_session_to_json(sess: InvalidCmdSessionResult | None) -> dict | None:
                if sess is None:
                    return None
                return {
                    "phase": sess.phase,
                    "resilienceRating": sess.resilience_rating,
                    "nullByteTruncationSuspected": sess.null_byte_truncation_suspected,
                    "hadConnectionDrop": sess.had_connection_drop,
                    "probes": [
                        {
                            "probeId": p.probe_id,
                            "intentLabel": p.intent_label,
                            "bytesLineHex": p.bytes_line_hex,
                            "lineSentPreview": p.line_sent_preview,
                            "replyCode": p.reply_code,
                            "replyText": p.reply_text,
                            "classification": p.classification,
                            "connectionOkAfter": p.connection_ok_after,
                            "error": p.error,
                            "followUpCommand": p.follow_up_command,
                            "followUpReplyCode": p.follow_up_reply_code,
                            "followUpReplySnippet": p.follow_up_reply_snippet,
                            "nullByteOutcome": p.null_byte_outcome,
                        }
                        for p in sess.probes
                    ],
                }

            def _inv_null_byte_critical(inv_a: InvalidCmdAuditResult) -> bool:
                for s in (inv_a.pre_auth, inv_a.post_auth):
                    if s is None:
                        continue
                    for p in s.probes:
                        if p.null_byte_outcome and "critical_suspected" in p.null_byte_outcome:
                            return True
                return False

            inv_json = {
                "probeTimeoutSeconds": inv.probe_timeout_seconds,
                "overallResilienceRating": inv.overall_resilience_rating,
                "nullByteTruncationSuspected": inv.null_byte_truncation_suspected,
                "nullByteCriticalContextSuspected": _inv_null_byte_critical(inv),
                "setupError": inv.setup_error,
                "postAuthLoginError": inv.post_auth_login_error,
                "tlsHandshakeHint": inv.tls_handshake_hint,
                "obsoleteTlsSuspected": inv.obsolete_tls_suspected,
                "preAuth": _inv_session_to_json(inv.pre_auth),
                "postAuth": _inv_session_to_json(inv.post_auth),
            }
            properties.update({"ftpInvalidCommandAudit": inv_json})
            if inv.overall_resilience_rating == "Vulnerable":
                vuln_extra = ""
                if _inv_null_byte_critical(inv):
                    vuln_extra = (
                        " Null-byte USER returned 230 and PWD suggests root/high-privilege context — "
                        "treat as possible auth-bypass / truncation; verify manually."
                    )
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpInvalidCommandHandling.value,
                        "vuln_request": "Invalid / malformed FTP control lines (-iv / --invalid-cmd-audit)",
                        "vuln_response": (
                            "overallResilienceRating=Vulnerable: unexpected 2xx on garbage command, "
                            "null-byte USER may have logged in (230), or service did not recover after probe."
                            + vuln_extra
                            + " See ftpInvalidCommandAudit in JSON (intentLabel, nullByteOutcome)."
                        ),
                    }
                )
            if inv.obsolete_tls_suspected:
                hint = inv.tls_handshake_hint or ""
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpObsoleteTls.value,
                        "vuln_request": "Invalid-command audit (-iv) TLS handshake (implicit or AUTH TLS)",
                        "vuln_response": (
                            "Critical (protocol hygiene): Python SSL (create_default_context) refused to complete "
                            "handshake — typical when the server offers only TLS 1.0/1.1 or otherwise incompatible "
                            "legacy TLS. INVCOMM over encrypted channel could not run; treat as obsolete "
                            "infrastructure / protocol downgrade risk. "
                            + (hint if hint else "See ftpInvalidCommandAudit.setupError and tlsHandshakeHint in JSON.")
                        ),
                    }
                )

        # Username enumeration (PTL-SVC-FTP-USRENUM)
        if ue_err := getattr(self.results, "user_enum_error", None):
            properties.update({"ftpUserEnumerationError": ue_err})
        elif (ue := getattr(self.results, "user_enum", None)) is not None:
            ue_json = {
                "fixedPasswordMarker": ue.fixed_password_marker,
                "wordlistMaxApplied": int(getattr(self.args, "user_enum_max", 0) or 0),
                "distinctUserReplyCodes": list(ue.distinct_user_reply_codes),
                "distinctPassReplyNorms": list(ue.distinct_pass_reply_norms),
                "enumerationSuspected": ue.enumeration_suspected,
                "timingAnomalySuspected": ue.timing_anomaly_suspected,
                "timingNotes": list(ue.timing_notes),
                "timingControlMedianMs": ue.timing_control_median_ms,
                "timingWordlistMedianMs": ue.timing_wordlist_median_ms,
                "timingSlowUsernamesMs": [{"username": u, "passElapsedMs": ms} for u, ms in ue.timing_slow_usernames_ms],
                "passTextSimilarityMin": ue.pass_text_similarity_min,
                "detail": ue.detail,
                "probes": [
                    {
                        "probeIndex": p.probe_index,
                        "username": p.username,
                        "probeKind": p.probe_kind,
                        "userReplyCode": p.user_reply_code,
                        "userReplyLine": p.user_reply_line,
                        "passReplyCode": p.pass_reply_code,
                        "passReplyLine": p.pass_reply_line,
                        "passElapsedMs": p.pass_elapsed_ms,
                        "connectionOkAfter": p.connection_ok_after,
                        "error": p.error,
                    }
                    for p in ue.probes
                ],
            }
            properties.update({"ftpUserEnumeration": ue_json})
            if ue.enumeration_suspected:
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.AuthEnum.value,
                        "vuln_request": "USER/PASS with fixed wrong password (-eu / --user-enum)",
                        "vuln_response": (
                            ue.detail
                            + " See ftpUserEnumeration in JSON (per-probe codes, lines, passElapsedMs, connectionOkAfter)."
                        ),
                    }
                )

        # EICAR / on-access antivirus probe (PTL-SVC-FTP-ANTIVIRUS)
        if ea_err := getattr(self.results, "eicar_audit_error", None):
            properties.update({"ftpEicarError": ea_err})
        elif (ea := getattr(self.results, "eicar_audit", None)) is not None:
            ea_json = {
                "postStorDelaySeconds": ea.post_stor_delay_seconds,
                "detail": ea.detail,
                "riskyContentReachable": ea.risky_content_reachable,
                "uploadBlockedAllAccounts": ea.upload_blocked_all,
                "rows": [
                    {
                        "username": r.creds.user,
                        "password": r.creds.passw,
                        "remotePath": r.remote_path,
                        "storOk": r.stor_ok,
                        "storError": r.stor_error,
                        "sizeBytes": r.size_bytes,
                        "sizeError": r.size_error,
                        "retrOk": r.retr_ok,
                        "retrPayloadMatch": r.retr_payload_match,
                        "retrError": r.retr_error,
                        "vanishedAfterStorSuspected": r.vanished_after_stor_suspected,
                        "onAccessScanSuspected": r.on_access_scan_suspected,
                        "deleteOk": r.delete_ok,
                        "deleteError": r.delete_error,
                        "deleteNote": r.delete_note,
                    }
                    for r in ea.rows
                ],
            }
            properties.update({"ftpEicar": ea_json})
            if ea.risky_content_reachable:
                poc = self._eicar_poc_text(ea)
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpAntivirusEicar.value,
                        "poc": poc,
                        "vuln_request": "FTP STOR of eicar.com, eicar.com.txt, eicar.com.zip and eicar.com-2.zip, then SIZE/RETR",
                        "vuln_response": (
                            ea.detail
                            + " EICAR remained retrievable after post-STOR delay — treat as missing or weak "
                            "on-access/content filtering on the FTP storage path unless policy explicitly allows."
                        ),
                    }
                )

        # FTP processing resilience / STOR timing (PTL-SVC-FTP-PROC-DOS)
        if d_err := getattr(self.results, "dos_audit_error", None):
            properties.update({"ftpProcessingResilienceError": d_err})
        elif (dos := getattr(self.results, "dos_audit", None)) is not None:
            dos_json = {
                "timeoutSeconds": dos.timeout_seconds,
                "zipMode": dos.zip_mode,
                "credsUser": dos.creds_user,
                "detail": dos.detail,
                "postProcessingDosSuspected": dos.post_processing_dos_suspected,
                "allBlockedByPolicy": dos.all_blocked_by_policy,
                "probes": [
                    {
                        "probeLabel": p.probe_label,
                        "remoteFilename": p.remote_filename,
                        "payloadBytes": p.payload_bytes,
                        "storOk": p.stor_ok,
                        "storError": p.stor_error,
                        "storReplySnippet": p.stor_reply_snippet,
                        "replyCode": p.reply_code,
                        "totalTransferSeconds": p.total_transfer_seconds,
                        "deltaLastByteTo226Seconds": p.delta_last_byte_to_226_seconds,
                        "noopOk": p.noop_ok,
                        "noopError": p.noop_error,
                        "noopElapsedSeconds": p.noop_elapsed_seconds,
                        "blockedByPolicy": p.blocked_by_policy,
                        "backgroundProcessingSuspected": p.background_processing_suspected,
                        "timedOut": p.timed_out,
                        "deleteOk": p.delete_ok,
                        "deleteError": p.delete_error,
                    }
                    for p in dos.probes
                ],
            }
            properties.update({"ftpProcessingResilience": dos_json})
            if dos.post_processing_dos_suspected:
                deferred_vulns.append(
                    {
                        "vuln_code": VULNS.FtpProcessingResilience.value,
                        "vuln_request": (
                            "FTP STOR of "
                            + " + ".join(
                                name
                                for name, flag in (
                                    ("billion-laughs XML", "xml"),
                                    ("small zip bomb", "small"),
                                    ("zip bomb", "medium"),
                                    ("large zip bomb", "large"),
                                )
                                if flag in (dos.zip_mode or "xml").split(",")
                            )
                            + "; timing last-byte→226 + NOOP/PWD stability"
                        ),
                        "vuln_response": dos.detail
                        + " Elevated control latency, timeout, or unstable session after STOR hints at synchronous "
                        "or heavyweight backend processing (AV/EDR decompression, XML parse, indexer). "
                        "See ftpProcessingResilience JSON for per-probe deltas.",
                    }
                )

        # Bounce attack
        if bounce := self.results.bounce:
            if (creds := bounce.used_creds) is None:
                properties.update({"bounceStatus": "no valid credentials"})
            else:
                if not bounce.bounce_accepted:
                    properties.update({"bounceStatus": "rejected"})
                else:
                    properties.update({"bounceStatus": "ok"})

                    if (r := bounce.request) is None:
                        out_str = f"Target port reachable: {bounce.port_accessible}"
                        deferred_vulns.append(
                            {
                                "vuln_code": VULNS.Bounce.value,
                                "vuln_request": f"Bounce port scan target: {bounce.target.ip}:{bounce.target.port}\nCreds used: {creds.user}:{creds.passw}",
                                "vuln_response": out_str,
                            }
                        )
                    else:
                        res = f"Yes ({r.ftpserver_filepath})" if r.stored else "No"
                        stored_str = "Stored on FTP server: " + res
                        res = "Yes" if r.uploaded else "No"
                        sent_str = "Sent to bounce target: " + res
                        res = "Yes" if r.cleaned else "No"
                        clean_str = "Cleaned up: " + res

                        deferred_vulns.append(
                            {
                                "vuln_code": VULNS.Bounce.value,
                                "vuln_request": f"Bounce request target: {bounce.target.ip}:{bounce.target.port}\nCreds used: {creds.user}:{creds.passw}\nRequest file: {self.args.bounce_file}",
                                "vuln_response": "\n".join([stored_str, sent_str, clean_str]),
                            }
                        )

        # Software node only for BANNER identification. A found login is a
        # userAccount. results.properties stays empty; findings stay in the
        # global vulnerability list and the log.
        node_keys = ("software_type", "name", "version", "vendor", "description", "cpe")
        if self.results.banner_requested and properties.get("description"):
            ftp_node = ptjsonlib.create_node_object(
                "software",
                None,
                None,
                {key: properties.get(key) for key in node_keys},
            )
            ptjsonlib.add_node(ftp_node)
        if (creds := self.results.creds) and getattr(self, "_auth_probe_runs", None):
            for cred in sorted(creds, key=lambda item: (item.user, item.passw)):
                user_node = ptjsonlib.create_node_object(
                    "userAccount",
                    parent_type="userAccounts",
                    parent=None,
                    properties={"login": cred.user, "password": cred.passw},
                )
                ptjsonlib.add_node(user_node)
        self._add_vulns(ptjsonlib, deferred_vulns)

        ptjsonlib.set_status("finished", "")
        self._ptprint(ptjsonlib.get_result_json(), json=True)


# endregion

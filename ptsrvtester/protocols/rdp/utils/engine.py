from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import hmac
import importlib.metadata
import ipaddress
import logging
import math
import secrets
import socket
import ssl
import struct
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import NameOID
from ptlibs import ptprinthelper
from ptlibs.ptjsonlib import PtJsonLib
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, tag, univ

try:
    from ptsrvtester.protocols._base import BaseArgs, BaseModule, Out
except ModuleNotFoundError as exc:  # transitional compatibility before base rebase
    if exc.name != "ptsrvtester.protocols._base":
        raise
    from ptsrvtester.modules._base import BaseArgs, BaseModule, Out

from ptsrvtester.protocols._shared.utils.progress import CredentialProgress

from .output import ModuleContext

from .auth_analysis import (
    MAX_BRUTE_ATTEMPTS,
    AccountLockoutConfig,
    BruteProtectionConfig,
    BruteProtectionResult,
    UserEnumerationConfig,
    UserEnumerationResult,
    load_user_wordlist,
    normalize_candidate_login,
    run_brute_protection,
    run_user_enumeration,
)
from .auth_attempts import (
    AuthAttemptRequest,
    AuthMechanism,
    AuthOutcome,
    AuthPhase,
    CredentialKind,
    CredentialSource,
    TLSVerification,
    run_auth_attempt,
    sanitize_sensitive_text,
)
from .auth_attempts import AuthAttemptResult as FreshAuthAttemptResult
from .cli import (
    IMPLEMENTED_TESTS,
    RDP_EXPLICIT_ONLY_TESTS,
    RDP_TEST_ALIASES,
    RDP_TEST_ORDER,
    RDPArgs,
)
from .rate_limit import (
    OpenConnectionResult,
    RateLimitConfig,
    RateLimitRunner,
    SocketConnectionHandle,
)
from .rate_limit import ProbeMetrics as RateProbeMetrics
from .rate_limit import ProbeOutcome as RateProbeOutcome
from .rate_limit import ProbeRequest as RateProbeRequest
from .rate_limit import ProbeResult as RateProbeResult
from .rate_limit import ScenarioResult as RateScenarioResult

PROTOCOL_RDP = 0x00000000
PROTOCOL_SSL = 0x00000001
PROTOCOL_HYBRID = 0x00000002
PROTOCOL_RDSTLS = 0x00000004
PROTOCOL_HYBRID_EX = 0x00000008
PROTOCOL_RDSAAD = 0x00000010

NEG_RSP_EXTENDED_CLIENT_DATA_SUPPORTED = 0x01
NEG_RSP_DYNVC_GFX_PROTOCOL_SUPPORTED = 0x02
NEG_RSP_RESTRICTED_ADMIN_MODE_SUPPORTED = 0x08
NEG_RSP_REDIRECTED_AUTH_MODE_SUPPORTED = 0x10

TYPE_RDP_NEG_REQ = 0x01
TYPE_RDP_NEG_RSP = 0x02
TYPE_RDP_NEG_FAILURE = 0x03

X224_TPDU_CONNECTION_CONFIRM = 0xD0
X224_TPDU_DISCONNECT_REQUEST = 0x80

AARDWOLF_VERSION = "0.2.16"
ASYAUTH_VERSION = "0.0.23"
REMOTEFX_CODEC_GUID = "76772f12-bd72-4463-afb3-b73c9c6f7886"
IMAGE_REMOTEFX_CODEC_GUID = "2744ccd4-9d8a-4e74-803c-0ecbeea19c54"
_AARDWOLF_SESSION_LOCK = threading.Lock()
MAX_ACCEPTED_WEAK_CIPHERS = 32
MIN_BRUTE_PROTECTION_ATTEMPTS = 6
MAX_PASSWORD_WORDLIST_BYTES = 1_048_576
MAX_PASSWORD_WORDLIST_CANDIDATES = 10_000

CREDSSP_TSREQUEST_VERSION = 6
MAX_CREDSSP_MESSAGE_SIZE = 256 * 1024
MAX_MCS_MESSAGE_SIZE = 1024 * 1024
NTLMSSP_SIGNATURE = b"NTLMSSP\x00"
NTLM_NEGOTIATE_MESSAGE_TYPE = 1
NTLM_CHALLENGE_MESSAGE_TYPE = 2
NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
NTLMSSP_REQUEST_TARGET = 0x00000004
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000
NTLMSSP_NEGOTIATE_VERSION = 0x02000000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_56 = 0x80000000
NTLM_AV_EOL = 0
NTLM_AV_NB_COMPUTER_NAME = 1
NTLM_AV_NB_DOMAIN_NAME = 2
NTLM_AV_DNS_COMPUTER_NAME = 3
NTLM_AV_DNS_DOMAIN_NAME = 4
NTLM_AV_DNS_TREE_NAME = 5
NTLM_AV_TIMESTAMP = 7
NTLM_FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
SPNEGO_OID_DER = bytes.fromhex("06062b0601050502")
NTLMSSP_OID_DER = bytes.fromhex("060a2b06010401823702020a")

PROTOCOL_NAMES = {
    PROTOCOL_RDP: "RDP",
    PROTOCOL_SSL: "SSL",
    PROTOCOL_HYBRID: "HYBRID",
    PROTOCOL_RDSTLS: "RDSTLS",
    PROTOCOL_HYBRID_EX: "HYBRID_EX",
    PROTOCOL_RDSAAD: "RDSAAD",
}

_TARGETED_SECURITY_PROTOCOLS = {
    "RDSTLS": ("RDSTLS negotiation test", "RDSTLS", PROTOCOL_RDSTLS),
    "RDSAAD": ("RDS AAD Auth negotiation test", "RDS AAD authentication", PROTOCOL_RDSAAD),
}
_NEGOTIATION_CHECK_HEADINGS = {
    "IDENTIFY": "RDP service identification",
    "EARLY": "Early User Authorization negotiation test",
}

NEGOTIATION_RESPONSE_FLAGS = {
    NEG_RSP_EXTENDED_CLIENT_DATA_SUPPORTED: "Extended Client Data",
    NEG_RSP_DYNVC_GFX_PROTOCOL_SUPPORTED: "Graphics Pipeline",
    NEG_RSP_RESTRICTED_ADMIN_MODE_SUPPORTED: "Restricted Admin Mode",
    NEG_RSP_REDIRECTED_AUTH_MODE_SUPPORTED: "Remote Credential Guard",
}

ENCRYPTION_METHOD_40BIT = 0x00000001
ENCRYPTION_METHOD_128BIT = 0x00000002
ENCRYPTION_METHOD_56BIT = 0x00000008
ENCRYPTION_METHOD_FIPS = 0x00000010

ENCRYPTION_METHOD_NAMES = {
    ENCRYPTION_METHOD_40BIT: "40-bit RC4",
    ENCRYPTION_METHOD_56BIT: "56-bit RC4",
    ENCRYPTION_METHOD_128BIT: "128-bit RC4",
    ENCRYPTION_METHOD_FIPS: "FIPS 140-1",
}
LEGACY_ENCRYPTION_METHOD_MASK = (
    ENCRYPTION_METHOD_40BIT
    | ENCRYPTION_METHOD_56BIT
    | ENCRYPTION_METHOD_128BIT
    | ENCRYPTION_METHOD_FIPS
)

ENCRYPTION_LEVEL_NAMES = {
    0x00000000: "None",
    0x00000001: "Low",
    0x00000002: "Client Compatible",
    0x00000003: "High",
    0x00000004: "FIPS",
}
# These levels are assessed only for negotiated Standard RDP Security.
# High still uses RC4 and FIPS uses 3DES, so neither is a modern-safe verdict.
ENCRYPTION_LEVEL_ASSESSMENTS = {
    0x00000000: "error",
    0x00000001: "error",
    0x00000002: "error",
    0x00000003: "error",
    0x00000004: "error",
}

SERVER_RDP_VERSION_NAMES = {
    0x00080001: "RDP 4.0",
    0x00080004: "RDP 5.0-8.1 family",
    0x00080005: "RDP 10.0",
    0x00080006: "RDP 10.1",
    0x00080007: "RDP 10.2",
    0x00080008: "RDP 10.3",
    0x00080009: "RDP 10.4",
    0x0008000A: "RDP 10.5",
    0x0008000B: "RDP 10.6",
    0x0008000C: "RDP 10.7",
    0x0008000D: "RDP 10.8",
    0x0008000E: "RDP 10.9",
    0x0008000F: "RDP 10.10",
    0x00080010: "RDP 10.11",
    0x00080011: "RDP 10.12",
}

# MS-RDPBCGR 2.2.1.4.2 assigns SC_CORE version 0x00080004 to RDP 5.0-8.1.
# These are typical Windows releases for that family, not an OS fingerprint.
RDP_5_TO_8_TYPICAL_WINDOWS_RELEASES = (
    "2000", "XP", "Vista", "7", "8", "8.1",
)
RDP_5_TO_8_TYPICAL_SERVER_RELEASES = (
    "2003", "2008", "2008 R2", "2012", "2012 R2",
)

SC_CORE = 0x0C01
SC_SECURITY = 0x0C02
SC_NET = 0x0C03
SC_MCS_MSGCHANNEL = 0x0C04
SC_MULTITRANSPORT = 0x0C08

CS_NET = 0xC003
CS_MCS_MSGCHANNEL = 0xC006
CS_MULTITRANSPORT = 0xC00A

CHANNEL_OPTION_INITIALIZED = 0x80000000
CHANNEL_OPTION_ENCRYPT_RDP = 0x40000000
CHANNEL_OPTION_COMPRESS_RDP = 0x00800000
CHANNEL_OPTION_SHOW_PROTOCOL = 0x00200000
DEFAULT_CHANNEL_OPTIONS = (
    CHANNEL_OPTION_INITIALIZED
    | CHANNEL_OPTION_ENCRYPT_RDP
    | CHANNEL_OPTION_COMPRESS_RDP
    | CHANNEL_OPTION_SHOW_PROTOCOL
)

CAPABILITY_CHANNELS = {
    "Clipboard": "cliprdr",
    "Drive redirection": "rdpdr",
    "Dynamic Virtual Channels": "drdynvc",
    "Audio": "rdpsnd",
}
CAPABILITY_CHANNEL_LIMITATIONS = {
    "Clipboard": "clipboard capability exchange and policy were not exercised",
    "Drive redirection": (
        "RDPDR is a generic device channel; drive capability and policy were "
        "not exercised"
    ),
    "Dynamic Virtual Channels": (
        "DVC capability exchange and protocol version were not observed"
    ),
    "Audio": "RDPSND formats, version, and audio policy were not exercised",
}
CAPABILITY_OUTPUT_ORDER = (
    "Bitmap compression",
    "RemoteFX bitmap codec",
    "AVC444",
    "Clipboard",
    "Drive redirection",
    "Dynamic Virtual Channels",
    "Graphics Pipeline",
    "Multi-monitor",
    "Audio",
    "UDP transport",
)

TRANSPORTTYPE_UDPFECR = 0x00000001
TRANSPORTTYPE_UDPFECL = 0x00000004
TRANSPORTTYPE_UDP_PREFERRED = 0x00000100
SOFTSYNC_TCP_TO_UDP = 0x00000200
CLIENT_MULTITRANSPORT_FLAGS = (
    TRANSPORTTYPE_UDPFECR
    | TRANSPORTTYPE_UDPFECL
    | TRANSPORTTYPE_UDP_PREFERRED
    | SOFTSYNC_TCP_TO_UDP
)
MULTITRANSPORT_FLAG_NAMES = {
    TRANSPORTTYPE_UDPFECR: "reliable RDP-UDP",
    TRANSPORTTYPE_UDPFECL: "lossy RDP-UDP",
    TRANSPORTTYPE_UDP_PREFERRED: "static virtual channels over UDP",
    SOFTSYNC_TCP_TO_UDP: "dynamic virtual channel TCP-to-UDP switching",
}

FAILURE_CODES = {
    0x00000001: "SSL required by server",
    0x00000002: "SSL not allowed by server",
    0x00000003: "SSL certificate not on server",
    0x00000004: "inconsistent negotiation flags",
    0x00000005: "CredSSP/NLA required by server",
    0x00000006: "CredSSP with user authentication required by server",
}


class RDPProtocolError(Exception):
    """Raised when the server reply is not a valid pre-auth RDP negotiation reply."""


class _CredSSPNegoData(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "negoToken",
            univ.OctetString().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            ),
        )
    )


class _CredSSPNegoDataSequence(univ.SequenceOf):
    componentType = _CredSSPNegoData()


class _CredSSPTSRequest(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "version",
            univ.Integer().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            ),
        ),
        namedtype.OptionalNamedType(
            "negoTokens",
            _CredSSPNegoDataSequence().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1)
            ),
        ),
        namedtype.OptionalNamedType(
            "authInfo",
            univ.OctetString().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2)
            ),
        ),
        namedtype.OptionalNamedType(
            "pubKeyAuth",
            univ.OctetString().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 3)
            ),
        ),
        namedtype.OptionalNamedType(
            "errorCode",
            univ.Integer().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 4)
            ),
        ),
        namedtype.OptionalNamedType(
            "clientNonce",
            univ.OctetString().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 5)
            ),
        ),
    )


class VULNS(Enum):
    NLA_NOT_REQUIRED = "PTV-RDP-NLA-NOTREQUIRED"
    NLA_NOT_SUPPORTED = "PTV-RDP-NLA-NOTSUPPORTED"
    RDP_SECURITY_ALLOWED = "PTV-RDP-LEGACYSECURITY"
    TLS_WEAK_CONFIG = "PTV-RDP-TLS-WEAKCONFIG"
    NTLM_INFO_DISCLOSURE = "PTV-GENERAL-NTLMINFORMATION"


@dataclass(frozen=True)
class NegotiationReply:
    selected_protocol: int | None = None
    failure_code: int | None = None
    response_flags: int | None = None
    note: str | None = None


@dataclass(frozen=True)
class NegotiationProbe:
    name: str
    requested_protocols: int
    selected_protocol: int | None = None
    failure_code: int | None = None
    response_flags: int | None = None
    error: str | None = None
    note: str | None = None

    @property
    def successful(self) -> bool:
        return self.selected_protocol is not None

    @property
    def failed_by_server(self) -> bool:
        return self.failure_code is not None

    def summary(self) -> str:
        requested = protocol_mask_to_string(self.requested_protocols)
        if self.selected_protocol is not None:
            selected = protocol_name(self.selected_protocol)
            return f"{self.name}: requested {requested}, selected {selected}"
        if self.failure_code is not None:
            reason = FAILURE_CODES.get(
                self.failure_code,
                f"unknown failure code {self.failure_code}",
            )
            return f"{self.name}: requested {requested}, failed ({reason})"
        return f"{self.name}: requested {requested}, error ({self.error or 'unknown error'})"


@dataclass(frozen=True)
class NegotiationCheckResult:
    status: str
    probe: NegotiationProbe


@dataclass
class NLAResult:
    status: str
    probes: list[NegotiationProbe]
    error: str | None = None


@dataclass
class RDPSecurityResult:
    status: str
    probe: NegotiationProbe


@dataclass
class CredSSPResult:
    status: str
    hybrid_ex_supported: bool
    probes: list[NegotiationProbe]


@dataclass(frozen=True)
class LegacyServerSecurityData:
    encryption_method: int
    encryption_level: int
    server_rdp_version: int | None = None


@dataclass(frozen=True)
class LegacyEncryptionProbe:
    requested_method: int
    accepted: bool | None
    selected_method: int | None = None
    encryption_level: int | None = None
    server_rdp_version: int | None = None
    error: str | None = None


@dataclass
class RDPEncryptionResult:
    status: str
    protocol_probes: list[NegotiationProbe] = field(default_factory=list)
    legacy_status: str = "not_tested"
    legacy_probes: list[LegacyEncryptionProbe] = field(default_factory=list)
    response_flags: int = 0
    error: str | None = None


@dataclass(frozen=True)
class ServerCoreData:
    version: int
    client_requested_protocols: int | None = None
    early_capability_flags: int | None = None


@dataclass
class BasicSettingsResult:
    status: str
    selected_protocol: int | None = None
    response_flags: int = 0
    server_core: ServerCoreData | None = None
    channel_ids: dict[str, int] = field(default_factory=dict)
    multitransport_flags: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class CapabilityFinding:
    name: str
    status: str
    evidence: str


@dataclass
class CapabilityResult:
    status: str
    findings: list[CapabilityFinding] = field(default_factory=list)
    error: str | None = None


@dataclass
class RDPVersionResult:
    status: str
    advertised_version: int | None = None
    version_name: str | None = None
    transport: str | None = None
    source: str | None = None
    error: str | None = None


class RDPAuthCertificateError(RuntimeError):
    """An authenticated connection failed its pinned certificate check."""


class TLSHandshakeError(str):
    """Retain the failure type without changing the handshake's string API."""

    outcome: AuthOutcome

    def __new__(cls, error: object, outcome: AuthOutcome) -> TLSHandshakeError:
        instance = super().__new__(cls, str(error))
        instance.outcome = outcome
        return instance


def _auth_failure_outcome(error: object) -> AuthOutcome:
    if isinstance(error, (ssl.SSLCertVerificationError, RDPAuthCertificateError)):
        return AuthOutcome.TLS_ERROR
    if isinstance(error, TimeoutError):
        return AuthOutcome.TIMEOUT
    if isinstance(error, (OSError, EOFError, RDPProtocolError)):
        return AuthOutcome.TRANSPORT_ERROR
    return AuthOutcome.ERROR


@dataclass(frozen=True)
class AuthTLSValidationResult:
    status: str
    certificate_sha256: str | None = None
    error: str | None = None
    failure_outcome: AuthOutcome | None = None


@dataclass(frozen=True)
class AuthenticatedSessionResult:
    status: str
    selected_protocol: int | None = None
    session_established: bool = False
    server_core: ServerCoreData | None = None
    channel_ids: dict[str, int] = field(default_factory=dict)
    channel_data_observed: bool = False
    demand_active_observed: bool = False
    capability_types: frozenset[str] = field(default_factory=frozenset)
    bitmap_compression_flag: bool | None = None
    bitmap_capability_error: str | None = None
    bitmap_codec_guids: frozenset[str] = field(default_factory=frozenset)
    capability_error: str | None = None
    tls_verification: str | None = None
    certificate_sha256: str | None = None
    error: str | None = None
    communication_error: bool = False


@dataclass
class RDPAuthResult:
    status: str
    selected_protocol: int | None = None
    session_established: bool = False
    tls_verification: str | None = None
    certificate_sha256: str | None = None
    error: str | None = None
    communication_error: bool = False


@dataclass(frozen=True)
class AuthMethodObservation:
    mechanism: str
    credential_source: str
    status: str
    attempt: FreshAuthAttemptResult | None = None
    reason: str | None = None


@dataclass(frozen=True)
class RDPAuthMethodsResult:
    status: str
    methods: tuple[AuthMethodObservation, ...] = ()
    note: str | None = None


@dataclass(frozen=True)
class RDPBruteProtectionResult:
    analysis: BruteProtectionResult
    config: BruteProtectionConfig | None = None
    service_recovery_probe: NegotiationProbe | None = None
    valid_baseline: FreshAuthAttemptResult | None = None
    valid_final: FreshAuthAttemptResult | None = None
    credential_guessing: RDPCredentialGuessResult | None = None

    @property
    def overall_status(self) -> str:
        lockout_status = self.analysis.account_lockout.status
        if lockout_status == "lockout_observed":
            return "account_lockout_observed"
        if lockout_status in {
            "blocked",
            "inconclusive",
            "skipped",
        } and self.analysis.status not in {
            "blocked",
            "error",
            "inconclusive",
        }:
            return "partial"
        return self.analysis.status

    @property
    def overall_reason(self) -> str | None:
        lockout = self.analysis.account_lockout
        if lockout.status == "lockout_observed":
            return lockout.reason or "the disposable account was locked"
        if self.overall_status == "partial" and lockout.reason:
            return (
                f"random-identity series: {self.analysis.reason or self.analysis.status}; "
                f"account-lockout check: {lockout.reason}"
            )
        return self.analysis.reason


@dataclass(frozen=True)
class RDPCredentialGuessResult:
    status: str
    reason: str | None = None
    user_count: int = 0
    password_count: int = 0
    pair_count: int = 0
    attempt_limit: int = 0
    attempts_performed: int = 0
    matched_user_index: int | None = None
    matched_password_index: int | None = None
    matched_username: str | None = field(default=None, repr=False)
    matched_password: str | None = field(default=None, repr=False)
    server_block_observed: bool = False
    stopped_early: bool = False


@dataclass(frozen=True)
class RDPConnectionLimitResult:
    status: str
    scenarios: tuple[RateScenarioResult, ...] = ()
    error: str | None = None
    mode: str | None = None
    config: RateLimitConfig | None = None
    stopped_after_completed: bool = False
    probe_layer: str = "RDP X.224 negotiation"


@dataclass(frozen=True)
class RDPNTLMInfo:
    target_name: str | None = None
    netbios_domain: str | None = None
    netbios_computer: str | None = None
    dns_domain: str | None = None
    dns_computer: str | None = None
    dns_tree: str | None = None
    os_version: str | None = None
    server_time: str | None = None
    clock_skew_seconds: float | None = None


@dataclass
class NTLMInfoResult:
    status: str
    info: RDPNTLMInfo | None = None
    selected_protocol: str | None = None
    negotiation_probe: NegotiationProbe | None = None
    error: str | None = None


@dataclass(frozen=True)
class TLSVersionProbe:
    version: str
    supported: bool
    selected_cipher: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class WeakCipherScanResult:
    status: str
    tested_count: int = 0
    accepted_ciphers: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class CertificateInfo:
    subject: str | None
    issuer: str | None
    serial: str | None
    not_before: str | None
    not_after: str | None
    dns_names: list[str]
    ip_addresses: list[str]
    expired: bool | None
    not_yet_valid: bool | None
    self_signed: bool | None
    parse_error: str | None = None
    common_names: list[str] = field(default_factory=list)
    san_present: bool | None = None
    target_matches_san: bool | None = None
    signature_hash_algorithm: str | None = None
    sha256_fingerprint: str | None = None


@dataclass
class SSLResult:
    status: str
    negotiation_probe: NegotiationProbe | None = None
    selected_protocol: str | None = None
    selected_tls_version: str | None = None
    selected_cipher: str | None = None
    certificate: CertificateInfo | None = None
    version_probes: list[TLSVersionProbe] = field(default_factory=list)
    weak_cipher_scan: WeakCipherScanResult | None = None
    weak_findings: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class RDPResults:
    nla: NLAResult | None = None
    rdp_security: RDPSecurityResult | None = None
    credssp: CredSSPResult | None = None
    rdp_encryption: RDPEncryptionResult | None = None
    capabilities: CapabilityResult | None = None
    version: RDPVersionResult | None = None
    os_detection: RDPVersionResult | None = None
    ntlm_info: NTLMInfoResult | None = None
    ssl: SSLResult | None = None
    auth: RDPAuthResult | None = None
    auth_methods: RDPAuthMethodsResult | None = None
    user_enumeration: UserEnumerationResult | None = None
    brute_protection: RDPBruteProtectionResult | None = None
    connection_limit: RDPConnectionLimitResult | None = None
    not_implemented: list[str] = field(default_factory=list)
    module_errors: dict[str, str] = field(default_factory=dict)
    targeted_security_probes: dict[str, NegotiationProbe] = field(default_factory=dict)
    negotiation_checks: dict[str, NegotiationCheckResult] = field(default_factory=dict)


def _split_ntlm_login(login: str) -> tuple[str | None, str]:
    if not login or login != login.strip():
        raise ValueError("login must not be empty or contain leading/trailing whitespace")
    if "\x00" in login:
        raise ValueError("login must not contain NUL characters")
    if len(login) > 512:
        raise ValueError("login is too long")

    if "\\" in login:
        domain, username = login.split("\\", 1)
        if not domain or not username:
            raise ValueError("login must use DOMAIN\\user format")
        return domain, username

    if "@" in login:
        username, domain = login.rsplit("@", 1)
        if not domain or not username:
            raise ValueError("login must use user@domain format")
        return domain, username

    return None, login


def load_password_wordlist(path: str | Path) -> tuple[str, ...]:
    """Read a bounded UTF-8 password list without changing candidate bytes."""

    wordlist_path = Path(path)
    if wordlist_path.stat().st_size > MAX_PASSWORD_WORDLIST_BYTES:
        raise ValueError("password wordlist exceeds the 1 MiB size limit")
    with wordlist_path.open("rb") as wordlist:
        contents = wordlist.read(MAX_PASSWORD_WORDLIST_BYTES + 1)
    if len(contents) > MAX_PASSWORD_WORDLIST_BYTES:
        raise ValueError("password wordlist exceeds the 1 MiB size limit")

    passwords: list[str] = []
    for password in contents.decode("utf-8-sig", errors="strict").splitlines():
        if not password:
            continue
        if "\x00" in password or len(password) > 4096:
            raise ValueError("password wordlist contains an invalid candidate")
        passwords.append(password)
        if len(passwords) > MAX_PASSWORD_WORDLIST_CANDIDATES:
            raise ValueError("password wordlist contains too many candidates")
    return tuple(passwords)


def _sanitize_auth_error(error: object, *sensitive_values: str | None) -> str:
    expanded: list[str] = []
    for sensitive in sensitive_values:
        if not isinstance(sensitive, str) or not sensitive:
            continue
        expanded.append(sensitive)
        try:
            domain, username = _split_ntlm_login(sensitive)
        except ValueError:
            continue
        expanded.append(username)
        if domain:
            expanded.append(domain)
    return sanitize_sensitive_text(error, *dict.fromkeys(expanded))


def _parse_bitmap_codec_guids(data: bytes) -> frozenset[str]:
    if not data:
        raise ValueError("empty RDP bitmap codec data")

    codec_count = data[0]
    offset = 1
    codecs: set[str] = set()
    for _ in range(codec_count):
        if len(data) - offset < 19:
            raise ValueError("truncated RDP bitmap codec entry")

        codec_guid = uuid.UUID(bytes_le=data[offset : offset + 16])
        properties_length = int.from_bytes(
            data[offset + 17 : offset + 19],
            byteorder="little",
        )
        offset += 19
        if len(data) - offset < properties_length:
            raise ValueError("truncated RDP bitmap codec properties")
        offset += properties_length
        codecs.add(str(codec_guid))

    if offset != len(data):
        raise ValueError("unexpected trailing RDP bitmap codec data")
    return frozenset(codecs)


def _certificate_sha256(cert_der: bytes | None) -> str | None:
    if not cert_der:
        return None
    return hashlib.sha256(cert_der).hexdigest()


@contextmanager
def _capture_aardwolf_demand_active(parser_type):
    capture: dict[str, object] = {}
    original_from_bytes = parser_type.from_bytes

    def capture_demand_active(data: bytes):
        parsed = original_from_bytes(data)
        capability_types: set[str] = set()
        bitmap_compression_flag: bool | None = None
        bitmap_capability_error: str | None = None
        bitmap_codec_guids: frozenset[str] = frozenset()
        capability_error: str | None = None

        for capability_set in parsed.capabilitySets:
            capability_type = capability_set.capabilitySetType.name
            capability_types.add(capability_type)
            if capability_type == "BITMAP":
                compression_flag = getattr(
                    capability_set.capability,
                    "bitmapCompressionFlag",
                    None,
                )
                if compression_flag is None:
                    bitmap_capability_error = (
                        "Bitmap Capability Set compression flag was not decoded"
                    )
                else:
                    bitmap_compression_flag = bool(compression_flag)
            if capability_type != "BITMAP_CODECS":
                continue

            codec_data = getattr(
                capability_set.capability,
                "supportedBitmapCodecs",
                capability_set.capabilityData,
            )
            try:
                if not isinstance(codec_data, bytes):
                    raise TypeError("RDP bitmap codec data is not a byte string")
                bitmap_codec_guids = _parse_bitmap_codec_guids(codec_data)
            except (TypeError, ValueError) as exc:
                capability_error = str(exc)

        capture["observed"] = True
        capture["capability_types"] = frozenset(capability_types)
        capture["bitmap_compression_flag"] = bitmap_compression_flag
        capture["bitmap_capability_error"] = bitmap_capability_error
        capture["bitmap_codec_guids"] = bitmap_codec_guids
        capture["capability_error"] = capability_error
        return parsed

    parser_type.from_bytes = staticmethod(capture_demand_active)
    try:
        yield capture
    finally:
        parser_type.from_bytes = staticmethod(original_from_bytes)


def _extract_aardwolf_server_core(connection, core_key) -> ServerCoreData | None:
    server_data = getattr(connection, "_RDPConnection__server_connect_pdu", None)
    if server_data is None:
        return None

    try:
        core = server_data[core_key]
        version = int(core.version)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None

    requested_protocols = getattr(core, "clientRequestedProtocols", None)
    early_flags = getattr(core, "earlyCapabilityFlags", None)
    return ServerCoreData(
        version=version,
        client_requested_protocols=(
            int(requested_protocols) if requested_protocols is not None else None
        ),
        early_capability_flags=int(early_flags) if early_flags is not None else None,
    )


def _extract_aardwolf_channel_ids(
    connection,
    network_key,
    requested_channels: tuple[str, ...],
) -> tuple[dict[str, int], bool]:
    server_data = getattr(connection, "_RDPConnection__server_connect_pdu", None)
    if server_data is None:
        return {}, False

    try:
        network = server_data[network_key]
        channel_ids = tuple(int(channel_id) for channel_id in network.channelIdArray)
    except (AttributeError, KeyError, TypeError, ValueError):
        return {}, False

    if len(channel_ids) != len(requested_channels):
        return {}, False
    return dict(zip(requested_channels, channel_ids, strict=True)), True


def _aardwolf_probe_channel_types(
    channel_base: type,
    channel_options_type: type,
) -> tuple[type, ...]:
    def probe_channel_type(channel_name: str) -> type:
        class ProbeChannel(channel_base):
            def __init__(self, _settings):
                channel_base.__init__(
                    self,
                    channel_name,
                    channel_options_type(DEFAULT_CHANNEL_OPTIONS),
                )

            async def process_channel_data(self, _data):
                return None

            async def process_user_data(self, _data):
                return None

        ProbeChannel.name = channel_name
        return ProbeChannel

    return tuple(
        probe_channel_type(channel_name)
        for channel_name in CAPABILITY_CHANNELS.values()
    )


def _aardwolf_peer_certificate_sha256(connection) -> str:
    transport = getattr(connection, "_RDPConnection__connection", None)
    if transport is None:
        raise RDPAuthCertificateError("aardwolf TLS transport is unavailable")
    fingerprint = _certificate_sha256(transport.get_peer_certificate())
    if fingerprint is None:
        raise RDPAuthCertificateError("RDP server did not provide a TLS certificate")
    return fingerprint


def _verify_aardwolf_peer_certificate(
    connection,
    expected_certificate_sha256: str,
) -> str:
    actual_fingerprint = _aardwolf_peer_certificate_sha256(connection)
    if not hmac.compare_digest(actual_fingerprint, expected_certificate_sha256):
        raise RDPAuthCertificateError(
            "RDP TLS certificate changed between validation and authentication"
        )
    return actual_fingerprint


async def _connect_aardwolf_session(
    host: str,
    port: int,
    domain: str | None,
    username: str,
    password: str,
    timeout_seconds: float,
    expected_certificate_sha256: str,
    tls_verification: str,
    request_capability_channels: bool,
) -> AuthenticatedSessionResult:
    from aardwolf.channels import Channel
    from aardwolf.commons.iosettings import RDPIOSettings
    from aardwolf.commons.target import RDPTarget
    from aardwolf.connection import RDPConnection
    from aardwolf.protocol.T128.serverdemandactivepdu import TS_DEMAND_ACTIVE_PDU
    from aardwolf.protocol.T124.userdata.constants import ChannelOption, TS_UD_TYPE
    from aardwolf.protocol.x224.constants import SUPP_PROTOCOLS
    from asyauth.common.constants import asyauthProtocol, asyauthSecret
    from asyauth.common.credentials import UniCredential

    settings = RDPIOSettings()
    requested_channels = (
        tuple(CAPABILITY_CHANNELS.values())
        if request_capability_channels
        else ()
    )
    settings.channels = list(
        _aardwolf_probe_channel_types(Channel, ChannelOption)
        if requested_channels
        else ()
    )
    settings.clipboard_use_pyperclip = False
    settings.supported_protocols = SUPP_PROTOCOLS.HYBRID | SUPP_PROTOCOLS.HYBRID_EX

    credentials = UniCredential(
        secret=password,
        username=username,
        domain=domain,
        stype=asyauthSecret.PASSWORD,
        protocol=asyauthProtocol.NTLM,
    )
    target = RDPTarget(
        ip=host,
        port=port,
        hostname=host,
        timeout=max(1, math.ceil(timeout_seconds)),
        domain=domain,
        unsafe_ssl=False,
    )
    connection = RDPConnection(target, credentials, settings)
    connect_error: object | None = None
    connected = False
    original_credssp_auth = connection.credssp_auth

    async def certificate_guarded_credssp_auth():
        try:
            _verify_aardwolf_peer_certificate(
                connection,
                expected_certificate_sha256,
            )
        except (AttributeError, RuntimeError, TypeError, ValueError) as exc:
            return None, exc
        return await original_credssp_auth()

    connection.credssp_auth = certificate_guarded_credssp_auth
    with _capture_aardwolf_demand_active(TS_DEMAND_ACTIVE_PDU) as capture:
        try:
            try:
                connected, connect_error = await asyncio.wait_for(
                    connection.connect(),
                    timeout=timeout_seconds,
                )
            except TimeoutError:
                connect_error = TimeoutError(
                    f"RDP authentication timed out after {timeout_seconds:g} seconds"
                )
        finally:
            connection.credssp_auth = original_credssp_auth
            try:
                await asyncio.wait_for(
                    connection.terminate(),
                    timeout=min(5.0, max(1.0, timeout_seconds)),
                )
            except (Exception, asyncio.CancelledError):
                pass

    selected_protocol = (
        int(connection.x224_protocol)
        if connection.x224_protocol is not None
        else None
    )
    server_core = _extract_aardwolf_server_core(
        connection,
        TS_UD_TYPE.SC_CORE,
    )
    channel_ids, channel_data_observed = _extract_aardwolf_channel_ids(
        connection,
        TS_UD_TYPE.SC_NET,
        requested_channels,
    )
    if not connected or connect_error is not None:
        outcome = _auth_failure_outcome(connect_error)
        communication_error = outcome in {
            AuthOutcome.TIMEOUT, AuthOutcome.TRANSPORT_ERROR,
        }
        return AuthenticatedSessionResult(
            status=(
                outcome.value
                if communication_error or outcome is AuthOutcome.TLS_ERROR
                else "failed"
            ),
            communication_error=communication_error,
            selected_protocol=selected_protocol,
            server_core=server_core,
            channel_ids=channel_ids,
            channel_data_observed=channel_data_observed,
            demand_active_observed=bool(capture.get("observed")),
            capability_types=capture.get("capability_types", frozenset()),
            bitmap_compression_flag=capture.get("bitmap_compression_flag"),
            bitmap_capability_error=capture.get("bitmap_capability_error"),
            bitmap_codec_guids=capture.get("bitmap_codec_guids", frozenset()),
            capability_error=capture.get("capability_error"),
            tls_verification=tls_verification,
            certificate_sha256=expected_certificate_sha256,
            error=_sanitize_auth_error(
                connect_error or "RDP authentication or session setup failed",
                password,
                username,
                domain,
            ),
        )

    return AuthenticatedSessionResult(
        status="authenticated",
        selected_protocol=selected_protocol,
        session_established=True,
        server_core=server_core,
        channel_ids=channel_ids,
        channel_data_observed=channel_data_observed,
        demand_active_observed=bool(capture.get("observed")),
        capability_types=capture.get("capability_types", frozenset()),
        bitmap_compression_flag=capture.get("bitmap_compression_flag"),
        bitmap_capability_error=capture.get("bitmap_capability_error"),
        bitmap_codec_guids=capture.get("bitmap_codec_guids", frozenset()),
        capability_error=capture.get("capability_error"),
        tls_verification=tls_verification,
        certificate_sha256=expected_certificate_sha256,
    )


def _run_aardwolf_authenticated_session(
    host: str,
    port: int,
    login: str,
    password: str,
    timeout_seconds: float,
    expected_certificate_sha256: str,
    tls_verification: str,
    request_capability_channels: bool,
) -> AuthenticatedSessionResult:
    try:
        domain, username = _split_ntlm_login(login)
        if "\x00" in password:
            raise ValueError("password must not contain NUL characters")
        if len(password) > 4096:
            raise ValueError("password is too long")
        if tls_verification not in {"verified", "insecure"}:
            raise ValueError("invalid RDP TLS verification state")
        if len(expected_certificate_sha256) != 64:
            raise ValueError("invalid RDP TLS certificate fingerprint")
        try:
            int(expected_certificate_sha256, 16)
        except ValueError as exc:
            raise ValueError("invalid RDP TLS certificate fingerprint") from exc

        for package, expected_version in (
            ("aardwolf", AARDWOLF_VERSION),
            ("asyauth", ASYAUTH_VERSION),
        ):
            installed_version = importlib.metadata.version(package)
            if installed_version != expected_version:
                raise RuntimeError(
                    f"unsupported {package} version {installed_version}; "
                    f"expected {expected_version}"
                )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("AUTH cannot run inside an existing asyncio event loop")

        with _AARDWOLF_SESSION_LOCK:
            aardwolf_logger = logging.getLogger("aardwolf")
            logger_was_disabled = aardwolf_logger.disabled
            aardwolf_logger.disabled = True
            try:
                return asyncio.run(
                    _connect_aardwolf_session(
                        host,
                        port,
                        domain,
                        username,
                        password,
                        timeout_seconds,
                        expected_certificate_sha256,
                        tls_verification,
                        request_capability_channels,
                    )
                )
            finally:
                aardwolf_logger.disabled = logger_was_disabled
    except (ImportError, importlib.metadata.PackageNotFoundError) as exc:
        return AuthenticatedSessionResult(
            status="error",
            error=f"RDP authentication dependency is unavailable: {exc}",
        )
    except (RuntimeError, ValueError) as exc:
        return AuthenticatedSessionResult(
            status="error",
            error=_sanitize_auth_error(exc, password, login),
        )
    except Exception as exc:
        outcome = _auth_failure_outcome(exc)
        communication_error = outcome in {
            AuthOutcome.TIMEOUT, AuthOutcome.TRANSPORT_ERROR,
        }
        return AuthenticatedSessionResult(
            status=outcome.value if communication_error else "error",
            communication_error=communication_error,
            error=_sanitize_auth_error(exc, password, login),
        )


def protocol_name(protocol: int | None) -> str:
    if protocol is None:
        return "n/a"
    return PROTOCOL_NAMES.get(protocol, f"UNKNOWN(0x{protocol:08x})")


def protocol_mask_to_string(mask: int) -> str:
    if mask == PROTOCOL_RDP:
        return "RDP"

    names: list[str] = []
    for bit in (
        PROTOCOL_SSL,
        PROTOCOL_HYBRID,
        PROTOCOL_RDSTLS,
        PROTOCOL_HYBRID_EX,
        PROTOCOL_RDSAAD,
    ):
        if mask & bit:
            names.append(protocol_name(bit))
    return "|".join(names) if names else f"UNKNOWN(0x{mask:08x})"


def _target_is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def _dnsname_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()
    if not pattern or not hostname:
        return False
    if not pattern.startswith("*."):
        return pattern == hostname

    suffix = pattern[1:]
    return hostname.endswith(suffix) and hostname.count(".") == pattern.count(".")


def _certificate_san_matches_target(
    target: str,
    dns_names: list[str],
    ip_addresses: list[str],
) -> bool:
    try:
        ip = ipaddress.ip_address(target)
        return str(ip) in ip_addresses
    except ValueError:
        return any(_dnsname_matches(name, target) for name in dns_names)


def _certificate_is_self_signed(cert: x509.Certificate) -> bool:
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
        return False
    return True


def _deadline_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("RDP negotiation timed out")
    return remaining


def _recvall(
    sock: socket.socket, length: int, *, deadline: float | None = None,
) -> bytes:
    data = bytearray()
    while len(data) < length:
        if deadline is not None:
            sock.settimeout(_deadline_timeout(deadline))
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RDPProtocolError("connection closed before full response was received")
        data.extend(chunk)
    return bytes(data)


def _build_negotiation_request(protocols: int) -> bytes:
    negotiation = struct.pack("<BBHI", TYPE_RDP_NEG_REQ, 0, 8, protocols)
    x224_cr = b"\x0e\xe0\x00\x00\x00\x00\x00" + negotiation
    tpkt = struct.pack(">BBH", 3, 0, len(x224_cr) + 4)
    return tpkt + x224_cr


def _read_tpkt(sock: socket.socket, *, deadline: float | None = None) -> bytes:
    header = _recvall(sock, 4, deadline=deadline)
    version, _reserved, length = struct.unpack(">BBH", header)
    if version != 3:
        raise RDPProtocolError(f"invalid TPKT version {version}")
    if length < 7:
        raise RDPProtocolError(f"invalid TPKT length {length}")
    return header + _recvall(sock, length - 4, deadline=deadline)


def _read_der_message(sock: socket.socket) -> bytes:
    header = _recvall(sock, 2)
    if header[0] != 0x30:
        raise RDPProtocolError(
            f"CredSSP response does not start with an ASN.1 SEQUENCE: 0x{header[0]:02x}"
        )

    length_byte = header[1]
    if length_byte & 0x80:
        length_size = length_byte & 0x7F
        if length_size == 0 or length_size > 4:
            raise RDPProtocolError("CredSSP response uses unsupported ASN.1 length form")
        length_data = _recvall(sock, length_size)
        content_length = int.from_bytes(length_data, "big")
        prefix = header + length_data
    else:
        content_length = length_byte
        prefix = header

    if content_length > MAX_CREDSSP_MESSAGE_SIZE:
        raise RDPProtocolError(
            f"CredSSP response is too large ({content_length} bytes)"
        )
    return prefix + _recvall(sock, content_length)


def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(encoded),)) + encoded


def _der_tlv(tag_value: int, value: bytes) -> bytes:
    return bytes((tag_value,)) + _der_length(len(value)) + value


def _build_ntlm_negotiate_message() -> bytes:
    flags = (
        NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_VERSION
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56
    )
    empty_security_buffer = struct.pack("<HHI", 0, 0, 40)
    # This required client Version field is negotiation metadata; it does not
    # describe either the scanner host or the server being tested.
    client_version = struct.pack("<BBH3sB", 6, 1, 7601, b"\x00\x00\x00", 0x0F)
    return (
        NTLMSSP_SIGNATURE
        + struct.pack("<II", NTLM_NEGOTIATE_MESSAGE_TYPE, flags)
        + empty_security_buffer
        + empty_security_buffer
        + client_version
    )


def _build_spnego_ntlm_init(ntlm_negotiate: bytes) -> bytes:
    mechanism_list = _der_tlv(0x30, NTLMSSP_OID_DER)
    mechanism_types = _der_tlv(0xA0, mechanism_list)
    mechanism_token = _der_tlv(0xA2, _der_tlv(0x04, ntlm_negotiate))
    neg_token_init = _der_tlv(0x30, mechanism_types + mechanism_token)
    negotiation_token = _der_tlv(0xA0, neg_token_init)
    return _der_tlv(0x60, SPNEGO_OID_DER + negotiation_token)


def _build_credssp_ts_request(nego_token: bytes) -> bytes:
    request = _CredSSPTSRequest()
    request["version"] = CREDSSP_TSREQUEST_VERSION

    nego_data = _CredSSPNegoData()
    nego_data["negoToken"] = nego_token
    nego_tokens = request.getComponentByName("negoTokens").clone()
    nego_tokens.setComponentByPosition(0, nego_data)
    request.setComponentByName("negoTokens", nego_tokens)
    return der_encoder.encode(request)


def _extract_credssp_nego_token(data: bytes) -> bytes | None:
    request, rest = der_decoder.decode(data, asn1Spec=_CredSSPTSRequest())
    if rest:
        raise RDPProtocolError("CredSSP response contains trailing ASN.1 data")

    nego_tokens = request.getComponentByName("negoTokens")
    if not nego_tokens.hasValue() or len(nego_tokens) == 0:
        return None

    nego_token = nego_tokens[0].getComponentByName("negoToken")
    if not nego_token.hasValue():
        return None
    return bytes(nego_token)


def _slice_ntlm_challenge(data: bytes, offset: int) -> bytes | None:
    message = data[offset:]
    if len(message) < 48:
        return None
    if message[:8] != NTLMSSP_SIGNATURE:
        return None
    message_type = struct.unpack("<I", message[8:12])[0]
    if message_type != NTLM_CHALLENGE_MESSAGE_TYPE:
        return None

    flags = struct.unpack("<I", message[20:24])[0]
    security_buffer_offsets = [12]
    if flags & NTLMSSP_NEGOTIATE_TARGET_INFO:
        security_buffer_offsets.append(40)

    end = 48
    for field_offset in security_buffer_offsets:
        field_length = struct.unpack("<H", message[field_offset : field_offset + 2])[0]
        data_offset = struct.unpack("<I", message[field_offset + 4 : field_offset + 8])[0]
        if field_length:
            end = max(end, data_offset + field_length)

    if flags & NTLMSSP_NEGOTIATE_VERSION:
        end = max(end, 56)

    if end > len(message):
        raise RDPProtocolError("CredSSP NTLM challenge is truncated")
    return message[:end]


def _find_ntlm_challenge(data: bytes) -> bytes | None:
    marker = NTLMSSP_SIGNATURE + struct.pack("<I", NTLM_CHALLENGE_MESSAGE_TYPE)
    offset = data.find(marker)
    if offset < 0:
        return None
    return _slice_ntlm_challenge(data, offset)


def _extract_ntlm_challenge(nego_token: bytes) -> bytes:
    challenge = _find_ntlm_challenge(nego_token)
    if challenge is not None:
        return challenge
    raise RDPProtocolError("CredSSP response did not contain an NTLM challenge")


def _ntlm_security_buffer(
    message: bytes,
    field_offset: int,
    payload_floor: int,
    field_name: str,
) -> bytes:
    if field_offset + 8 > len(message):
        raise RDPProtocolError(f"NTLM {field_name} security buffer is truncated")
    field_length, _maximum_length, data_offset = struct.unpack(
        "<HHI", message[field_offset : field_offset + 8]
    )
    if field_length == 0:
        return b""
    if data_offset < payload_floor:
        raise RDPProtocolError(
            f"NTLM {field_name} points inside the challenge header"
        )
    end = data_offset + field_length
    if end > len(message):
        raise RDPProtocolError(f"NTLM {field_name} data is truncated")
    return message[data_offset:end]


def _decode_ntlm_text(value: bytes, unicode_enabled: bool, field_name: str) -> str:
    if not value:
        return ""
    if unicode_enabled:
        if len(value) % 2:
            raise RDPProtocolError(f"NTLM {field_name} has invalid UTF-16 length")
        encoding = "utf-16-le"
    else:
        encoding = "latin-1"
    try:
        return value.decode(encoding)
    except UnicodeDecodeError as exc:
        raise RDPProtocolError(
            f"NTLM {field_name} contains invalid {encoding} data"
        ) from exc


def _decode_ntlm_version(message: bytes, flags: int) -> str | None:
    if not flags & NTLMSSP_NEGOTIATE_VERSION:
        return None
    if len(message) < 56:
        raise RDPProtocolError("NTLM challenge version field is truncated")
    major, minor, build, _reserved, _revision = struct.unpack(
        "<BBH3sB", message[48:56]
    )
    if major == 0 and minor == 0 and build == 0:
        return None
    return f"{major}.{minor}.{build}"


def _decode_ntlm_timestamp(value: bytes) -> str:
    if len(value) != 8:
        raise RDPProtocolError("NTLM timestamp AV pair must contain 8 bytes")
    ticks = int.from_bytes(value, "little")
    try:
        timestamp = NTLM_FILETIME_EPOCH + dt.timedelta(microseconds=ticks // 10)
    except OverflowError as exc:
        raise RDPProtocolError("NTLM timestamp is outside the supported range") from exc
    return timestamp.isoformat()


def _decode_ntlm_target_info(target_info: bytes) -> dict[int, str]:
    decoded: dict[int, str] = {}
    offset = 0
    found_eol = False
    name_pair_ids = {
        NTLM_AV_NB_COMPUTER_NAME,
        NTLM_AV_NB_DOMAIN_NAME,
        NTLM_AV_DNS_COMPUTER_NAME,
        NTLM_AV_DNS_DOMAIN_NAME,
        NTLM_AV_DNS_TREE_NAME,
    }

    while offset < len(target_info):
        if offset + 4 > len(target_info):
            raise RDPProtocolError("NTLM target information AV pair is truncated")
        av_id, av_length = struct.unpack("<HH", target_info[offset : offset + 4])
        offset += 4
        if offset + av_length > len(target_info):
            raise RDPProtocolError("NTLM target information value is truncated")
        value = target_info[offset : offset + av_length]
        offset += av_length

        if av_id == NTLM_AV_EOL:
            if av_length != 0:
                raise RDPProtocolError("NTLM target information terminator is invalid")
            if offset != len(target_info):
                raise RDPProtocolError(
                    "NTLM target information contains data after its terminator"
                )
            found_eol = True
            break
        if av_id in name_pair_ids:
            decoded[av_id] = _decode_ntlm_text(
                value, True, "target information name"
            )
        elif av_id == NTLM_AV_TIMESTAMP:
            decoded[av_id] = _decode_ntlm_timestamp(value)

    if target_info and not found_eol:
        raise RDPProtocolError("NTLM target information has no terminator")
    return decoded


def _decode_ntlm_challenge(message: bytes) -> RDPNTLMInfo:
    if len(message) < 48:
        raise RDPProtocolError("NTLM challenge is truncated")
    if message[:8] != NTLMSSP_SIGNATURE:
        raise RDPProtocolError("NTLM challenge has an invalid signature")
    if struct.unpack("<I", message[8:12])[0] != NTLM_CHALLENGE_MESSAGE_TYPE:
        raise RDPProtocolError("NTLM message is not a challenge")

    flags = struct.unpack("<I", message[20:24])[0]
    unicode_enabled = bool(flags & NTLMSSP_NEGOTIATE_UNICODE)
    payload_floor = 56 if flags & NTLMSSP_NEGOTIATE_VERSION else 48
    target_name_data = _ntlm_security_buffer(
        message, 12, payload_floor, "target name"
    )
    target_info_data = (
        _ntlm_security_buffer(message, 40, payload_floor, "target information")
        if flags & NTLMSSP_NEGOTIATE_TARGET_INFO
        else b""
    )
    target_info = _decode_ntlm_target_info(target_info_data)

    return RDPNTLMInfo(
        target_name=_decode_ntlm_text(
            target_name_data, unicode_enabled, "target name"
        )
        or None,
        netbios_domain=target_info.get(NTLM_AV_NB_DOMAIN_NAME),
        netbios_computer=target_info.get(NTLM_AV_NB_COMPUTER_NAME),
        dns_domain=target_info.get(NTLM_AV_DNS_DOMAIN_NAME),
        dns_computer=target_info.get(NTLM_AV_DNS_COMPUTER_NAME),
        dns_tree=target_info.get(NTLM_AV_DNS_TREE_NAME),
        os_version=_decode_ntlm_version(message, flags),
        server_time=target_info.get(NTLM_AV_TIMESTAMP),
    )


def _calculate_clock_skew_seconds(
    server_time: str | None,
    request_started: dt.datetime,
    response_received: dt.datetime,
) -> float | None:
    if server_time is None:
        return None
    try:
        parsed_server_time = dt.datetime.fromisoformat(server_time)
    except ValueError:
        return None
    if parsed_server_time.tzinfo is None:
        parsed_server_time = parsed_server_time.replace(tzinfo=dt.timezone.utc)
    midpoint = request_started + (response_received - request_started) / 2
    return round((parsed_server_time - midpoint).total_seconds(), 3)


def _ntlm_info_has_values(info: RDPNTLMInfo) -> bool:
    return any(
        (
            info.target_name,
            info.netbios_domain,
            info.netbios_computer,
            info.dns_domain,
            info.dns_computer,
            info.dns_tree,
            info.os_version,
            info.server_time,
            info.clock_skew_seconds,
        )
    )


def _format_cipher(cipher: tuple | None) -> str | None:
    if not cipher:
        return None
    if len(cipher) >= 3:
        return f"{cipher[0]} ({cipher[2]} bits)"
    return str(cipher[0])


def _tls_version_members() -> list[tuple[str, ssl.TLSVersion]]:
    versions: list[tuple[str, ssl.TLSVersion]] = []
    for attr, label in (
        ("TLSv1", "TLSv1.0"),
        ("TLSv1_1", "TLSv1.1"),
        ("TLSv1_2", "TLSv1.2"),
        ("TLSv1_3", "TLSv1.3"),
    ):
        if hasattr(ssl.TLSVersion, attr):
            versions.append((label, getattr(ssl.TLSVersion, attr)))
    return versions


def _create_tls_context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if version is not None:
        context.minimum_version = version
        context.maximum_version = version
    elif hasattr(ssl.TLSVersion, "MINIMUM_SUPPORTED"):
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

    try:
        context.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return context


def _available_weak_tls_cipher_names() -> tuple[str, ...]:
    context = _create_tls_context(
        getattr(ssl.TLSVersion, "TLSv1_2", None),
    )
    weak_names: set[str] = set()
    for cipher in context.get_ciphers():
        name = str(cipher.get("name", ""))
        protocol = str(cipher.get("protocol", ""))
        description = str(cipher.get("description", ""))
        upper_name = name.upper()
        upper_description = description.upper()

        if not name or protocol == "TLSv1.3":
            continue
        if any(
            marker in upper_description
            for marker in ("AU=PSK", "KX=PSK", "PSK", "KX=SRP", "AU=SRP")
        ):
            continue

        strength_bits = cipher.get("strength_bits")
        weak = isinstance(strength_bits, int) and strength_bits < 128
        weak = weak or "AU=NONE" in upper_description
        weak = weak or "MAC=SHA1" in upper_description
        weak = weak or any(
            token in upper_name
            for token in (
                "RC4",
                "RC2",
                "3DES",
                "DES",
                "NULL",
                "EXPORT",
                "MD5",
                "IDEA",
                "SEED",
                "ADH",
                "AECDH",
            )
        )
        if weak:
            weak_names.add(name)

    return tuple(sorted(weak_names))


def _cipher_name(formatted_cipher: str | None) -> str | None:
    if not formatted_cipher:
        return None
    return formatted_cipher.split(" (", 1)[0]


def _cipher_scan_error_is_transport_failure(error: str) -> bool:
    normalized = error.lower()
    return any(
        marker in normalized
        for marker in (
            "timed out",
            "connection refused",
            "network is unreachable",
            "no route to host",
            "temporary failure",
        )
    )


def _ber_encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("BER length cannot be negative")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    if len(encoded) > 4:
        raise ValueError("BER value is too large")
    return bytes((0x80 | len(encoded),)) + encoded


def _ber_wrap(tag_bytes: bytes, value: bytes) -> bytes:
    return tag_bytes + _ber_encode_length(len(value)) + value


def _per_encode_length(length: int) -> bytes:
    if length < 0 or length >= 0x4000:
        raise ValueError("PER length is outside the supported range")
    if length < 0x80:
        return bytes((length,))
    return bytes((0x80 | ((length >> 8) & 0x3F), length & 0xFF))


def _per_decode_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise RDPProtocolError("truncated PER length")
    first = data[offset]
    if not first & 0x80:
        return first, offset + 1
    if offset + 1 >= len(data):
        raise RDPProtocolError("truncated two-byte PER length")
    return ((first & 0x3F) << 8) | data[offset + 1], offset + 2


def _build_client_core_data(
    server_selected_protocol: int = PROTOCOL_RDP,
) -> bytes:
    client_name = "PTSRVTESTER".encode("utf-16-le")[:30]
    client_name += b"\x00" * (32 - len(client_name))
    payload = struct.pack(
        "<IHHHHII",
        0x00080004,
        800,
        600,
        0xCA01,
        0xAA03,
        0x00000409,
        0,
    )
    payload += client_name
    payload += struct.pack("<III", 4, 0, 12)
    payload += b"\x00" * 64
    payload += struct.pack(
        "<HHIHHH64sBBI",
        0xCA01,
        1,
        0,
        24,
        0x0007,
        0x0001,
        b"\x00" * 64,
        0,
        0,
        server_selected_protocol,
    )
    return struct.pack("<HH", 0xC001, len(payload) + 4) + payload


def _build_client_security_data(encryption_methods: int) -> bytes:
    return struct.pack("<HHII", 0xC002, 12, encryption_methods, 0)


def _build_client_network_data(channel_names: tuple[str, ...]) -> bytes:
    channel_data = bytearray()
    for channel_name in channel_names:
        encoded_name = channel_name.encode("ascii")
        if not encoded_name or len(encoded_name) > 7:
            raise ValueError(f"invalid static virtual channel name: {channel_name!r}")
        channel_data.extend(encoded_name.ljust(8, b"\x00"))
        channel_data.extend(struct.pack("<I", DEFAULT_CHANNEL_OPTIONS))

    payload = struct.pack("<I", len(channel_names)) + bytes(channel_data)
    return struct.pack("<HH", CS_NET, len(payload) + 4) + payload


def _build_client_message_channel_data() -> bytes:
    return struct.pack("<HHI", CS_MCS_MSGCHANNEL, 8, 0)


def _build_client_multitransport_data(flags: int) -> bytes:
    return struct.pack("<HHI", CS_MULTITRANSPORT, 8, flags)


def _build_mcs_connect_initial(
    encryption_methods: int,
    channel_names: tuple[str, ...] = (),
    multitransport_flags: int | None = None,
    server_selected_protocol: int = PROTOCOL_RDP,
) -> bytes:
    client_blocks = _build_client_core_data(
        server_selected_protocol
    ) + _build_client_security_data(encryption_methods)
    if channel_names:
        client_blocks += _build_client_network_data(channel_names)
    if multitransport_flags is not None:
        client_blocks += _build_client_message_channel_data()
        client_blocks += _build_client_multitransport_data(multitransport_flags)
    conference_request = (
        b"\x00\x08\x00\x10\x00\x01\xc0\x00Duca"
        + _per_encode_length(len(client_blocks))
        + client_blocks
    )
    gcc_data = (
        b"\x00\x05\x00\x14\x7c\x00\x01"
        + _per_encode_length(len(conference_request))
        + conference_request
    )

    target_parameters = bytes.fromhex(
        "30190201220201020201000201010201000201010202ffff020102"
    )
    minimum_parameters = bytes.fromhex(
        "301902010102010102010102010102010002010102020420020102"
    )
    maximum_parameters = bytes.fromhex(
        "301c0202ffff0202fc170202ffff0201010201000201010202ffff020102"
    )
    mcs_content = (
        b"\x04\x01\x01"
        b"\x04\x01\x01"
        b"\x01\x01\xff"
        + target_parameters
        + minimum_parameters
        + maximum_parameters
        + _ber_wrap(b"\x04", gcc_data)
    )
    mcs = _ber_wrap(b"\x7f\x65", mcs_content)
    x224_data = b"\x02\xf0\x80" + mcs
    if len(x224_data) + 4 > MAX_MCS_MESSAGE_SIZE:
        raise ValueError("MCS Connect Initial is too large")
    return struct.pack(">BBH", 3, 0, len(x224_data) + 4) + x224_data


def _read_ber_tlv(data: bytes, offset: int) -> tuple[bytes, bytes, int]:
    if offset >= len(data):
        raise RDPProtocolError("truncated BER tag")
    tag_start = offset
    first = data[offset]
    offset += 1
    if first & 0x1F == 0x1F:
        for _ in range(4):
            if offset >= len(data):
                raise RDPProtocolError("truncated BER high-tag-number")
            tag_byte = data[offset]
            offset += 1
            if not tag_byte & 0x80:
                break
        else:
            raise RDPProtocolError("BER tag is too long")
    tag_bytes = data[tag_start:offset]

    if offset >= len(data):
        raise RDPProtocolError("truncated BER length")
    first_length = data[offset]
    offset += 1
    if first_length & 0x80:
        length_size = first_length & 0x7F
        if length_size == 0 or length_size > 4 or offset + length_size > len(data):
            raise RDPProtocolError("invalid BER length")
        length = int.from_bytes(data[offset : offset + length_size], "big")
        offset += length_size
    else:
        length = first_length

    end = offset + length
    if length > MAX_MCS_MESSAGE_SIZE or end > len(data):
        raise RDPProtocolError("BER value exceeds response bounds")
    return tag_bytes, data[offset:end], end


def _parse_server_user_data_blocks(packet: bytes) -> dict[int, bytes]:
    if len(packet) < 8 or packet[0] != 3:
        raise RDPProtocolError("invalid MCS Connect Response TPKT")
    tpkt_length = struct.unpack(">H", packet[2:4])[0]
    if tpkt_length != len(packet) or tpkt_length > MAX_MCS_MESSAGE_SIZE:
        raise RDPProtocolError("invalid MCS Connect Response length")
    if packet[4:7] != b"\x02\xf0\x80":
        raise RDPProtocolError("invalid X.224 Data TPDU in MCS response")

    tag_bytes, mcs_value, end = _read_ber_tlv(packet, 7)
    if tag_bytes != b"\x7f\x66" or end != len(packet):
        raise RDPProtocolError("response is not an MCS Connect Response")

    offset = 0
    tag_bytes, result, offset = _read_ber_tlv(mcs_value, offset)
    if tag_bytes != b"\x0a" or result != b"\x00":
        raise RDPProtocolError("MCS Connect Response was not successful")
    tag_bytes, _called_connect_id, offset = _read_ber_tlv(mcs_value, offset)
    if tag_bytes != b"\x02":
        raise RDPProtocolError("MCS Connect Response has no calledConnectId")
    tag_bytes, _domain_parameters, offset = _read_ber_tlv(mcs_value, offset)
    if tag_bytes != b"\x30":
        raise RDPProtocolError("MCS Connect Response has no domainParameters")
    tag_bytes, gcc_data, offset = _read_ber_tlv(mcs_value, offset)
    if tag_bytes != b"\x04" or offset != len(mcs_value):
        raise RDPProtocolError("MCS Connect Response has invalid GCC userData")

    marker_offset = gcc_data.find(b"McDn")
    if marker_offset < 0:
        raise RDPProtocolError("GCC response does not contain the server H.221 key")
    blocks_length, blocks_offset = _per_decode_length(gcc_data, marker_offset + 4)
    blocks_end = blocks_offset + blocks_length
    if blocks_end > len(gcc_data):
        raise RDPProtocolError("truncated GCC server data blocks")
    blocks = gcc_data[blocks_offset:blocks_end]

    parsed_blocks: dict[int, bytes] = {}
    offset = 0
    while offset < len(blocks):
        if offset + 4 > len(blocks):
            raise RDPProtocolError("truncated server data block header")
        block_type, block_length = struct.unpack("<HH", blocks[offset : offset + 4])
        if block_length < 4 or offset + block_length > len(blocks):
            raise RDPProtocolError("invalid server data block length")
        block = blocks[offset : offset + block_length]
        if block_type in parsed_blocks:
            raise RDPProtocolError(
                f"duplicate server data block type 0x{block_type:04x}"
            )
        parsed_blocks[block_type] = block
        offset += block_length

    return parsed_blocks


def _parse_server_core_data(packet: bytes) -> ServerCoreData:
    block = _parse_server_user_data_blocks(packet).get(SC_CORE)
    if block is None:
        raise RDPProtocolError("MCS response has no Server Core Data block")
    if len(block) not in (8, 12, 16):
        raise RDPProtocolError("invalid Server Core Data block length")

    version = struct.unpack("<I", block[4:8])[0]
    client_requested_protocols = (
        struct.unpack("<I", block[8:12])[0] if len(block) >= 12 else None
    )
    early_capability_flags = (
        struct.unpack("<I", block[12:16])[0] if len(block) >= 16 else None
    )
    return ServerCoreData(
        version=version,
        client_requested_protocols=client_requested_protocols,
        early_capability_flags=early_capability_flags,
    )


def _parse_server_network_data(
    packet: bytes,
    requested_channels: tuple[str, ...],
) -> dict[str, int]:
    block = _parse_server_user_data_blocks(packet).get(SC_NET)
    if block is None:
        if requested_channels:
            raise RDPProtocolError("MCS response has no Server Network Data block")
        return {}
    if len(block) < 8:
        raise RDPProtocolError("truncated Server Network Data block")

    channel_count = struct.unpack("<H", block[6:8])[0]
    expected_length = 8 + channel_count * 2 + (2 if channel_count % 2 else 0)
    if len(block) != expected_length:
        raise RDPProtocolError("invalid Server Network Data block length")
    if channel_count != len(requested_channels):
        raise RDPProtocolError(
            "server channel count does not match requested channel count"
        )

    channel_ids = struct.unpack(
        f"<{channel_count}H",
        block[8 : 8 + channel_count * 2],
    ) if channel_count else ()
    return dict(zip(requested_channels, channel_ids, strict=True))


def _parse_server_multitransport_data(packet: bytes) -> int | None:
    block = _parse_server_user_data_blocks(packet).get(SC_MULTITRANSPORT)
    if block is None:
        return None
    if len(block) != 8:
        raise RDPProtocolError("invalid Server Multitransport Data block length")
    return struct.unpack("<I", block[4:8])[0]


def _parse_server_security_data(packet: bytes) -> LegacyServerSecurityData:
    parsed_blocks = _parse_server_user_data_blocks(packet)
    security_block = parsed_blocks.get(SC_SECURITY)
    if security_block is None:
        raise RDPProtocolError("MCS response has no Server Security Data block")
    if len(security_block) < 12:
        raise RDPProtocolError("truncated Server Security Data block")

    encryption_method, encryption_level = struct.unpack(
        "<II", security_block[4:12]
    )
    core_block = parsed_blocks.get(SC_CORE)
    server_rdp_version = (
        struct.unpack("<I", core_block[4:8])[0]
        if core_block is not None and len(core_block) >= 8
        else None
    )

    return LegacyServerSecurityData(
        encryption_method=encryption_method,
        encryption_level=encryption_level,
        server_rdp_version=server_rdp_version,
    )


def _parse_negotiation_reply_details(packet: bytes) -> NegotiationReply:
    if len(packet) < 7:
        raise RDPProtocolError("RDP negotiation response is too short")
    if packet[0] != 3:
        raise RDPProtocolError(f"invalid TPKT version {packet[0]}")

    tpkt_length = struct.unpack(">H", packet[2:4])[0]
    if tpkt_length != len(packet):
        raise RDPProtocolError(
            f"TPKT length mismatch: header={tpkt_length}, received={len(packet)}"
        )

    x224_li = packet[4]
    if len(packet) < 5 + x224_li:
        raise RDPProtocolError("truncated X.224 response")

    tpdu_type = packet[5] & 0xF0
    if tpdu_type == X224_TPDU_DISCONNECT_REQUEST:
        raise RDPProtocolError("server returned X.224 disconnect request")
    if tpdu_type != X224_TPDU_CONNECTION_CONFIRM:
        raise RDPProtocolError(f"unexpected X.224 TPDU type 0x{packet[5]:02x}")

    # The negotiation structure normally starts after the 7-byte X.224 CC header,
    # but scanning the X.224 variable part makes the parser tolerant of optional data.
    for offset in range(11, max(11, len(packet) - 7)):
        msg_type = packet[offset]
        if msg_type not in (TYPE_RDP_NEG_RSP, TYPE_RDP_NEG_FAILURE):
            continue

        msg_length = struct.unpack("<H", packet[offset + 2 : offset + 4])[0]
        if msg_length < 8 or offset + msg_length > len(packet):
            continue

        value = struct.unpack("<I", packet[offset + 4 : offset + 8])[0]
        if msg_type == TYPE_RDP_NEG_RSP:
            return NegotiationReply(
                selected_protocol=value,
                response_flags=packet[offset + 1],
            )
        return NegotiationReply(failure_code=value)

    return NegotiationReply(
        selected_protocol=PROTOCOL_RDP,
        response_flags=0,
        note="X.224 connection confirmed without negotiation data",
    )


def _parse_negotiation_reply(packet: bytes) -> tuple[int | None, int | None, str | None]:
    reply = _parse_negotiation_reply_details(packet)
    return reply.selected_protocol, reply.failure_code, reply.note


class RDP(BaseModule):
    @staticmethod
    def module_args() -> RDPArgs:
        return RDPArgs()

    def __init__(self, args: BaseArgs, ptjsonlib: PtJsonLib):
        if not isinstance(args, RDPArgs):
            raise argparse.ArgumentError(
                None, f'module "{args.module}" received wrong arguments namespace'
            )
        if args.target.port == 0:
            args.target.port = 3389
        if args.timeout <= 0:
            raise argparse.ArgumentError(None, "--timeout must be a positive integer")

        self.args = args
        self.args.insecure_auth = bool(getattr(args, "insecure_auth", False))
        self.ptjsonlib = ptjsonlib
        self.use_json = getattr(args, "json", False)
        self._active_brute_progress: CredentialProgress | None = None
        self.results = RDPResults()
        self.timeout_seconds = args.timeout / 1000.0
        self.connect_host = getattr(args, "_rdp_resolved_ip", args.target.ip)
        self._security_probes: list[NegotiationProbe] | None = None
        self._service_preflight_probe: NegotiationProbe | None = None
        self._credssp_only_probe: NegotiationProbe | None = None
        self._targeted_security_probes: dict[str, NegotiationProbe] = {}
        self._basic_settings_result: BasicSettingsResult | None = None
        self._ntlm_info_preflight_result: NTLMInfoResult | None = None
        self._auth_tls_validation_result: AuthTLSValidationResult | None = None
        self._authenticated_session_result: AuthenticatedSessionResult | None = None
        self._active_output_context = None
        self._suppressed_module_heading: str | None = None

    def run(self) -> None:
        if self.args.tests is not None:
            selected_tests = self.args.tests
            if isinstance(selected_tests, str):
                selected_tests = [
                    code.strip().upper()
                    for code in selected_tests.split(",")
                    if code.strip()
                ]
        else:
            selected_tests = [
                test
                for test in RDP_TEST_ORDER
                if test in IMPLEMENTED_TESTS
                and test != "AUTH"
                and test not in RDP_EXPLICIT_ONLY_TESTS
            ]
            if self.args.login is not None and self.args.password is not None:
                selected_tests.append("AUTH")
        requested_tests = []
        seen_tests = set()
        for test in selected_tests:
            canonical = RDP_TEST_ALIASES.get(test, test)
            if canonical in seen_tests:
                continue
            requested_tests.append(canonical)
            seen_tests.add(canonical)

        # Connection pressure always runs last so no later probe can compound
        # a service impact that persists after load and recovery checks.
        if "RATELIMIT" in requested_tests:
            requested_tests = [
                test for test in requested_tests if test != "RATELIMIT"
            ] + ["RATELIMIT"]

        for test in requested_tests:
            self.run_test(test)

    def run_test(self, test: str) -> None:
        """Execute one discovered RDP test while retaining this scan's shared caches."""
        canonical = RDP_TEST_ALIASES.get(str(test).upper(), str(test).upper())
        self.ptdebug(f"Starting {canonical} test")
        if canonical == "IDENTIFY":
            self.results.negotiation_checks[canonical] = self._run_identify_test()
        elif canonical == "NLA":
            self.results.nla = self._run_nla_test()
        elif canonical == "RDPSEC":
            self.results.rdp_security = self._run_rdp_security_test()
        elif canonical == "CREDSSP":
            self.results.credssp = self._run_credssp_test()
        elif canonical == "EARLY":
            self.results.negotiation_checks[canonical] = self._run_early_test()
        elif canonical == "RDPENC":
            self.results.rdp_encryption = self._run_rdp_encryption_test()
        elif canonical in _TARGETED_SECURITY_PROTOCOLS:
            self.results.targeted_security_probes[canonical] = self._get_targeted_security_probe(canonical)
        elif canonical == "CAPABIL":
            self.results.capabilities = self._run_capability_test()
        elif canonical == "VERSION":
            self.results.version = self._get_version_result()
        elif canonical == "OSDETECT":
            self.results.os_detection = self._get_version_result()
        elif canonical == "NTLMINFO":
            self.results.ntlm_info = self._get_ntlm_info_preflight()
        elif canonical == "SSL":
            self.results.ssl = self._run_ssl_test()
        elif canonical == "AUTH":
            self.results.auth = self._run_auth_test()
        elif canonical == "AUTHMETHODS":
            self.results.auth_methods = self._run_auth_methods_test()
        elif canonical == "USERENUM":
            self.results.user_enumeration = self._run_user_enumeration_test()
        elif canonical == "BRUTE":
            self.results.brute_protection = self._run_brute_protection_test()
        elif canonical == "RATELIMIT":
            self.results.connection_limit = self._run_rate_limit_test()
        elif canonical not in self.results.not_implemented:
            self.results.not_implemented.append(canonical)
        self.ptdebug(f"Finished {canonical} test")

    def run_module(self, test: str, ctx) -> None:
        """Execute one adapter and retain unexpected failures for JSON output.

        ``BaseMain`` deliberately catches module exceptions so the remaining
        modules can continue.  Its generic error line is suppressed in JSON
        mode, however, so RDP catches here as well and records a structured
        failure instead of producing a successful-looking partial report.
        """
        canonical = RDP_TEST_ALIASES.get(str(test).upper(), str(test).upper())
        previous_context = self._active_output_context
        self._active_output_context = ctx
        try:
            self.run_test(canonical)
            self.emit_test_output(canonical, ctx)
        except Exception as exc:
            # A wordlist candidate may appear inside a backend exception.
            # Do not propagate that text into either guessing report.
            redacted = (
                f"{type(exc).__name__} during credential guessing"
                if canonical == "BRUTE"
                else _sanitize_auth_error(
                    exc,
                    getattr(self.args, "password", None),
                    getattr(self.args, "login", None),
                )
            )
            detail = f"{type(exc).__name__}: {redacted}"
            self.results.module_errors[canonical] = detail
            ctx.out(f"Error in module {canonical}: {redacted}", "ERROR")
        finally:
            self._active_output_context = previous_context

    def emit_test_output(self, test: str, ctx) -> None:
        canonical = RDP_TEST_ALIASES.get(str(test).upper(), str(test).upper())
        outputters = {
            "NLA": ("Network Level Authentication (NLA) test", self.results.nla, self._output_nla_text),
            "RDPSEC": ("RDP Security test", self.results.rdp_security, self._output_rdp_security_text),
            "CREDSSP": ("CredSSP test", self.results.credssp, self._output_credssp_text),
            "RDPENC": ("RDP security and encryption enumeration", self.results.rdp_encryption, self._output_rdp_encryption_text),
            "CAPABIL": ("RDP capabilities", self.results.capabilities, self._output_capabilities_text),
            "VERSION": ("RDP protocol version", self.results.version, self._output_version_text),
            "OSDETECT": ("OS detection", self.results.os_detection, self._output_os_detection_text),
            "SSL": ("TLS / SSL configuration test", self.results.ssl, self._output_ssl_text),
            "NTLMINFO": ("RDP NTLM information", self.results.ntlm_info, self._output_ntlminfo_text),
            "AUTH": ("RDP authentication test", self.results.auth, self._output_auth_text),
            "AUTHMETHODS": ("RDP authentication methods", self.results.auth_methods, self._output_auth_methods_text),
            "USERENUM": ("RDP user enumeration", self.results.user_enumeration, self._output_user_enumeration_text),
            "BRUTE": ("RDP password-guessing protections", self.results.brute_protection, self._output_brute_protection_text),
            "RATELIMIT": ("RDP connection rate limiting", self.results.connection_limit, self._output_rate_limit_text),
        }
        for code, (heading, _, _) in _TARGETED_SECURITY_PROTOCOLS.items():
            outputters[code] = (
                heading,
                self.results.targeted_security_probes.get(code),
                self._output_targeted_security_protocol_text,
            )
        for code, heading in _NEGOTIATION_CHECK_HEADINGS.items():
            outputters[code] = (
                heading,
                self.results.negotiation_checks.get(code),
                self._output_negotiation_check_text,
            )
        entry = outputters.get(canonical)
        if entry is None or entry[1] is None:
            return
        heading, result, outputter = entry
        previous_context = self._active_output_context
        previous_heading = self._suppressed_module_heading
        self._active_output_context = ctx
        self._suppressed_module_heading = heading
        try:
            outputter(result)
        finally:
            self._active_output_context = previous_context
            self._suppressed_module_heading = previous_heading

    def ptprint(
        self,
        string: str,
        out: Out = Out.TEXT,
        title: bool = False,
        end: str = "\n",
        json: bool = False,
    ):
        if json:
            if self.use_json and self._active_output_context is None:
                # Logging the final JSON response would recursively embed it.
                ptprinthelper.ptprint(string, "TEXT", True, flush=True, end=end)
            return
        if (
            getattr(self, "_suppressed_module_heading", None) is not None
            and out == Out.INFO
            and not title
            and string == self._suppressed_module_heading
        ):
            self._suppressed_module_heading = None
            return
        category = Out.TITLE.value if title else out.value
        self._report_context().out(
            string,
            category,
            colortext=bool(title or out == Out.INFO),
        )

    def ptdebug(
        self,
        string: str,
        out: Out = Out.TEXT,
        title: bool = False,
        end: str = "\n",
        *,
        indent_override: int | None = None,
    ) -> None:
        if (
            not getattr(getattr(self, "args", None), "debug", False)
        ):
            return
        if getattr(self, "_active_brute_progress", None) is not None:
            self._active_brute_progress.finish()
        indent = 4 if indent_override is None else indent_override
        self._report_context().debug(string, indent=indent)

    def _report_context(self):
        if self._active_output_context is not None:
            return self._active_output_context
        return ModuleContext(
            args=self.args,
            ptjsonlib=self.ptjsonlib,
            target=(self.connect_host, self.args.target.port),
        )

    def _get_auth_tls_validation_result(self) -> AuthTLSValidationResult:
        if self._auth_tls_validation_result is not None:
            self.ptdebug("Authentication TLS preflight: using cached certificate check")
            return self._auth_tls_validation_result

        self.ptdebug("Authentication TLS preflight: checking the server certificate")
        _probe, _tls_version, _cipher, cert_der, error = self._tls_handshake(
            PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
            verify_certificate=not self.args.insecure_auth,
        )
        fingerprint = _certificate_sha256(cert_der)
        if error is not None or fingerprint is None:
            detail = str(error or "RDP server did not provide a TLS certificate")
            outcome = (
                error.outcome
                if isinstance(error, TLSHandshakeError)
                else AuthOutcome.TLS_ERROR
            )
            if outcome is AuthOutcome.TLS_ERROR and not self.args.insecure_auth:
                detail = (
                    f"RDP TLS certificate validation failed: {detail}. "
                    "Use --insecure-auth only for an explicitly trusted test target"
                )
            elif outcome in {AuthOutcome.TIMEOUT, AuthOutcome.TRANSPORT_ERROR}:
                detail = f"RDP TLS handshake failed: {detail}"
            self._auth_tls_validation_result = AuthTLSValidationResult(
                status="error",
                error=detail,
                failure_outcome=outcome,
            )
            return self._auth_tls_validation_result

        self._auth_tls_validation_result = AuthTLSValidationResult(
            status="insecure" if self.args.insecure_auth else "verified",
            certificate_sha256=fingerprint,
        )
        return self._auth_tls_validation_result

    def _get_authenticated_session_result(self) -> AuthenticatedSessionResult:
        if self._authenticated_session_result is not None:
            self.ptdebug("Authenticated session: using cached session result")
            return self._authenticated_session_result

        if self.args.login is None or self.args.password is None:
            self._authenticated_session_result = AuthenticatedSessionResult(
                status="missing_credentials",
                error="both --user and --password are required",
            )
            return self._authenticated_session_result

        tls_validation = self._get_auth_tls_validation_result()
        if (
            tls_validation.status == "error"
            or tls_validation.certificate_sha256 is None
        ):
            outcome = tls_validation.failure_outcome or AuthOutcome.TLS_ERROR
            self._authenticated_session_result = AuthenticatedSessionResult(
                status=outcome.value,
                communication_error=outcome in {
                    AuthOutcome.TIMEOUT, AuthOutcome.TRANSPORT_ERROR,
                },
                error=tls_validation.error,
            )
            return self._authenticated_session_result

        selected_tests = getattr(self.args, "_rdp_selected_tests", None)
        if selected_tests is None:
            raw_tests = self.args.tests
            if isinstance(raw_tests, str):
                selected_tests = {
                    RDP_TEST_ALIASES.get(code.strip().upper(), code.strip().upper())
                    for code in raw_tests.split(",")
                    if code.strip()
                }
            elif raw_tests is not None:
                selected_tests = {
                    RDP_TEST_ALIASES.get(str(code).upper(), str(code).upper())
                    for code in raw_tests
                }

        self.ptdebug("Authenticated session: starting CredSSP authentication and session setup")
        self._authenticated_session_result = _run_aardwolf_authenticated_session(
            self.args.target.ip,
            self.args.target.port,
            self.args.login,
            self.args.password,
            self.timeout_seconds,
            tls_validation.certificate_sha256,
            tls_validation.status,
            selected_tests is None or "CAPABIL" in selected_tests,
        )
        return self._authenticated_session_result

    def _run_auth_test(self) -> RDPAuthResult:
        if self.args.login is None or self.args.password is None:
            return RDPAuthResult(
                status="missing_credentials",
                error="both --user and --password are required",
            )

        credssp_probe = next(
            (
                probe
                for probe in self._get_security_probes()
                if probe.name == "CredSSP/NLA only"
            ),
            None,
        )
        if credssp_probe is None:
            return RDPAuthResult(
                status="error",
                error="CredSSP negotiation probe was not executed",
            )
        if credssp_probe.selected_protocol not in (
            PROTOCOL_HYBRID,
            PROTOCOL_HYBRID_EX,
        ):
            if credssp_probe.error:
                return RDPAuthResult(
                    status="error",
                    error=credssp_probe.error,
                    communication_error=True,
                )
            reason = (
                FAILURE_CODES.get(
                    credssp_probe.failure_code,
                    f"failure code {credssp_probe.failure_code}",
                )
                if credssp_probe.failure_code is not None
                else f"server selected {protocol_name(credssp_probe.selected_protocol)}"
            )
            return RDPAuthResult(
                status="not_supported",
                selected_protocol=credssp_probe.selected_protocol,
                error=f"CredSSP/NLA authentication is not available ({reason})",
            )

        session = self._get_authenticated_session_result()
        if (
            session.status == "authenticated"
            and session.selected_protocol
            not in (PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX)
        ):
            return RDPAuthResult(
                status="error",
                selected_protocol=session.selected_protocol,
                session_established=session.session_established,
                error="server established a session without selecting CredSSP",
            )

        return RDPAuthResult(
            status=session.status,
            selected_protocol=session.selected_protocol,
            session_established=session.session_established,
            tls_verification=session.tls_verification,
            certificate_sha256=session.certificate_sha256,
            error=session.error,
            communication_error=session.communication_error,
        )

    def _run_fresh_auth_attempt(
        self,
        login: str,
        password: str,
        *,
        mechanism: AuthMechanism = AuthMechanism.NTLM,
        credential_source: CredentialSource = CredentialSource.PROVIDED,
    ) -> FreshAuthAttemptResult:
        """Run one non-cached password attempt after a shared TLS preflight."""

        started = time.perf_counter()
        tls_validation = self._get_auth_tls_validation_result()
        if (
            tls_validation.status == "error"
            or tls_validation.certificate_sha256 is None
        ):
            return FreshAuthAttemptResult(
                mechanism=mechanism,
                credential_kind=CredentialKind.PASSWORD,
                credential_source=credential_source,
                outcome=tls_validation.failure_outcome or AuthOutcome.TLS_ERROR,
                phase=AuthPhase.TLS,
                duration_ms=max(0.0, (time.perf_counter() - started) * 1000.0),
                error=tls_validation.error,
            )

        request = AuthAttemptRequest(
            host=self.connect_host,
            port=self.args.target.port,
            login=login,
            password=password,
            mechanism=mechanism,
            expected_certificate_sha256=tls_validation.certificate_sha256,
            server_hostname=self.args.target.ip,
            tls_verification=TLSVerification(tls_validation.status),
            timeout_seconds=self.timeout_seconds,
            credential_source=credential_source,
            realm=getattr(self.args, "realm", None),
            kdc_ip=getattr(self.args, "kdc", None),
            spn_hostname=getattr(self.args, "spn_host", None),
        )
        self.ptdebug(f"Authentication attempt: starting {mechanism.value.upper()} exchange")
        return run_auth_attempt(request)

    @staticmethod
    def _generated_password_credentials(
        mechanism: AuthMechanism,
        realm: str | None,
    ) -> tuple[str, str]:
        username = f"ptsrv-random-{secrets.token_hex(12)}"
        if mechanism is AuthMechanism.KERBEROS and realm:
            login = f"{username}@{realm}"
        elif mechanism is AuthMechanism.NTLM and realm:
            login = f"{realm}\\{username}"
        else:
            login = username
        return login, f"!ptsrv-random-{secrets.token_hex(32)}!"

    def _requested_auth_methods(self) -> tuple[AuthMechanism, ...]:
        raw = getattr(self.args, "auth_methods", None)
        if raw is None:
            values = ["ntlm", "kerberos"]
        elif isinstance(raw, str):
            values = [
                value.strip().lower()
                for token in raw.split(",")
                for value in token.split()
                if value.strip()
            ]
        else:
            values = [
                str(value).strip().lower()
                for value in raw
                if str(value).strip()
            ]

        methods: list[AuthMechanism] = []
        for value in values:
            method = AuthMechanism(value)
            if method not in methods:
                methods.append(method)
        return tuple(methods)

    def _get_ntlm_info_preflight(self) -> NTLMInfoResult:
        """Cache an internal NTLM challenge without publishing a finding."""

        if self.results.ntlm_info is not None:
            self.ptdebug("NTLM information: using cached test result")
            return self.results.ntlm_info
        if self._ntlm_info_preflight_result is None:
            self.ptdebug("NTLM information: requesting a pre-authentication challenge")
            self._ntlm_info_preflight_result = self._run_ntlminfo_test()
        else:
            self.ptdebug("NTLM information: using cached pre-authentication challenge")
        return self._ntlm_info_preflight_result

    @staticmethod
    def _auth_attempt_status_reason(
        attempt: FreshAuthAttemptResult,
    ) -> str | None:
        status = attempt.server_error_name or attempt.server_error_hex
        if status is None:
            return attempt.error
        if attempt.server_error_from_credssp:
            return f"CredSSP server returned {status}"
        return f"unverified status parsed from backend error: {status}"

    def _run_auth_methods_test(self) -> RDPAuthMethodsResult:
        try:
            requested = self._requested_auth_methods()
        except ValueError as exc:
            return RDPAuthMethodsResult(status="error", note=str(exc))
        if not requested:
            return RDPAuthMethodsResult(
                status="error",
                note="no NTLM or Kerberos authentication method was selected",
            )

        provided_credentials = (
            self.args.login is not None and self.args.password is not None
        )
        incomplete_credentials = (
            (self.args.login is None) != (self.args.password is None)
        )
        realm = getattr(self.args, "realm", None)
        observations: list[AuthMethodObservation] = []

        for mechanism in requested:
            if mechanism is AuthMechanism.KERBEROS:
                missing = [
                    option
                    for option, value in (
                        ("--realm", realm),
                        ("--kdc", getattr(self.args, "kdc", None)),
                        ("--spn-host", getattr(self.args, "spn_host", None)),
                    )
                    if not value
                ]
                if missing:
                    observations.append(
                        AuthMethodObservation(
                            mechanism=mechanism.value,
                            credential_source="not_used",
                            status="prerequisite_error",
                            reason="Kerberos requires " + ", ".join(missing),
                        )
                    )
                    continue
                if not provided_credentials:
                    observations.append(
                        AuthMethodObservation(
                            mechanism=mechanism.value,
                            credential_source="not_used",
                            status="prerequisite_error",
                            reason=(
                                "valid --user and --password are required; random "
                                "credentials would fail at the KDC before testing RDP"
                            ),
                        )
                    )
                    continue

            if provided_credentials:
                login = self.args.login or ""
                password = self.args.password or ""
                source = CredentialSource.PROVIDED
            else:
                login, password = self._generated_password_credentials(
                    mechanism,
                    realm,
                )
                source = CredentialSource.GENERATED

            attempt = self._run_fresh_auth_attempt(
                login,
                password,
                mechanism=mechanism,
                credential_source=source,
            )
            if mechanism is AuthMechanism.NTLM:
                ntlm_preflight = self._get_ntlm_info_preflight()
                ntlm_negotiable = ntlm_preflight.status in {"ok", "empty"}
            else:
                ntlm_negotiable = False

            if attempt.outcome is AuthOutcome.AUTHENTICATED:
                status = "authenticated"
                if attempt.session_established:
                    reason = (
                        "password authentication and full RDP session setup succeeded"
                    )
                elif attempt.credssp_authenticated:
                    reason = (
                        "password authentication succeeded through CredSSP; later "
                        "RDP session setup did not complete"
                    )
                else:
                    reason = "password authentication succeeded"
            elif attempt.outcome is AuthOutcome.BLOCKED:
                if attempt.server_error_from_credssp and (
                    attempt.server_error_name or attempt.server_error_hex
                ):
                    status = "blocked"
                    reason = self._auth_attempt_status_reason(attempt)
                else:
                    status = "indeterminate"
                    reason = (
                        "the authentication attempt indicated blocking, but the "
                        "reported status was not decoded directly from a CredSSP "
                        "server response"
                    )
            elif attempt.outcome in {
                AuthOutcome.TIMEOUT, AuthOutcome.TRANSPORT_ERROR,
                AuthOutcome.TLS_ERROR,
            }:
                status = attempt.outcome.value
                reason = self._auth_attempt_status_reason(attempt)
                if ntlm_negotiable:
                    reason = (
                        "the server returned an NTLM Type 2 challenge; "
                        f"the fresh credential attempt could not complete: {reason}"
                    )
            elif ntlm_negotiable:
                if attempt.outcome is AuthOutcome.REJECTED:
                    status = "negotiable"
                    if (
                        attempt.server_error_code is not None
                        and not attempt.server_error_from_credssp
                    ):
                        reason = (
                            "NTLM negotiation was confirmed independently by a Type "
                            "2 challenge; the fresh attempt returned an unverified "
                            "rejection status parsed from a backend error"
                        )
                    else:
                        reason = (
                            "NTLM was negotiated; the supplied credentials were "
                            "rejected"
                            if source is CredentialSource.PROVIDED
                            else (
                                "NTLM was negotiated; generated credentials were "
                                "intentionally rejected"
                            )
                        )
                else:
                    status = "advertised"
                    if (
                        attempt.outcome is AuthOutcome.PREREQUISITE_ERROR
                        and attempt.error
                    ):
                        reason = (
                            "the server returned an NTLM Type 2 challenge; the fresh "
                            f"credential attempt could not run: {attempt.error}"
                        )
                    else:
                        reason = (
                            "the server returned an NTLM Type 2 challenge, but the "
                            "fresh credential attempt ended as "
                            f"{attempt.outcome.value} during {attempt.phase.value}"
                        )
            elif attempt.outcome is AuthOutcome.NOT_SUPPORTED:
                status = "not_supported"
                reason = attempt.error
            elif (
                mechanism is AuthMechanism.KERBEROS
                and attempt.phase
                not in {AuthPhase.KDC, AuthPhase.VALIDATION, AuthPhase.DEPENDENCY}
                and attempt.server_response_observed
                and attempt.outcome is AuthOutcome.REJECTED
                and (
                    attempt.server_error_code is None
                    or attempt.server_error_from_credssp
                )
            ):
                status = "negotiable"
                reason = "Kerberos reached RDP CredSSP but authentication was rejected"
            elif (
                attempt.server_error_code is not None
                and not attempt.server_error_from_credssp
                and attempt.outcome
                in {AuthOutcome.REJECTED, AuthOutcome.PREREQUISITE_ERROR}
            ):
                status = "indeterminate"
                reason = self._auth_attempt_status_reason(attempt)
            else:
                status = attempt.outcome.value
                reason = self._auth_attempt_status_reason(attempt)

            observations.append(
                AuthMethodObservation(
                    mechanism=mechanism.value,
                    credential_source=source.value,
                    status=status,
                    attempt=attempt,
                    reason=reason,
                )
            )

        partial_statuses = {
            "error",
            "indeterminate",
            "prerequisite_error",
            "timeout",
            "tls_error",
            "transport_error",
        }
        status = (
            "partial"
            if any(
                item.status in partial_statuses
                or (
                    item.attempt is not None
                    and item.attempt.outcome
                    in {
                        AuthOutcome.ERROR,
                        AuthOutcome.INDETERMINATE,
                        AuthOutcome.PREREQUISITE_ERROR,
                        AuthOutcome.TIMEOUT,
                        AuthOutcome.TLS_ERROR,
                        AuthOutcome.TRANSPORT_ERROR,
                    }
                )
                for item in observations
            )
            else "complete"
        )
        note = None
        if incomplete_credentials:
            note = (
                "only one credential option was supplied; generated credentials "
                "were used for NTLM and the incomplete value was not used"
                if AuthMechanism.NTLM in requested
                else (
                    "only one credential option was supplied; incomplete credentials "
                    "were not used"
                )
            )
        return RDPAuthMethodsResult(
            status=status,
            methods=tuple(observations),
            note=note,
        )

    def _run_user_enumeration_test(self) -> UserEnumerationResult:
        if self.args.login is None:
            return UserEnumerationResult(
                status="blocked",
                reason="USERENUM requires a known valid --user",
            )
        if getattr(self.args, "allow_auth_failures", False) is not True:
            return UserEnumerationResult(
                status="blocked",
                reason="USERENUM requires --allow-auth-failures",
            )

        tls_validation = self._get_auth_tls_validation_result()
        if tls_validation.status == "error":
            return UserEnumerationResult(
                status="blocked",
                reason=f"credentials were not used: {tls_validation.error}",
            )

        ntlm_preflight = self._get_ntlm_info_preflight()
        if ntlm_preflight.status not in {"ok", "empty"}:
            status = (
                "not_applicable"
                if ntlm_preflight.status == "not_supported"
                else "inconclusive"
            )
            return UserEnumerationResult(
                status=status,
                reason="an NTLM challenge was not available for RDP CredSSP",
            )

        try:
            candidates = (
                load_user_wordlist(self.args.users, self.args.login)
                if getattr(self.args, "users", None)
                else ()
            )
            config = UserEnumerationConfig(
                valid_login=self.args.login,
                candidates=candidates,
                allow_auth_failures=True,
                inter_attempt_delay_ms=getattr(self.args, "guess_delay_ms", 100),
            )
        except (OSError, TypeError, UnicodeError, ValueError) as exc:
            return UserEnumerationResult(
                status="error",
                reason=f"invalid USERENUM input: {exc}",
            )

        def fresh(
            login: str,
            password: str,
            *,
            source: CredentialSource = CredentialSource.GENERATED,
        ) -> FreshAuthAttemptResult:
            return self._run_fresh_auth_attempt(
                login,
                password,
                mechanism=AuthMechanism.NTLM,
                credential_source=source,
            )

        identity_note = "known login was supplied by the operator but not authenticated"
        if self.args.password is not None:
            valid_baseline = fresh(
                self.args.login,
                self.args.password,
                source=CredentialSource.PROVIDED,
            )
            if valid_baseline.outcome is not AuthOutcome.AUTHENTICATED:
                return UserEnumerationResult(
                    status="blocked",
                    reason=(
                        "the supplied known-login baseline did not authenticate; "
                        "no intentional failed login was sent"
                    ),
                    candidate_count_requested=len(candidates),
                )
            identity_note = "known login was verified with supplied credentials"

        result = run_user_enumeration(config, fresh)
        reason = f"{identity_note}; {result.reason}" if result.reason else identity_note
        return replace(result, reason=reason)

    def _run_credential_guessing_test(
        self,
        *,
        progress_callback: Callable[[int, int, str, str], None] | None = None,
        completion_callback: Callable[[int, int, str, str], None] | None = None,
    ) -> RDPCredentialGuessResult:
        try:
            direct_users = getattr(self.args, "brute_users", ()) or ()
            if isinstance(direct_users, str):
                direct_users = (direct_users,)
            if not isinstance(direct_users, (tuple, list)):
                raise TypeError("invalid direct usernames")
            if not direct_users and getattr(self.args, "login", None) is not None:
                direct_users = (self.args.login,)
            namespace_login = direct_users[0] if direct_users else "ptsrv-brute-baseline"

            users: list[str] = []
            seen_users: set[str] = set()
            file_users = (
                load_user_wordlist(self.args.users, namespace_login)
                if getattr(self.args, "users", None)
                else ()
            )
            for candidate in (*direct_users, *file_users):
                normalized = normalize_candidate_login(candidate, namespace_login)
                key = normalized.casefold()
                if key not in seen_users:
                    seen_users.add(key)
                    users.append(normalized)

            passwords: list[str] = []
            seen_passwords: set[str] = set()
            direct_password = getattr(self.args, "password", None)
            file_passwords = (
                load_password_wordlist(self.args.passwords)
                if getattr(self.args, "passwords", None)
                else ()
            )
            for candidate in (
                (direct_password,) if direct_password is not None else ()
            ) + file_passwords:
                if not isinstance(candidate, str):
                    raise TypeError("invalid password candidate")
                if "\x00" in candidate or len(candidate) > 4096:
                    raise ValueError("invalid password candidate")
                if candidate not in seen_passwords:
                    seen_passwords.add(candidate)
                    passwords.append(candidate)

            limit = getattr(self.args, "guess_attempts", 10)
            delay_ms = getattr(self.args, "guess_delay_ms", 100)
            if isinstance(limit, bool) or not isinstance(limit, int):
                raise TypeError("invalid attempt limit")
            if not 2 <= limit <= MAX_BRUTE_ATTEMPTS:
                raise ValueError("attempt limit must be between 2 and 100")
            if isinstance(delay_ms, bool) or not isinstance(delay_ms, int):
                raise TypeError("invalid delay")
            if not 0 <= delay_ms <= 60_000:
                raise ValueError("delay must be between 0 and 60000 milliseconds")
        except (OSError, TypeError, UnicodeError, ValueError):
            # Decode and filesystem exceptions can contain a wordlist candidate.
            return RDPCredentialGuessResult(
                status="error",
                reason="invalid BRUTE input; check wordlists, encoding and limits",
            )

        if not users or not passwords:
            missing = "username" if not users else "password"
            return RDPCredentialGuessResult(
                status="blocked",
                reason=f"BRUTE requires at least one {missing} candidate",
            )

        base = RDPCredentialGuessResult(
            status="inconclusive",
            user_count=len(users),
            password_count=len(passwords),
            pair_count=len(users) * len(passwords),
            attempt_limit=limit,
        )
        tls_validation = self._get_auth_tls_validation_result()
        if tls_validation.status == "error":
            return replace(
                base,
                status="blocked",
                reason="RDP TLS validation failed; no credentials were sent",
            )
        ntlm_preflight = self._get_ntlm_info_preflight()
        if ntlm_preflight.status not in {"ok", "empty"}:
            return replace(
                base,
                status=(
                    "not_applicable"
                    if ntlm_preflight.status == "not_supported"
                    else "inconclusive"
                ),
                reason="an NTLM challenge was not available for RDP CredSSP",
            )

        performed = 0
        progress_total = min(base.pair_count, limit)
        with self._brute_progress_session(progress_total):
            # Password-first ordering distributes each password across the users.
            for password_index, password in enumerate(passwords, 1):
                for user_index, user in enumerate(users, 1):
                    if performed == limit:
                        return replace(
                            base,
                            status="partial",
                            reason="attempt limit reached before all candidate pairs",
                            attempts_performed=performed,
                            stopped_early=True,
                        )
                    if performed and delay_ms:
                        time.sleep(delay_ms / 1000.0)
                    if progress_callback is not None:
                        progress_callback(performed + 1, progress_total, user, password)
                    performed += 1
                    try:
                        attempt = self._run_fresh_auth_attempt(
                            user,
                            password,
                            mechanism=AuthMechanism.NTLM,
                            credential_source=CredentialSource.PROVIDED,
                        )
                    except Exception as exc:
                        return replace(
                            base,
                            status="error",
                            reason=f"authentication probe raised {type(exc).__name__}",
                            attempts_performed=performed,
                            stopped_early=True,
                        )
                    finally:
                        if completion_callback is not None:
                            completion_callback(performed, progress_total, user, password)

                    if not isinstance(attempt, FreshAuthAttemptResult):
                        return replace(
                            base,
                            status="error",
                            reason="authentication probe returned an invalid result",
                            attempts_performed=performed,
                            stopped_early=True,
                        )
                    code = attempt.server_error_code
                    if (
                        attempt.server_error_from_credssp
                        and isinstance(code, int)
                        and code & 0xFFFFFFFF == 0xC0000234
                    ):
                        return replace(
                            base,
                            status="account_locked",
                            reason="server reported account lockout; attempts stopped",
                            attempts_performed=performed,
                            server_block_observed=True,
                            stopped_early=performed < base.pair_count,
                        )
                    if (
                        attempt.server_error_from_credssp
                        and isinstance(code, int)
                        and code & 0xFFFFFFFF == 0xC0000418
                    ):
                        return replace(
                            base,
                            status="not_applicable",
                            reason="the server disables NTLM authentication",
                            attempts_performed=performed,
                            stopped_early=performed < base.pair_count,
                        )
                    if attempt.outcome is AuthOutcome.AUTHENTICATED:
                        return replace(
                            base,
                            status="authenticated",
                            reason="CredSSP accepted one candidate pair",
                            attempts_performed=performed,
                            matched_user_index=user_index,
                            matched_password_index=password_index,
                            matched_username=user,
                            matched_password=password,
                            stopped_early=performed < base.pair_count,
                        )
                    if attempt.outcome is AuthOutcome.REJECTED:
                        continue
                    if attempt.outcome is AuthOutcome.BLOCKED:
                        status = "blocked"
                        reason = "server blocked authentication; attempts stopped"
                    elif attempt.outcome is AuthOutcome.NOT_SUPPORTED:
                        status = "not_applicable"
                        reason = "server did not support NTLM CredSSP authentication"
                    else:
                        status = "inconclusive"
                        reason = (
                            "authentication probe did not complete reliably; "
                            "attempts stopped"
                        )
                    return replace(
                        base,
                        status=status,
                        reason=reason,
                        attempts_performed=performed,
                        server_block_observed=(
                            status == "blocked"
                            and attempt.server_error_from_credssp
                            and isinstance(code, int)
                            and code & 0xFFFFFFFF == 0xC0000234
                        ),
                        stopped_early=performed < base.pair_count,
                    )

            return replace(
                base,
                status="not_found",
                reason="no candidate pair was accepted in the tested sample",
                attempts_performed=performed,
            )

    @contextmanager
    def _brute_progress_session(self, total: int):
        progress = CredentialProgress("BRUTE", total, enabled=not self.use_json)
        self._active_brute_progress = progress
        try:
            yield
        finally:
            self._active_brute_progress = None
            progress.finish()

    def _emit_brute_progress(
        self, index: int, total: int, login: str, password: str
    ) -> None:
        """Show the active pair before it counts as completed work."""
        if self._active_brute_progress is not None:
            self._active_brute_progress.update(
                index - 1, username=login, password=password,
                status="testing",
            )

    def _complete_brute_progress(
        self, index: int, total: int, login: str, password: str
    ) -> None:
        if self._active_brute_progress is not None:
            self._active_brute_progress.update(
                index, username=login, password=password,
                status="completed",
            )

    def _run_brute_protection_candidates(self) -> RDPBruteProtectionResult:
        guess = self._run_credential_guessing_test(
            progress_callback=self._emit_brute_progress,
            completion_callback=self._complete_brute_progress,
        )
        recovery: NegotiationProbe | None = None
        if guess.server_block_observed:
            status = "protection_observed"
            reason = "CredSSP reported account lockout"
        elif guess.status in {"not_found", "partial"}:
            if guess.attempts_performed < MIN_BRUTE_PROTECTION_ATTEMPTS:
                status = "insufficient_samples"
                reason = (
                    "fewer than six credential pairs were tested; source-wide "
                    "blocking cannot be evaluated"
                )
            else:
                recovery = self._negotiate(
                    "Post-authentication-pressure recovery",
                    PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
                )
                if recovery.selected_protocol is None:
                    status = "inconclusive"
                    reason = (
                        "RDP negotiation did not recover after credential attempts; "
                        "blocking cannot be distinguished from service impact"
                    )
                else:
                    status = "not_observed"
                    reason = (
                        "no blocking was observed in the configured sample of "
                        f"{guess.attempts_performed} supplied credential pairs"
                    )
        elif guess.status == "authenticated":
            status = "inconclusive"
            reason = "a valid credential pair was found; guessing stopped early"
        elif guess.status == "not_applicable":
            status = "not_applicable"
            reason = guess.reason
        elif guess.status == "error":
            status = "error"
            reason = guess.reason
        elif guess.status == "blocked" and guess.attempts_performed == 0:
            status = "blocked"
            reason = guess.reason
        else:
            status = "inconclusive"
            reason = guess.reason

        analysis = BruteProtectionResult(
            status=status,
            reason=reason,
            attempts_performed=guess.attempts_performed,
            early_stopped=guess.stopped_early,
        )
        return RDPBruteProtectionResult(
            analysis=analysis,
            service_recovery_probe=recovery,
            credential_guessing=guess,
        )

    def _run_brute_protection_test(self) -> RDPBruteProtectionResult:
        lockout_enabled = getattr(self.args, "lockout_test", False) is True
        namespace_login = self.args.login or "ptsrv-brute-baseline"

        supplied_candidates = any(
            getattr(self.args, name, None) is not None
            for name in ("brute_users", "login", "users", "password", "passwords")
        )
        if supplied_candidates and not lockout_enabled:
            return self._run_brute_protection_candidates()
        if lockout_enabled and (
            self.args.login is None or self.args.password is None
        ):
            analysis = BruteProtectionResult(
                status="blocked",
                reason=(
                    "--lockout-test requires valid --user and --password for a "
                    "disposable test account"
                ),
            )
            return RDPBruteProtectionResult(analysis=analysis)

        tls_validation = self._get_auth_tls_validation_result()
        if tls_validation.status == "error":
            analysis = BruteProtectionResult(
                status="blocked",
                reason=f"credentials were not used: {tls_validation.error}",
            )
            return RDPBruteProtectionResult(analysis=analysis)

        ntlm_preflight = self._get_ntlm_info_preflight()
        if ntlm_preflight.status not in {"ok", "empty"}:
            status = (
                "not_applicable"
                if ntlm_preflight.status == "not_supported"
                else "inconclusive"
            )
            analysis = BruteProtectionResult(
                status=status,
                reason="an NTLM challenge was not available for RDP CredSSP",
            )
            return RDPBruteProtectionResult(analysis=analysis)

        try:
            attempts = getattr(self.args, "guess_attempts", 10)
            if isinstance(attempts, bool) or not isinstance(attempts, int):
                raise TypeError("--guess-attempts must be an integer")
            comparison_window = min(3, attempts // 2)
            lockout_config = AccountLockoutConfig(
                enabled=lockout_enabled,
                valid_login=self.args.login,
                valid_password=self.args.password,
                bad_attempts=getattr(self.args, "lockout_attempts", 3),
            )
            config = BruteProtectionConfig(
                namespace_login=namespace_login,
                attempts=attempts,
                comparison_window=comparison_window,
                allow_auth_failures=True,
                inter_attempt_delay_ms=getattr(self.args, "guess_delay_ms", 100),
                account_lockout=lockout_config,
            )
        except (TypeError, ValueError) as exc:
            analysis = BruteProtectionResult(
                status="error",
                reason=f"invalid BRUTE configuration: {exc}",
            )
            return RDPBruteProtectionResult(analysis=analysis)

        progress_index = 0
        progress_total = (
            attempts + 3 + getattr(self.args, "lockout_attempts", 3)
            if lockout_enabled
            else attempts
        )

        def fresh(login: str, password: str) -> FreshAuthAttemptResult:
            nonlocal progress_index
            progress_index += 1
            self._emit_brute_progress(
                progress_index, progress_total, login, password
            )
            source = (
                CredentialSource.PROVIDED
                if login == self.args.login and password == self.args.password
                else CredentialSource.GENERATED
            )
            try:
                return self._run_fresh_auth_attempt(
                    login,
                    password,
                    mechanism=AuthMechanism.NTLM,
                    credential_source=source,
                )
            finally:
                self._complete_brute_progress(
                    progress_index, progress_total, login, password
                )

        with self._brute_progress_session(progress_total):
            valid_baseline: FreshAuthAttemptResult | None = None
            valid_final: FreshAuthAttemptResult | None = None
            if self.args.login is not None and self.args.password is not None:
                valid_baseline = fresh(self.args.login, self.args.password)
                if valid_baseline.outcome is not AuthOutcome.AUTHENTICATED:
                    analysis = BruteProtectionResult(
                        status="blocked",
                        reason=(
                            "the supplied valid-credential baseline did not authenticate; "
                            "no failed-login pressure was sent"
                        ),
                    )
                    return RDPBruteProtectionResult(
                        analysis=analysis,
                        config=config,
                        valid_baseline=valid_baseline,
                    )

            analysis = run_brute_protection(config, fresh)
            if analysis.status == "blocked":
                return RDPBruteProtectionResult(
                    analysis=analysis,
                    config=config,
                    valid_baseline=valid_baseline,
                )
            recovery = self._negotiate(
                "Post-authentication-pressure recovery",
                PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
            )

            if (
                not lockout_enabled
                and self.args.login is not None
                and self.args.password is not None
            ):
                valid_final = fresh(self.args.login, self.args.password)

            inconclusive_reasons: list[str] = []
            if recovery.selected_protocol is None:
                inconclusive_reasons.append(
                    "RDP negotiation did not recover after the authentication series; "
                    "blocking cannot be distinguished from service/network impact"
                )
            if (
                valid_final is not None
                and valid_final.outcome is not AuthOutcome.AUTHENTICATED
            ):
                inconclusive_reasons.append(
                    "the final valid-credential probe no longer authenticated; possible "
                    "source-IP, account-policy, or service impact"
                )
            if inconclusive_reasons and analysis.status not in {"blocked", "error"}:
                analysis = replace(
                    analysis,
                    status="inconclusive",
                    reason="; ".join(inconclusive_reasons),
                )
            return RDPBruteProtectionResult(
                analysis=analysis,
                config=config,
                service_recovery_probe=recovery,
                valid_baseline=valid_baseline,
                valid_final=valid_final,
            )

    @staticmethod
    def _rate_error_result(exc: Exception, duration_ms: float) -> RateProbeResult:
        if isinstance(exc, (TimeoutError, socket.timeout)):
            outcome = RateProbeOutcome.TIMEOUT
        elif isinstance(exc, ConnectionRefusedError):
            outcome = RateProbeOutcome.REFUSED
        elif isinstance(exc, ConnectionResetError):
            outcome = RateProbeOutcome.RESET
        elif isinstance(exc, RDPProtocolError):
            outcome = RateProbeOutcome.PROTOCOL_ERROR
        else:
            outcome = RateProbeOutcome.TRANSPORT_ERROR
        return RateProbeResult(
            outcome=outcome,
            duration_ms=duration_ms,
            error=str(exc),
        )

    def _rate_probe(self, _request: RateProbeRequest) -> RateProbeResult:
        started = time.perf_counter()
        deadline = time.monotonic() + self.timeout_seconds
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection(
                (self.connect_host, self.args.target.port),
                timeout=_deadline_timeout(deadline),
            )
            sock.settimeout(_deadline_timeout(deadline))
            requested = PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX
            sock.sendall(_build_negotiation_request(requested))
            reply = _parse_negotiation_reply_details(_read_tpkt(sock, deadline=deadline))
            duration_ms = max(0.0, (time.perf_counter() - started) * 1000.0)
            if reply.selected_protocol is not None:
                return RateProbeResult(
                    RateProbeOutcome.ACCEPTED,
                    duration_ms=duration_ms,
                    selected_protocol=reply.selected_protocol,
                )
            reason = FAILURE_CODES.get(
                reply.failure_code,
                f"RDP negotiation failure {reply.failure_code}",
            )
            return RateProbeResult(
                RateProbeOutcome.REJECTED,
                duration_ms=duration_ms,
                error=reason,
            )
        except (OSError, RDPProtocolError) as exc:
            return self._rate_error_result(
                exc,
                max(0.0, (time.perf_counter() - started) * 1000.0),
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _rate_open_held(self, _request: RateProbeRequest) -> OpenConnectionResult:
        started = time.perf_counter()
        deadline = time.monotonic() + self.timeout_seconds
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection(
                (self.connect_host, self.args.target.port),
                timeout=_deadline_timeout(deadline),
            )
            sock.settimeout(_deadline_timeout(deadline))
            requested = PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX
            sock.sendall(_build_negotiation_request(requested))
            reply = _parse_negotiation_reply_details(_read_tpkt(sock, deadline=deadline))
            duration_ms = max(0.0, (time.perf_counter() - started) * 1000.0)
            if reply.selected_protocol is not None:
                handle = SocketConnectionHandle(sock)
                result = OpenConnectionResult(
                    RateProbeResult(
                        RateProbeOutcome.ACCEPTED,
                        duration_ms=duration_ms,
                        selected_protocol=reply.selected_protocol,
                    ),
                    connection=handle,
                )
                sock = None
                return result
            reason = FAILURE_CODES.get(
                reply.failure_code,
                f"RDP negotiation failure {reply.failure_code}",
            )
            return OpenConnectionResult(
                RateProbeResult(
                    RateProbeOutcome.REJECTED,
                    duration_ms=duration_ms,
                    error=reason,
                )
            )
        except (OSError, RDPProtocolError) as exc:
            return OpenConnectionResult(
                self._rate_error_result(
                    exc,
                    max(0.0, (time.perf_counter() - started) * 1000.0),
                )
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _run_rate_limit_test(self) -> RDPConnectionLimitResult:
        if getattr(self.args, "allow_load_test", False) is not True:
            return RDPConnectionLimitResult(
                status="blocked",
                error="RATELIMIT requires --allow-load-test",
            )
        try:
            count = getattr(self.args, "rate_count", 30)
            concurrency = getattr(self.args, "rate_concurrency", 10)
            hold_seconds = getattr(self.args, "rate_hold_seconds", 3.0)
            cooldown_seconds = getattr(self.args, "rate_cooldown_seconds", 2.0)
            if isinstance(count, bool) or not isinstance(count, int):
                raise TypeError("--rate-count must be an integer")
            if not 5 <= count <= 200:
                raise ValueError("--rate-count must be between 5 and 200")
            if isinstance(concurrency, bool) or not isinstance(concurrency, int):
                raise TypeError("--rate-concurrency must be an integer")
            for option, value in (
                ("--rate-hold-seconds", hold_seconds),
                ("--rate-cooldown-seconds", cooldown_seconds),
            ):
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise TypeError(f"{option} must be a number")
            config = RateLimitConfig(
                completed_connections=count,
                held_connections=count,
                concurrency=concurrency,
                hold_seconds=float(hold_seconds),
                cooldown_seconds=float(cooldown_seconds),
                failure_threshold=2,
                min_attempts_before_stop=5,
                min_timing_samples=3,
            )
            mode = getattr(self.args, "rate_mode", "both")
            if not isinstance(mode, str):
                raise TypeError("--rate-mode must be text")
            mode = mode.lower()
            if mode not in {"completed", "held", "both"}:
                raise ValueError("--rate-mode must be completed, held, or both")
        except (TypeError, ValueError) as exc:
            return RDPConnectionLimitResult(
                status="error",
                error=f"invalid RATELIMIT configuration: {exc}",
            )

        runner = RateLimitRunner(
            self._rate_probe,
            self._rate_open_held,
            config=config,
        )
        stopped_after_completed = False
        self.ptdebug(f"Connection pressure: starting {mode} scenario(s)")
        if mode == "completed":
            scenarios = (runner.run_completed(),)
        elif mode == "held":
            scenarios = (runner.run_held(),)
        else:
            report = runner.run_both()
            stopped_after_completed = report.stopped_after_completed
            scenarios = (
                (report.completed, report.held)
                if report.held is not None
                else (report.completed,)
            )

        verdicts = [scenario.verdict.value for scenario in scenarios]
        if "impact_persisted" in verdicts:
            status = "possible_ip_block_or_service_impact"
        elif "error" in verdicts:
            status = "error"
        elif all(verdict == "not_observed" for verdict in verdicts):
            status = "not_observed"
        elif all(verdict == verdicts[0] for verdict in verdicts):
            status = verdicts[0]
        elif any(
            verdict in {"limiting_observed", "slowdown_observed"}
            for verdict in verdicts
        ):
            status = "behavior_observed"
        else:
            status = "partial"
        return RDPConnectionLimitResult(
            status=status,
            scenarios=scenarios,
            mode=mode,
            config=config,
            stopped_after_completed=stopped_after_completed,
        )

    def preflight_service(self) -> NegotiationProbe:
        """Require a valid X.224 response within one overall timeout budget."""
        if self._service_preflight_probe is None:
            self.ptdebug("Service preflight: checking the RDP negotiation response")
            self._service_preflight_probe = self._negotiate(
                "Full negotiation",
                PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
                deadline=time.monotonic() + self.timeout_seconds,
            )
        else:
            self.ptdebug("Service preflight: using cached RDP negotiation")
        return self._service_preflight_probe

    def _run_identify_test(self) -> NegotiationCheckResult:
        probe = self.preflight_service()
        if probe.failed_by_server or (probe.successful and probe.note is None):
            return NegotiationCheckResult("identified", probe)
        return NegotiationCheckResult("inconclusive", probe)

    def _get_credssp_only_probe(self) -> NegotiationProbe:
        if self._credssp_only_probe is None:
            self._credssp_only_probe = self._negotiate(
                "CredSSP/NLA only", PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX
            )
        return self._credssp_only_probe

    def _run_early_test(self) -> NegotiationCheckResult:
        probe = self.preflight_service()
        if probe.selected_protocol != PROTOCOL_HYBRID_EX:
            probe = self._get_credssp_only_probe()
        status = "accepted" if probe.selected_protocol == PROTOCOL_HYBRID_EX else "inconclusive"
        return NegotiationCheckResult(status, probe)

    def _get_security_probes(self) -> list[NegotiationProbe]:
        if self._security_probes is not None:
            self.ptdebug("Security negotiation: using cached protocol probes")
            return self._security_probes
        self.ptdebug("Security negotiation: probing supported RDP security protocols")
        if self._service_preflight_probe is not None:
            self.ptdebug("Security negotiation: reusing the service preflight response")
        self._security_probes = [
            self._service_preflight_probe or self._negotiate(
                "Full negotiation",
                PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
            ),
            self._get_credssp_only_probe(),
            self._negotiate("TLS without NLA", PROTOCOL_SSL),
            self._negotiate("Standard RDP Security", PROTOCOL_RDP),
        ]
        return self._security_probes

    def _run_nla_test(self) -> NLAResult:
        probes = self._get_security_probes()

        if not any(p.successful or p.failed_by_server for p in probes):
            err = probes[0].error or "RDP negotiation failed"
            return NLAResult("error", probes, err)

        nla_supported = any(
            p.selected_protocol in (PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX) for p in probes
        )
        non_nla_probes = [
            p
            for p in probes
            if p.name in ("TLS without NLA", "Standard RDP Security")
        ]
        non_nla_allowed = any(
            p.selected_protocol in (PROTOCOL_RDP, PROTOCOL_SSL)
            for p in probes
        )
        non_nla_rejected_by_server = (
            len(non_nla_probes) == 2
            and all(p.failed_by_server for p in non_nla_probes)
        )

        if not nla_supported:
            status = (
                "not_supported"
                if self._nla_not_supported_probes(probes)
                else "allowed_not_required"
                if non_nla_allowed
                else "inconclusive"
            )
        elif non_nla_allowed:
            status = "allowed_not_required"
        elif non_nla_rejected_by_server:
            status = "required"
        else:
            status = "inconclusive"

        return NLAResult(status, probes)

    def _run_rdp_security_test(self) -> RDPSecurityResult:
        probe = next(
            p for p in self._get_security_probes() if p.name == "Standard RDP Security"
        )
        if probe.selected_protocol == PROTOCOL_RDP:
            status = "allowed"
        elif probe.failed_by_server:
            status = "not_allowed"
        elif probe.error:
            status = "error"
        else:
            status = "inconclusive"
        return RDPSecurityResult(status, probe)

    def _run_credssp_test(self) -> CredSSPResult:
        probes = self._get_security_probes()
        selected = [p.selected_protocol for p in probes if p.selected_protocol is not None]
        supported = any(p in (PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX) for p in selected)
        hybrid_ex_supported = PROTOCOL_HYBRID_EX in selected
        credssp_only = next(p for p in probes if p.name == "CredSSP/NLA only")

        if supported:
            status = "supported"
        elif credssp_only.failed_by_server:
            status = "not_supported"
        elif credssp_only.error:
            status = "error"
        else:
            status = "inconclusive"

        return CredSSPResult(status, hybrid_ex_supported, probes)

    def _get_targeted_security_probe(self, code: str) -> NegotiationProbe:
        if code not in self._targeted_security_probes:
            _, name, protocol = _TARGETED_SECURITY_PROTOCOLS[code]
            self._targeted_security_probes[code] = self._negotiate(name, protocol)
        return self._targeted_security_probes[code]

    def _run_rdp_encryption_test(self) -> RDPEncryptionResult:
        protocol_probes = [
            self._negotiate("Standard RDP Security", PROTOCOL_RDP),
            self._negotiate("TLS without NLA", PROTOCOL_SSL),
            self._negotiate("CredSSP", PROTOCOL_HYBRID),
            self._get_targeted_security_probe("RDSTLS"),
            self._negotiate("CredSSP with Early User Authorization", PROTOCOL_HYBRID_EX),
            self._get_targeted_security_probe("RDSAAD"),
        ]
        successful_or_rejected = [
            probe
            for probe in protocol_probes
            if probe.successful or probe.failed_by_server
        ]
        if not successful_or_rejected:
            return RDPEncryptionResult(
                status="error",
                protocol_probes=protocol_probes,
                error=protocol_probes[0].error or "RDP negotiation failed",
            )

        response_flags = 0
        for protocol_probe in protocol_probes:
            response_flags |= protocol_probe.response_flags or 0

        standard_rdp_probe = protocol_probes[0]
        legacy_probes: list[LegacyEncryptionProbe] = []
        if standard_rdp_probe.selected_protocol == PROTOCOL_RDP:
            for encryption_method in ENCRYPTION_METHOD_NAMES:
                legacy_probes.append(
                    self._probe_legacy_encryption(encryption_method)
                )
            if any(probe.accepted is True for probe in legacy_probes):
                legacy_status = "ok"
            elif any(probe.accepted is None for probe in legacy_probes):
                legacy_status = "inconclusive"
            else:
                legacy_status = "not_supported"
        elif standard_rdp_probe.failed_by_server:
            legacy_status = "not_allowed"
        else:
            legacy_status = "error"

        return RDPEncryptionResult(
            status="ok",
            protocol_probes=protocol_probes,
            legacy_status=legacy_status,
            legacy_probes=legacy_probes,
            response_flags=response_flags,
        )

    def _probe_legacy_encryption(self, encryption_method: int) -> LegacyEncryptionProbe:
        self.ptdebug(
            "Legacy encryption: probing "
            + ENCRYPTION_METHOD_NAMES.get(encryption_method, "unknown method")
        )
        try:
            with socket.create_connection(
                (self.args.target.ip, self.args.target.port),
                timeout=self.timeout_seconds,
            ) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(_build_negotiation_request(PROTOCOL_RDP))
                negotiation = _parse_negotiation_reply_details(_read_tpkt(sock))
                if negotiation.selected_protocol != PROTOCOL_RDP:
                    reason = (
                        FAILURE_CODES.get(
                            negotiation.failure_code,
                            f"failure code {negotiation.failure_code}",
                        )
                        if negotiation.failure_code is not None
                        else f"selected {protocol_name(negotiation.selected_protocol)}"
                    )
                    return LegacyEncryptionProbe(
                        requested_method=encryption_method,
                        accepted=False,
                        error=f"Standard RDP Security not accepted ({reason})",
                    )

                sock.sendall(_build_mcs_connect_initial(encryption_method))
                server_security = _parse_server_security_data(_read_tpkt(sock))
                accepted = bool(server_security.encryption_method & encryption_method)
                return LegacyEncryptionProbe(
                    requested_method=encryption_method,
                    accepted=accepted,
                    selected_method=server_security.encryption_method,
                    encryption_level=server_security.encryption_level,
                    server_rdp_version=server_security.server_rdp_version,
                )
        except (OSError, RDPProtocolError, ValueError) as exc:
            return LegacyEncryptionProbe(
                requested_method=encryption_method,
                accepted=None,
                error=str(exc),
            )

    def _get_basic_settings_result(self) -> BasicSettingsResult:
        if self._basic_settings_result is None:
            self.ptdebug("Basic Settings: requesting server core and channel data")
            self._basic_settings_result = self._probe_basic_settings()
        else:
            self.ptdebug("Basic Settings: using cached server core and channel data")
        return self._basic_settings_result

    def _probe_basic_settings(self) -> BasicSettingsResult:
        requested_channels = tuple(CAPABILITY_CHANNELS.values())
        failures: list[str] = []
        transport_errors: list[str] = []

        for requested_protocol in (PROTOCOL_SSL, PROTOCOL_RDP):
            sock: socket.socket | ssl.SSLSocket | None = None
            try:
                self.ptdebug(
                    f"Basic Settings: connecting with {protocol_name(requested_protocol)}"
                )
                sock = socket.create_connection(
                    (self.args.target.ip, self.args.target.port),
                    timeout=self.timeout_seconds,
                )
                sock.settimeout(self.timeout_seconds)
                sock.sendall(_build_negotiation_request(requested_protocol))
                negotiation = _parse_negotiation_reply_details(_read_tpkt(sock))

                if negotiation.selected_protocol != requested_protocol:
                    if negotiation.failure_code is not None:
                        reason = FAILURE_CODES.get(
                            negotiation.failure_code,
                            f"failure code {negotiation.failure_code}",
                        )
                    else:
                        reason = (
                            f"server selected {protocol_name(negotiation.selected_protocol)}"
                        )
                    failures.append(
                        f"{protocol_name(requested_protocol)}: {reason}"
                    )
                    continue

                encryption_methods = LEGACY_ENCRYPTION_METHOD_MASK
                if requested_protocol == PROTOCOL_SSL:
                    server_hostname = (
                        None
                        if _target_is_ip(self.args.target.ip)
                        else self.args.target.ip
                    )
                    self.ptdebug("Basic Settings: starting the TLS handshake")
                    sock = _create_tls_context().wrap_socket(
                        sock,
                        server_hostname=server_hostname,
                    )

                response_flags = negotiation.response_flags or 0
                multitransport_flags = (
                    CLIENT_MULTITRANSPORT_FLAGS
                    if response_flags & NEG_RSP_EXTENDED_CLIENT_DATA_SUPPORTED
                    else None
                )
                self.ptdebug("Basic Settings: sending MCS Connect Initial")
                sock.sendall(
                    _build_mcs_connect_initial(
                        encryption_methods,
                        requested_channels,
                        multitransport_flags,
                        requested_protocol,
                    )
                )
                self.ptdebug("Basic Settings: waiting for MCS Connect Response")
                response = _read_tpkt(sock)

                return BasicSettingsResult(
                    status="ok",
                    selected_protocol=requested_protocol,
                    response_flags=response_flags,
                    server_core=_parse_server_core_data(response),
                    channel_ids=_parse_server_network_data(
                        response,
                        requested_channels,
                    ),
                    multitransport_flags=_parse_server_multitransport_data(
                        response
                    ),
                )
            except (OSError, ssl.SSLError, RDPProtocolError, ValueError) as exc:
                transport_errors.append(
                    f"{protocol_name(requested_protocol)}: {exc}"
                )
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

        details = failures + transport_errors
        detail = "; ".join(details) or "Basic Settings Exchange failed"
        if any("NLA required" in failure for failure in failures):
            return BasicSettingsResult(
                status="unavailable",
                error=f"NLA prevents pre-auth Basic Settings Exchange ({detail})",
            )

        if transport_errors:
            return BasicSettingsResult(status="error", error=detail)

        if failures:
            return BasicSettingsResult(status="unavailable", error=detail)

        return BasicSettingsResult(
            status="error",
            error=detail,
        )

    def _get_version_result(self) -> RDPVersionResult:
        cached = self.results.version or self.results.os_detection
        if cached is not None:
            self.ptdebug("Protocol version: using cached version evidence")
            return cached
        return self._run_version_test()

    def _run_version_test(self) -> RDPVersionResult:
        basic_settings = self._get_basic_settings_result()
        if basic_settings.status == "ok" and basic_settings.server_core is not None:
            return self._version_result_from_core(
                basic_settings.server_core,
                protocol_name(basic_settings.selected_protocol),
                "pre_auth",
            )

        if basic_settings.status == "ok":
            return RDPVersionResult(
                status="error",
                source="pre_auth",
                error="Server Core Data was not present in the RDP response",
            )

        if (
            basic_settings.status == "unavailable"
            and self.args.login is not None
            and self.args.password is not None
        ):
            authenticated_session = self._get_authenticated_session_result()
            if (
                authenticated_session.status == "authenticated"
                and authenticated_session.server_core is not None
            ):
                return self._version_result_from_core(
                    authenticated_session.server_core,
                    protocol_name(authenticated_session.selected_protocol),
                    "authenticated",
                )

            auth_error = authenticated_session.error or (
                "authenticated RDP session did not expose Server Core Data"
            )
            pre_auth_error = (
                basic_settings.error or "pre-auth Basic Settings Exchange unavailable"
            )
            return RDPVersionResult(
                status="unavailable",
                source="authenticated",
                error=f"{pre_auth_error}; authenticated fallback failed: {auth_error}",
            )

        return RDPVersionResult(
            status=basic_settings.status,
            source="pre_auth",
            error=basic_settings.error,
        )

    @staticmethod
    def _version_result_from_core(
        server_core: ServerCoreData,
        transport: str,
        source: str,
    ) -> RDPVersionResult:
        advertised_version = server_core.version
        version_name = SERVER_RDP_VERSION_NAMES.get(
            advertised_version,
            f"Unknown (0x{advertised_version:08x})",
        )
        return RDPVersionResult(
            status=(
                "ambiguous"
                if advertised_version == 0x00080004
                else "ok"
                if advertised_version in SERVER_RDP_VERSION_NAMES
                else "unknown"
            ),
            advertised_version=advertised_version,
            version_name=version_name,
            transport=transport,
            source=source,
        )

    def _run_capability_test(self) -> CapabilityResult:
        basic_settings = self._get_basic_settings_result()
        findings: list[CapabilityFinding] = []
        authenticated_session: AuthenticatedSessionResult | None = None
        if self.args.login is not None and self.args.password is not None:
            authenticated_session = self._get_authenticated_session_result()

        channel_ids = basic_settings.channel_ids
        channel_data_observed = basic_settings.status == "ok"
        channel_data_error = basic_settings.error
        if (
            not channel_data_observed
            and authenticated_session is not None
            and authenticated_session.status == "authenticated"
            and authenticated_session.channel_data_observed
        ):
            channel_ids = authenticated_session.channel_ids
            channel_data_observed = True
            channel_data_error = None

        negotiation_responses: list[tuple[str, int]] = []
        if basic_settings.status == "ok":
            negotiation_responses.append(
                (
                    f"Basic Settings over "
                    f"{protocol_name(basic_settings.selected_protocol)}",
                    basic_settings.response_flags,
                )
            )
        else:
            negotiation_probes = self._get_security_probes()
            valid_probes = [probe for probe in negotiation_probes if probe.successful]
            for probe in valid_probes:
                negotiation_responses.append(
                    (probe.name, probe.response_flags or 0)
                )

        negotiation_observed = bool(negotiation_responses)
        graphics_sources = [
            (name, flags)
            for name, flags in negotiation_responses
            if flags & NEG_RSP_DYNVC_GFX_PROTOCOL_SUPPORTED
        ]
        graphics_supported = bool(graphics_sources)
        if negotiation_observed:
            if graphics_supported:
                graphics_evidence = (
                    "RDP_NEG_RSP DYNVC_GFX_PROTOCOL_SUPPORTED flag present in "
                    + ", ".join(
                        f"{name} (flags 0x{flags:02x})"
                        for name, flags in graphics_sources
                    )
                    + "; the Graphics Pipeline extension was not exercised"
                )
            else:
                observed_responses = ", ".join(
                    f"{name} (flags 0x{flags:02x})"
                    for name, flags in negotiation_responses
                )
                graphics_evidence = (
                    "RDP_NEG_RSP DYNVC_GFX_PROTOCOL_SUPPORTED flag absent from "
                    f"{observed_responses}"
                )
            findings.append(
                CapabilityFinding(
                    "Graphics Pipeline",
                    "supported" if graphics_supported else "not_advertised",
                    graphics_evidence,
                )
            )
        else:
            findings.append(
                CapabilityFinding(
                    "Graphics Pipeline",
                    "unknown",
                    "no valid RDP negotiation response",
                )
            )

        if (
            authenticated_session is not None
            and authenticated_session.status == "authenticated"
            and authenticated_session.demand_active_observed
        ):
            if authenticated_session.bitmap_capability_error is not None:
                bitmap_status = "unknown"
                bitmap_evidence = authenticated_session.bitmap_capability_error
            elif authenticated_session.bitmap_compression_flag is True:
                bitmap_status = "supported"
                bitmap_evidence = (
                    "server Demand Active Bitmap Capability Set advertised "
                    "bitmapCompressionFlag=TRUE"
                )
            elif authenticated_session.bitmap_compression_flag is False:
                bitmap_status = "invalid"
                bitmap_evidence = (
                    "server Demand Active Bitmap Capability Set advertised "
                    "bitmapCompressionFlag=FALSE, contrary to the protocol "
                    "requirement"
                )
            elif "BITMAP" not in authenticated_session.capability_types:
                bitmap_status = "not_advertised"
                bitmap_evidence = (
                    "server Demand Active did not advertise the Bitmap "
                    "Capability Set"
                )
            else:
                bitmap_status = "unknown"
                bitmap_evidence = (
                    "server Demand Active advertised the Bitmap Capability Set, "
                    "but its compression flag was not captured"
                )
            findings.append(
                CapabilityFinding(
                    "Bitmap compression",
                    bitmap_status,
                    bitmap_evidence,
                )
            )
        else:
            if (
                authenticated_session is not None
                and authenticated_session.error is not None
            ):
                bitmap_evidence = authenticated_session.error
            elif (
                authenticated_session is not None
                and authenticated_session.status == "authenticated"
            ):
                bitmap_evidence = (
                    "authenticated session did not expose the server Demand "
                    "Active capability sets"
                )
            else:
                bitmap_evidence = (
                    "requires authenticated Demand Active capability exchange; "
                    "Basic Settings is not a capability advertisement"
                )
            findings.append(
                CapabilityFinding(
                    "Bitmap compression",
                    "unknown",
                    bitmap_evidence,
                )
            )

        for capability_name, channel_name in CAPABILITY_CHANNELS.items():
            channel_id = channel_ids.get(channel_name)
            if channel_id:
                findings.append(
                    CapabilityFinding(
                        capability_name,
                        "allocated",
                        f"static virtual channel {channel_name} allocated as "
                        f"{channel_id}; "
                        f"{CAPABILITY_CHANNEL_LIMITATIONS[capability_name]}",
                    )
                )
            elif capability_name == "Dynamic Virtual Channels" and graphics_supported:
                findings.append(
                    CapabilityFinding(
                        capability_name,
                        "unknown",
                        "Graphics Pipeline was advertised, but this does not "
                        "replace the DRDYNVC capability/version exchange required "
                        "to verify generic DVC support",
                    )
                )
            elif channel_data_observed:
                findings.append(
                    CapabilityFinding(
                        capability_name,
                        "not_allocated",
                        f"static virtual channel {channel_name} was not allocated",
                    )
                )
            else:
                findings.append(
                    CapabilityFinding(
                        capability_name,
                        "unknown",
                        channel_data_error
                        or "Basic Settings Exchange did not return valid "
                        "Server Network Data",
                    )
                )

        udp_flags = basic_settings.multitransport_flags
        udp_supported = bool(
            udp_flags is not None
            and udp_flags & CLIENT_MULTITRANSPORT_FLAGS
        )
        if basic_settings.status == "ok":
            if udp_supported:
                advertised_udp_features = ", ".join(
                    name
                    for flag, name in MULTITRANSPORT_FLAG_NAMES.items()
                    if udp_flags is not None and udp_flags & flag
                )
                udp_evidence = (
                    "Server Multitransport Data advertised "
                    f"{advertised_udp_features} (0x{udp_flags:08x})"
                )
            elif udp_flags is not None:
                udp_evidence = (
                    "Server Multitransport Data contained no recognized UDP "
                    f"flags (0x{udp_flags:08x})"
                )
            else:
                udp_evidence = "Server Multitransport Data was not returned"
            findings.append(
                CapabilityFinding(
                    "UDP transport",
                    "supported" if udp_supported else "not_advertised",
                    udp_evidence,
                )
            )
        else:
            udp_error = (
                "requires authenticated multitransport negotiation"
                if authenticated_session is not None
                and authenticated_session.status == "authenticated"
                else basic_settings.error
                or "Basic Settings Exchange was not available"
            )
            findings.append(
                CapabilityFinding(
                    "UDP transport",
                    "unknown",
                    udp_error,
                )
            )

        if (
            authenticated_session is not None
            and authenticated_session.status == "authenticated"
            and authenticated_session.demand_active_observed
        ):
            if authenticated_session.capability_error is not None:
                findings.append(
                    CapabilityFinding(
                        "RemoteFX bitmap codec",
                        "unknown",
                        "Demand Active was received but bitmap codecs could not be "
                        f"decoded ({authenticated_session.capability_error})",
                    )
                )
            else:
                advertised_remotefx_codecs = [
                    name
                    for guid, name in (
                        (REMOTEFX_CODEC_GUID, "RemoteFX"),
                        (IMAGE_REMOTEFX_CODEC_GUID, "Image RemoteFX"),
                    )
                    if guid in authenticated_session.bitmap_codec_guids
                ]
                remotefx_supported = bool(advertised_remotefx_codecs)
                findings.append(
                    CapabilityFinding(
                        "RemoteFX bitmap codec",
                        "supported" if remotefx_supported else "not_advertised",
                        (
                            "server Demand Active advertised "
                            + ", ".join(advertised_remotefx_codecs)
                            + " bitmap codec GUID; this does not prove RemoteFX "
                            "vGPU or CVE exposure"
                            if remotefx_supported
                            else "server Demand Active did not advertise a "
                            "RemoteFX bitmap codec in this session"
                        ),
                    )
                )
        else:
            findings.append(
                CapabilityFinding(
                    "RemoteFX bitmap codec",
                    "unknown",
                    (
                        authenticated_session.error
                        if authenticated_session is not None
                        and authenticated_session.error is not None
                        else "requires authenticated capability exchange"
                    ),
                )
            )

        findings.extend(
            (
                CapabilityFinding(
                    "AVC444",
                    "not_tested",
                    "requires RDPGFX Caps Advertise/Confirm exchange",
                ),
                CapabilityFinding(
                    "Multi-monitor",
                    "not_tested",
                    "requires a multi-monitor layout request and server/session "
                    "layout verification",
                ),
            )
        )

        status = (
            "partial"
            if any(
                finding.status in {"unknown", "not_tested", "invalid"}
                for finding in findings
            )
            else "ok"
        )
        findings.sort(key=lambda finding: CAPABILITY_OUTPUT_ORDER.index(finding.name))
        return CapabilityResult(
            status=status,
            findings=findings,
            error=basic_settings.error if basic_settings.status == "error" else None,
        )

    def _run_ntlminfo_test(self) -> NTLMInfoResult:
        sock: socket.socket | None = None
        probe: NegotiationProbe | None = None
        requested_protocols = PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX

        try:
            self.ptdebug("NTLM information: connecting and negotiating CredSSP")
            sock = socket.create_connection(
                (self.args.target.ip, self.args.target.port),
                timeout=self.timeout_seconds,
            )
            sock.settimeout(self.timeout_seconds)
            sock.sendall(_build_negotiation_request(requested_protocols))
            selected_protocol, failure_code, note = _parse_negotiation_reply(
                _read_tpkt(sock)
            )
            probe = NegotiationProbe(
                name="CredSSP NTLM information",
                requested_protocols=requested_protocols,
                selected_protocol=selected_protocol,
                failure_code=failure_code,
                note=note,
            )

            if selected_protocol not in (PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX):
                if failure_code is not None:
                    reason = FAILURE_CODES.get(
                        failure_code,
                        f"unknown failure code {failure_code}",
                    )
                    error = f"CredSSP negotiation failed ({reason})"
                else:
                    error = "server did not select CredSSP/NLA"
                return NTLMInfoResult(
                    "not_supported",
                    selected_protocol=protocol_name(selected_protocol),
                    negotiation_probe=probe,
                    error=error,
                )

            server_hostname = (
                None if _target_is_ip(self.args.target.ip) else self.args.target.ip
            )
            context = _create_tls_context()
            self.ptdebug("NTLM information: starting the TLS handshake")
            with context.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
                sock = None
                ntlm_negotiate = _build_ntlm_negotiate_message()
                spnego_init = _build_spnego_ntlm_init(ntlm_negotiate)
                request_started = dt.datetime.now(dt.timezone.utc)
                self.ptdebug("NTLM information: sending the anonymous NTLM negotiate request")
                tls_sock.sendall(_build_credssp_ts_request(spnego_init))

                self.ptdebug("NTLM information: waiting for the NTLM challenge")
                response = _read_der_message(tls_sock)
                response_received = dt.datetime.now(dt.timezone.utc)
                nego_token = _extract_credssp_nego_token(response)
                if nego_token is None:
                    raise RDPProtocolError(
                        "CredSSP response did not include a negotiation token"
                    )
                challenge = _extract_ntlm_challenge(nego_token)
                ntlm_info = _decode_ntlm_challenge(challenge)
                ntlm_info = replace(
                    ntlm_info,
                    clock_skew_seconds=_calculate_clock_skew_seconds(
                        ntlm_info.server_time,
                        request_started,
                        response_received,
                    ),
                )

            return NTLMInfoResult(
                "ok" if _ntlm_info_has_values(ntlm_info) else "empty",
                info=ntlm_info,
                selected_protocol=protocol_name(selected_protocol),
                negotiation_probe=probe,
            )
        except (OSError, ssl.SSLError, RDPProtocolError, PyAsn1Error, ValueError) as exc:
            return NTLMInfoResult(
                "error",
                selected_protocol=protocol_name(probe.selected_protocol)
                if probe is not None
                else None,
                negotiation_probe=probe,
                error=str(exc),
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _run_ssl_test(self) -> SSLResult:
        attempts = (
            PROTOCOL_SSL,
            PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX,
        )
        last_result = SSLResult("error", error="TLS handshake was not attempted")
        working_protocols: int | None = None

        for protocols in attempts:
            probe, tls_version, cipher, cert_der, error = self._tls_handshake(protocols)
            if error is None:
                certificate = self._parse_certificate(cert_der, self.args.target.ip)
                result = SSLResult(
                    status="ok",
                    negotiation_probe=probe,
                    selected_protocol=protocol_name(probe.selected_protocol),
                    selected_tls_version=tls_version,
                    selected_cipher=cipher,
                    certificate=certificate,
                )
                working_protocols = protocols
                break
            last_result = SSLResult(
                status="error",
                negotiation_probe=probe,
                error=error,
            )
        else:
            return last_result

        result.version_probes = self._probe_tls_versions(working_protocols)
        result.weak_cipher_scan = self._probe_weak_tls_ciphers(
            working_protocols,
            result.version_probes,
        )
        result.weak_findings = self._tls_weak_findings(result)
        if result.certificate is not None and result.certificate.parse_error:
            result.status = "partial"
        elif result.weak_findings:
            result.status = "weak"
        return result

    def _tls_handshake(
        self,
        requested_protocols: int,
        tls_version: ssl.TLSVersion | None = None,
        *,
        verify_certificate: bool = False,
        cipher_names: tuple[str, ...] = (),
    ) -> tuple[
        NegotiationProbe | None,
        str | None,
        str | None,
        bytes | None,
        str | None,
    ]:
        sock: socket.socket | None = None
        probe: NegotiationProbe | None = None
        try:
            version_label = tls_version.name if tls_version is not None else "automatic version"
            self.ptdebug(
                f"TLS probe: connecting with {protocol_mask_to_string(requested_protocols)} "
                f"and {version_label}"
            )
            sock = socket.create_connection(
                (self.args.target.ip, self.args.target.port),
                timeout=self.timeout_seconds,
            )
            sock.settimeout(self.timeout_seconds)
            sock.sendall(_build_negotiation_request(requested_protocols))
            selected_protocol, failure_code, note = _parse_negotiation_reply(
                _read_tpkt(sock)
            )
            probe = NegotiationProbe(
                name=f"TLS handshake via {protocol_mask_to_string(requested_protocols)}",
                requested_protocols=requested_protocols,
                selected_protocol=selected_protocol,
                failure_code=failure_code,
                note=note,
            )

            if selected_protocol not in (PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX):
                return (
                    probe,
                    None,
                    None,
                    None,
                    "server did not select a TLS-capable RDP protocol",
                )

            if verify_certificate:
                context = ssl.create_default_context()
                if tls_version is not None:
                    context.minimum_version = tls_version
                    context.maximum_version = tls_version
                server_hostname = self.args.target.ip
            else:
                server_hostname = (
                    None
                    if _target_is_ip(self.args.target.ip)
                    else self.args.target.ip
                )
                context = _create_tls_context(tls_version)
            if cipher_names:
                context.set_ciphers(":".join(cipher_names) + ":@SECLEVEL=0")
            self.ptdebug("TLS probe: starting the TLS handshake")
            with context.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
                sock = None
                cert_der = tls_sock.getpeercert(binary_form=True)
                return (
                    probe,
                    tls_sock.version(),
                    _format_cipher(tls_sock.cipher()),
                    cert_der,
                    None,
                )
        except (OSError, ssl.SSLError, RDPProtocolError, ValueError) as exc:
            return probe, None, None, None, TLSHandshakeError(
                exc, _auth_failure_outcome(exc)
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _probe_tls_versions(self, requested_protocols: int) -> list[TLSVersionProbe]:
        probes: list[TLSVersionProbe] = []
        for label, version in _tls_version_members():
            _probe, _selected_version, cipher, _cert_der, error = self._tls_handshake(
                requested_protocols,
                version,
            )
            if error is None:
                probes.append(
                    TLSVersionProbe(
                        label,
                        True,
                        selected_cipher=cipher,
                    )
                )
            else:
                probes.append(TLSVersionProbe(label, False, error=error))
        return probes

    def _probe_weak_tls_ciphers(
        self,
        requested_protocols: int,
        version_probes: list[TLSVersionProbe],
    ) -> WeakCipherScanResult:
        candidates = list(_available_weak_tls_cipher_names())
        if not candidates:
            return WeakCipherScanResult(
                status="unavailable",
                error="local OpenSSL cannot offer any classified weak cipher suites",
            )

        tls12_probe = next(
            (probe for probe in version_probes if probe.version == "TLSv1.2"),
            None,
        )
        if tls12_probe is None or not tls12_probe.supported:
            return WeakCipherScanResult(
                status="not_applicable",
                tested_count=len(candidates),
                error="TLSv1.2 is not supported",
            )

        accepted: list[str] = []
        remaining = candidates.copy()
        while remaining:
            if len(accepted) >= MAX_ACCEPTED_WEAK_CIPHERS:
                return WeakCipherScanResult(
                    status="truncated",
                    tested_count=len(candidates),
                    accepted_ciphers=tuple(accepted),
                    error=(
                        f"stopped after {MAX_ACCEPTED_WEAK_CIPHERS} accepted "
                        "weak cipher suites"
                    ),
                )

            _probe, _version, selected_cipher, _cert_der, error = self._tls_handshake(
                requested_protocols,
                ssl.TLSVersion.TLSv1_2,
                cipher_names=tuple(remaining),
            )
            if error is not None:
                return WeakCipherScanResult(
                    status=(
                        "inconclusive"
                        if _cipher_scan_error_is_transport_failure(error)
                        else "complete"
                    ),
                    tested_count=len(candidates),
                    accepted_ciphers=tuple(accepted),
                    error=(
                        error
                        if _cipher_scan_error_is_transport_failure(error)
                        else None
                    ),
                )

            selected_name = _cipher_name(selected_cipher)
            if selected_name not in remaining:
                return WeakCipherScanResult(
                    status="inconclusive",
                    tested_count=len(candidates),
                    accepted_ciphers=tuple(accepted),
                    error=f"server selected unexpected cipher {selected_name or 'unknown'}",
                )

            accepted.append(selected_name)
            remaining.remove(selected_name)

        return WeakCipherScanResult(
            status="complete",
            tested_count=len(candidates),
            accepted_ciphers=tuple(accepted),
        )

    def _parse_certificate(self, cert_der: bytes | None, target: str) -> CertificateInfo:
        if not cert_der:
            return CertificateInfo(
                None,
                None,
                None,
                None,
                None,
                [],
                [],
                None,
                None,
                None,
                "server did not provide a certificate",
            )

        try:
            cert = x509.load_der_x509_certificate(cert_der)
            not_before = getattr(cert, "not_valid_before_utc", None)
            if not_before is None:
                not_before = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
            not_after = getattr(cert, "not_valid_after_utc", None)
            if not_after is None:
                not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)

            dns_names: list[str] = []
            ip_addresses: list[str] = []
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                dns_names = list(san.value.get_values_for_type(x509.DNSName))
                ip_addresses = [
                    str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)
                ]
            except x509.ExtensionNotFound:
                pass
            common_names = [
                attr.value
                for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            ]
            signature_hash_algorithm = (
                cert.signature_hash_algorithm.name
                if cert.signature_hash_algorithm is not None
                else None
            )
            san_present = bool(dns_names or ip_addresses)
            target_matches_san = (
                _certificate_san_matches_target(target, dns_names, ip_addresses)
                if san_present
                else False
            )

            now = dt.datetime.now(dt.timezone.utc)
            return CertificateInfo(
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                serial=f"{cert.serial_number:x}",
                not_before=not_before.isoformat(),
                not_after=not_after.isoformat(),
                dns_names=dns_names,
                ip_addresses=ip_addresses,
                expired=now > not_after,
                not_yet_valid=now < not_before,
                self_signed=_certificate_is_self_signed(cert),
                common_names=common_names,
                san_present=san_present,
                target_matches_san=target_matches_san,
                signature_hash_algorithm=signature_hash_algorithm,
                sha256_fingerprint=_certificate_sha256(cert_der),
            )
        except Exception as exc:
            return CertificateInfo(
                None,
                None,
                None,
                None,
                None,
                [],
                [],
                None,
                None,
                None,
                str(exc),
            )

    def _tls_weak_findings(self, result: SSLResult) -> list[str]:
        findings: list[str] = []
        for probe in result.version_probes:
            if probe.supported and probe.version in {"TLSv1.0", "TLSv1.1"}:
                findings.append(f"{probe.version} supported")

        weak_cipher_tokens = (
            "RC4",
            "3DES",
            "DES",
            "NULL",
            "EXPORT",
            "MD5",
            "ADH",
            "AECDH",
        )
        checked_ciphers = [result.selected_cipher or ""]
        checked_ciphers.extend(p.selected_cipher or "" for p in result.version_probes)
        for cipher in checked_ciphers:
            upper = cipher.upper()
            if any(token in upper for token in weak_cipher_tokens):
                findings.append(f"weak cipher accepted: {cipher}")

        if result.weak_cipher_scan is not None:
            for cipher in result.weak_cipher_scan.accepted_ciphers:
                findings.append(f"weak TLSv1.2 cipher accepted: {cipher}")

        if result.certificate is not None:
            cert = result.certificate
            if cert.expired:
                findings.append("certificate expired")
            if cert.not_yet_valid:
                findings.append("certificate is not yet valid")
            if cert.self_signed:
                findings.append("certificate is self-signed")
            if cert.san_present is False:
                findings.append("certificate has no subjectAltName extension")
            elif cert.target_matches_san is False:
                findings.append("certificate subjectAltName does not match target")
            if cert.signature_hash_algorithm in {"md5", "sha1"}:
                findings.append(
                    f"certificate signed with weak hash algorithm: {cert.signature_hash_algorithm}"
                )

        return sorted(set(findings))

    def _negotiate(
        self, name: str, requested_protocols: int, *, deadline: float | None = None,
    ) -> NegotiationProbe:
        try:
            self.ptdebug(
                f"Negotiation ({name}): connecting to {self.connect_host}:"
                f"{self.args.target.port}; offering "
                f"{protocol_mask_to_string(requested_protocols)}"
            )
            with socket.create_connection(
                (self.connect_host, self.args.target.port),
                timeout=(
                    _deadline_timeout(deadline)
                    if deadline is not None else self.timeout_seconds
                ),
            ) as sock:
                sock.settimeout(
                    _deadline_timeout(deadline)
                    if deadline is not None else self.timeout_seconds
                )
                sock.sendall(_build_negotiation_request(requested_protocols))
                self.ptdebug(f"Negotiation ({name}): waiting for the X.224 response")
                reply = _parse_negotiation_reply_details(
                    _read_tpkt(sock, deadline=deadline)
                    if deadline is not None else _read_tpkt(sock)
                )
                return NegotiationProbe(
                    name=name,
                    requested_protocols=requested_protocols,
                    selected_protocol=reply.selected_protocol,
                    failure_code=reply.failure_code,
                    response_flags=reply.response_flags,
                    note=reply.note,
                )
        except (OSError, RDPProtocolError) as exc:
            return NegotiationProbe(
                name=name,
                requested_protocols=requested_protocols,
                error=str(exc),
            )

    def _print_status(self, message: str, out: Out, *, indent: int = 4) -> None:
        """Print an indented status line using the shared ptlibs bullet mapping."""
        marker = ptprinthelper.bullet(out.value)
        self.ptprint(f"{' ' * indent}{marker}{message}", Out.TEXT)

    @staticmethod
    def _nla_output_category(result: NLAResult) -> Out:
        return {
            "required": Out.NOTVULN,
            "allowed_not_required": Out.VULN,
            "not_supported": Out.VULN,
            "error": Out.TITLE,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _rdp_security_output_category(result: RDPSecurityResult) -> Out:
        return {
            "allowed": Out.VULN,
            "not_allowed": Out.NOTVULN,
            "error": Out.TITLE,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _credssp_output_category(result: CredSSPResult) -> Out:
        return {
            "supported": Out.OK,
            "not_supported": Out.WARNING,
            "error": Out.TITLE,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _security_protocol_output_category(probe: NegotiationProbe) -> Out:
        supported = probe.selected_protocol == probe.requested_protocols
        security_verdict_protocols = {PROTOCOL_RDP, PROTOCOL_SSL}
        if supported:
            if probe.requested_protocols in security_verdict_protocols:
                return Out.VULN
            return Out.OK
        if probe.failed_by_server:
            if probe.requested_protocols in security_verdict_protocols:
                return Out.NOTVULN
            return Out.INFO
        return Out.TITLE

    @staticmethod
    def _version_output_category(result: RDPVersionResult) -> Out:
        return {
            "ok": Out.OK,
            "error": Out.TITLE,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _ntlm_info_output_category(result: NTLMInfoResult) -> Out:
        if result.status == "ok" and result.info is not None:
            return Out.VULN
        return {
            "empty": Out.TITLE,
            "not_supported": Out.NOTVULN,
            "error": Out.TITLE,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _auth_output_category(result: RDPAuthResult) -> Out:
        if result.communication_error:
            return Out.TITLE
        return {
            "authenticated": Out.OK,
            "timeout": Out.TITLE,
            "transport_error": Out.TITLE,
            "tls_error": Out.ERROR,
            "error": Out.ERROR,
            "failed": Out.WARNING,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _auth_method_output_category(result: AuthMethodObservation) -> Out:
        return {
            "authenticated": Out.OK,
            "error": Out.ERROR,
            "timeout": Out.TITLE,
            "tls_error": Out.ERROR,
            "transport_error": Out.TITLE,
            "blocked": Out.WARNING,
            "not_supported": Out.WARNING,
            "negotiable": Out.WARNING,
            "advertised": Out.WARNING,
            "rejected": Out.WARNING,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _user_enumeration_output_category(result: UserEnumerationResult) -> Out:
        return {
            "enumerable": Out.VULN,
            "enumerable_partial": Out.VULN,
            "not_observed": Out.NOTVULN,
            "error": Out.ERROR,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _brute_protection_output_category(result: BruteProtectionResult) -> Out:
        return {
            "protection_observed": Out.OK,
            "not_observed": Out.ERROR,
            "response_changed": Out.WARNING,
            "slowdown_signal": Out.WARNING,
            "error": Out.ERROR,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _rate_limit_output_category(result: RDPConnectionLimitResult) -> Out:
        return {
            "possible_ip_block_or_service_impact": Out.TITLE,
            "error": Out.TITLE,
            "limiting_observed": Out.WARNING,
            "slowdown_observed": Out.WARNING,
            "behavior_observed": Out.WARNING,
            "not_observed": Out.WARNING,
        }.get(result.status, Out.TITLE)

    @staticmethod
    def _encryption_level_assessment(level: int) -> str:
        return ENCRYPTION_LEVEL_ASSESSMENTS.get(level, "unknown")

    @staticmethod
    def _nla_not_supported_probes(probes: list[NegotiationProbe]) -> list[NegotiationProbe]:
        """Require a response to a CredSSP-only offer, not a missing response."""
        nla_mask = PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX
        return [
            probe for probe in probes
            if probe.requested_protocols & nla_mask
            and not probe.requested_protocols & ~nla_mask
            and probe.error is None
            and (
                probe.selected_protocol in (PROTOCOL_RDP, PROTOCOL_SSL)
                # Missing/disallowed TLS prevents the offered CredSSP path.
                # Flags errors and responses requiring NLA do not prove absence.
                or probe.failure_code in (0x00000002, 0x00000003)
            )
        ]

    @staticmethod
    def _negotiation_evidence(probe: NegotiationProbe) -> str:
        offered = protocol_mask_to_string(probe.requested_protocols)
        evidence = (
            f"{probe.name}: requestedProtocols=0x{probe.requested_protocols:08x} "
            f"({offered})"
        )
        if probe.selected_protocol is not None:
            return (
                f"{evidence}; selectedProtocol=0x{probe.selected_protocol:08x} "
                f"({protocol_name(probe.selected_protocol)})"
            )
        return (
            f"{evidence}; failureCode=0x{probe.failure_code:08x} "
            f"({FAILURE_CODES.get(probe.failure_code, 'unknown failure')})"
        )

    def _non_nla_poc(self, probes: list[NegotiationProbe]) -> str:
        return (
            f"RDP endpoint {self.args.target.ip}:{self.args.target.port} accepted "
            "security negotiation without CredSSP/NLA:\n"
            + "\n".join(self._negotiation_evidence(probe) for probe in probes)
            + "\nThe selected non-NLA transport shows that NLA is not enforced "
            "for RDP connection setup."
        )

    def _legacy_security_poc(
        self, probes: list[NegotiationProbe], legacy: Iterable[LegacyEncryptionProbe] = (),
    ) -> str:
        evidence = [self._negotiation_evidence(probe) for probe in probes]
        for probe in legacy:
            if probe.accepted is not True:
                continue
            line = (
                f"Encryption probe: requestedMethod=0x{probe.requested_method:08x} "
                f"({ENCRYPTION_METHOD_NAMES[probe.requested_method]}); accepted=true"
            )
            if probe.selected_method is not None:
                line += f"; selectedMethod=0x{probe.selected_method:08x}"
            if probe.encryption_level is not None:
                line += (
                    f"; encryptionLevel={probe.encryption_level} "
                    f"({ENCRYPTION_LEVEL_NAMES.get(probe.encryption_level, 'unknown')})"
                )
            evidence.append(line)
        return (
            f"RDP endpoint {self.args.target.ip}:{self.args.target.port} accepted "
            "native Standard RDP Security:\n" + "\n".join(evidence)
            + "\nThis exposes the legacy RDP cryptographic path."
        )

    def _tls_configuration_poc(self, result: SSLResult) -> str:
        evidence = [
            f"RDP TLS scan of {self.args.target.ip}:{self.args.target.port} observed:",
            *result.weak_findings,
        ]
        if result.selected_tls_version is not None:
            evidence.append(f"Handshake TLS version: {result.selected_tls_version}")
        if result.selected_cipher is not None:
            evidence.append(f"Handshake cipher: {result.selected_cipher}")
        for probe in result.version_probes:
            if probe.supported:
                evidence.append(
                    f"Accepted version probe: {probe.version}; "
                    f"cipher={probe.selected_cipher or 'not reported'}"
                )
        if result.weak_cipher_scan is not None:
            evidence.extend(
                f"Accepted weak cipher probe: {cipher}"
                for cipher in result.weak_cipher_scan.accepted_ciphers
            )
        cert = result.certificate
        if cert is not None and cert.parse_error is None:
            for name, value in (
                ("Certificate subject", cert.subject),
                ("Certificate issuer", cert.issuer),
                ("Certificate notBefore", cert.not_before),
                ("Certificate notAfter", cert.not_after),
                ("Certificate signature hash", cert.signature_hash_algorithm),
            ):
                if value is not None:
                    evidence.append(f"{name}: {value}")
            if cert.san_present is not None:
                evidence.append(f"Certificate SAN present: {cert.san_present}")
            if cert.target_matches_san is not None:
                evidence.append(f"Certificate SAN matches target: {cert.target_matches_san}")
        return "\n".join(evidence)

    def _rdp_encryption_vulnerabilities(
        self,
        result: RDPEncryptionResult,
    ) -> list[dict[str, str]]:
        vulnerabilities: list[dict[str, str]] = []
        standard_rdp_accepted = any(
            probe.requested_protocols == PROTOCOL_RDP
            and probe.selected_protocol == probe.requested_protocols
            for probe in result.protocol_probes
        )
        tls_without_nla_accepted = any(
            probe.requested_protocols == PROTOCOL_SSL
            and probe.selected_protocol == probe.requested_protocols
            for probe in result.protocol_probes
        )
        accepted_legacy_methods = [
            ENCRYPTION_METHOD_NAMES[probe.requested_method]
            for probe in result.legacy_probes
            if probe.accepted is True
        ]

        if standard_rdp_accepted or accepted_legacy_methods:
            response_lines = ["Server accepted legacy Standard RDP Security"]
            if accepted_legacy_methods:
                response_lines.append(
                    "Accepted encryption methods: "
                    + ", ".join(accepted_legacy_methods)
                )
            vulnerabilities.append(
                {
                    "vuln_code": VULNS.RDP_SECURITY_ALLOWED.value,
                    "vuln_request": "RDP encryption and security enumeration",
                    "vuln_response": "\n".join(response_lines),
                    "poc": self._legacy_security_poc(
                        [probe for probe in result.protocol_probes if probe.selected_protocol == PROTOCOL_RDP],
                        result.legacy_probes,
                    ),
                }
            )

        if tls_without_nla_accepted:
            vulnerabilities.append(
                {
                    "vuln_code": VULNS.NLA_NOT_REQUIRED.value,
                    "vuln_request": "RDP negotiation requesting TLS without CredSSP/NLA",
                    "vuln_response": "Server accepted TLS security without CredSSP/NLA",
                    "poc": self._non_nla_poc([
                        probe for probe in result.protocol_probes
                        if probe.requested_protocols == PROTOCOL_SSL
                        and probe.selected_protocol == PROTOCOL_SSL
                    ]),
                }
            )

        return vulnerabilities

    def output(self, *, emit_text: bool = True) -> None:
        properties = {
            "software_type": None,
            "name": "rdp",
            "version": None,
            "vendor": None,
            "description": None,
            "target": self.args.target.ip,
            "port": self.args.target.port,
        }
        deferred_vulns: dict[str, dict[str, str]] = {}

        def defer_vulnerability(vulnerability: dict[str, str]) -> None:
            """Keep one JSON finding per vulnerability code across overlapping tests."""
            vuln_code = vulnerability["vuln_code"]
            existing = deferred_vulns.get(vuln_code)
            if existing is None:
                deferred_vulns[vuln_code] = dict(vulnerability)
                return

            for field_name in ("vuln_request", "vuln_response", "poc"):
                existing_lines = existing.get(field_name, "").splitlines()
                for line in vulnerability.get(field_name, "").splitlines():
                    if line and line not in existing_lines:
                        existing_lines.append(line)
                if existing_lines:
                    existing[field_name] = "\n".join(existing_lines)

        if self.results.nla is not None:
            if emit_text:
                self._output_nla_text(self.results.nla)
            properties["nla"] = self._nla_json(self.results.nla)

            non_nla_probes = [
                probe for probe in self.results.nla.probes
                if probe.selected_protocol in (PROTOCOL_RDP, PROTOCOL_SSL)
                and probe.error is None
            ]
            unsupported_probes = self._nla_not_supported_probes(self.results.nla.probes)
            if self.results.nla.status == "allowed_not_required" and non_nla_probes:
                defer_vulnerability(
                    {
                        "vuln_code": VULNS.NLA_NOT_REQUIRED.value,
                        "vuln_request": "RDP negotiation without CredSSP/NLA",
                        "vuln_response": "Server accepted a non-NLA security protocol",
                        "poc": self._non_nla_poc(non_nla_probes),
                    }
                )
            elif self.results.nla.status == "not_supported" and unsupported_probes:
                defer_vulnerability(
                    {
                        "vuln_code": VULNS.NLA_NOT_SUPPORTED.value,
                        "vuln_request": "RDP negotiation with CredSSP/NLA",
                        "vuln_response": "Server did not select CredSSP/NLA",
                        "poc": (
                            f"The CredSSP-only negotiation at {self.args.target.ip}:"
                            f"{self.args.target.port} received:\n"
                            + "\n".join(self._negotiation_evidence(probe) for probe in unsupported_probes)
                            + "\nThe server response did not provide the requested NLA/CredSSP path."
                        ),
                    }
                )

        if self.results.rdp_security is not None:
            if emit_text:
                self._output_rdp_security_text(self.results.rdp_security)
            properties["rdpSecurity"] = self._rdp_security_json(self.results.rdp_security)
            if (
                self.results.rdp_security.status == "allowed"
                and self.results.rdp_security.probe.selected_protocol == PROTOCOL_RDP
            ):
                defer_vulnerability(
                    {
                        "vuln_code": VULNS.RDP_SECURITY_ALLOWED.value,
                        "vuln_request": "RDP negotiation with PROTOCOL_RDP",
                        "vuln_response": "Server accepted legacy Standard RDP Security",
                        "poc": self._legacy_security_poc([self.results.rdp_security.probe]),
                    }
                )

        if self.results.credssp is not None:
            if emit_text:
                self._output_credssp_text(self.results.credssp)
            properties["credssp"] = self._credssp_json(self.results.credssp)

        if self.results.rdp_encryption is not None:
            if emit_text:
                self._output_rdp_encryption_text(self.results.rdp_encryption)
            properties["rdpEncryption"] = self._rdp_encryption_json(
                self.results.rdp_encryption
            )
            for vulnerability in self._rdp_encryption_vulnerabilities(
                self.results.rdp_encryption
            ):
                defer_vulnerability(vulnerability)

        for code, probe in self.results.targeted_security_probes.items():
            if emit_text:
                heading, _, _ = _TARGETED_SECURITY_PROTOCOLS[code]
                self.ptprint(heading, Out.INFO)
                self._output_targeted_security_protocol_text(probe)
            properties[code.lower()] = {
                "status": self._targeted_security_protocol_status(probe),
                "probe": self._negotiation_probe_json(probe),
            }

        for code, result in self.results.negotiation_checks.items():
            if emit_text:
                self.ptprint(_NEGOTIATION_CHECK_HEADINGS[code], Out.INFO)
                self._output_negotiation_check_text(result)
            properties[code.lower()] = {
                "status": result.status,
                "probe": self._negotiation_probe_json(result.probe),
            }

        if self.results.capabilities is not None:
            if emit_text:
                self._output_capabilities_text(self.results.capabilities)
            properties["capabilities"] = self._capabilities_json(
                self.results.capabilities
            )

        if self.results.version is not None:
            if emit_text:
                self._output_version_text(self.results.version)
            properties["rdpVersion"] = self._version_json(self.results.version)
            if self.results.version.version_name is not None:
                properties["version"] = self.results.version.version_name

        if self.results.os_detection is not None:
            if emit_text:
                self._output_os_detection_text(self.results.os_detection)
            properties["osDetection"] = self._os_detection_json(self.results.os_detection)

        if self.results.ntlm_info is not None:
            if emit_text:
                self._output_ntlminfo_text(self.results.ntlm_info)
            properties["ntlmInfo"] = self._ntlminfo_json(self.results.ntlm_info)
            if (
                self.results.ntlm_info.status == "ok"
                and self.results.ntlm_info.info is not None
                and _ntlm_info_has_values(self.results.ntlm_info.info)
            ):
                defer_vulnerability(
                    {
                        "vuln_code": VULNS.NTLM_INFO_DISCLOSURE.value,
                        "vuln_request": "CredSSP NTLM negotiate challenge",
                        "vuln_response": "\n".join(
                            self._ntlm_info_output_lines(self.results.ntlm_info.info)
                        ),
                        "poc": (
                            f"The unauthenticated CredSSP NTLM challenge at "
                            f"{self.args.target.ip}:{self.args.target.port} disclosed:\n"
                            + "\n".join(self._ntlm_info_output_lines(self.results.ntlm_info.info))
                            + "\nThese server identity details were available before user authentication."
                        ),
                    }
                )

        if self.results.ssl is not None:
            if emit_text:
                self._output_ssl_text(self.results.ssl)
            properties["ssl"] = self._ssl_json(self.results.ssl)
            if self.results.ssl.weak_findings:
                defer_vulnerability(
                    {
                        "vuln_code": VULNS.TLS_WEAK_CONFIG.value,
                        "vuln_request": "RDP TLS handshake and TLS version probes",
                        "vuln_response": "\n".join(self.results.ssl.weak_findings),
                        "poc": self._tls_configuration_poc(self.results.ssl),
                    }
                )

        if self.results.auth is not None:
            if emit_text:
                self._output_auth_text(self.results.auth)
            properties["authentication"] = self._auth_json(self.results.auth)

        if self.results.auth_methods is not None:
            if emit_text:
                self._output_auth_methods_text(self.results.auth_methods)
            properties["authenticationMethods"] = self._auth_methods_json(
                self.results.auth_methods
            )
            if self.results.auth_methods.status == "error":
                self.results.module_errors.setdefault(
                    "AUTHMETHODS",
                    _sanitize_auth_error(
                        self.results.auth_methods.note or "authentication-method test failed",
                        getattr(self.args, "password", None),
                        getattr(self.args, "login", None),
                    ),
                )

        if self.results.user_enumeration is not None:
            if emit_text:
                self._output_user_enumeration_text(self.results.user_enumeration)
            properties["userEnumeration"] = self._user_enumeration_json(
                self.results.user_enumeration
            )
            if self.results.user_enumeration.status in {"blocked", "error"}:
                self.results.module_errors.setdefault(
                    "USERENUM",
                    _sanitize_auth_error(
                        self.results.user_enumeration.reason
                        or "user-enumeration test failed",
                        getattr(self.args, "password", None),
                        getattr(self.args, "login", None),
                    ),
                )

        if self.results.brute_protection is not None:
            if emit_text:
                self._output_brute_protection_text(self.results.brute_protection)
            properties["passwordGuessingProtection"] = self._brute_protection_json(
                self.results.brute_protection
            )
            # Preserve the earlier BRUTE JSON field for credential-based scans.
            # Both views describe the same attempts; no second test is run.
            if self.results.brute_protection.credential_guessing is not None:
                properties["credentialGuessing"] = self._credential_guessing_json(
                    self.results.brute_protection.credential_guessing
                )
            if self.results.brute_protection.overall_status in {"blocked", "error"}:
                self.results.module_errors.setdefault(
                    "BRUTE",
                    _sanitize_auth_error(
                        self.results.brute_protection.overall_reason
                        or "password-guessing protection test failed",
                        getattr(self.args, "password", None),
                        getattr(self.args, "login", None),
                    ),
                )

        if self.results.connection_limit is not None:
            if emit_text:
                self._output_rate_limit_text(self.results.connection_limit)
            properties["connectionLimiting"] = self._rate_limit_json(
                self.results.connection_limit
            )

        if self.results.not_implemented:
            properties["notImplementedTests"] = self.results.not_implemented
            if emit_text:
                for test in self.results.not_implemented:
                    self.ptprint(f"{test} test", Out.INFO)
                    self._print_status("Test is not implemented yet", Out.TITLE)

        if self.results.module_errors:
            properties["moduleErrors"] = [
                {"test": test, "error": error}
                for test, error in self.results.module_errors.items()
            ]

        rdp_node = self.ptjsonlib.create_node_object("software", None, None, properties)
        self.ptjsonlib.add_node(rdp_node)
        node_key = rdp_node["key"]
        for vuln in deferred_vulns.values():
            self.ptjsonlib.add_vulnerability(node_key=node_key, **vuln)

        if self.results.module_errors:
            failed = ", ".join(self.results.module_errors)
            self.ptjsonlib.set_status("error", f"RDP module failure(s): {failed}")
        else:
            self.ptjsonlib.set_status("finished", "")
        self.ptprint(self.ptjsonlib.get_result_json(), json=True)

    def _output_nla_text(self, result: NLAResult) -> None:
        self.ptprint("Network Level Authentication (NLA) test", Out.INFO)
        if result.status == "required":
            self._print_status(
                "NLA required",
                self._nla_output_category(result),
            )
        elif result.status == "allowed_not_required":
            self._print_status(
                (
                    "NLA is not required; NLA support could not be established"
                    if result.probes and not any(
                        probe.selected_protocol in (PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX)
                        for probe in result.probes
                    )
                    else "NLA is allowed but not required"
                ),
                self._nla_output_category(result),
            )
        elif result.status == "not_supported":
            self._print_status(
                "NLA is not supported",
                self._nla_output_category(result),
            )
        elif result.status == "error":
            self._print_status(
                str(result.error),
                self._nla_output_category(result),
            )
        else:
            self._print_status(
                "NLA status is inconclusive",
                self._nla_output_category(result),
            )

        for probe in result.probes:
            self.ptdebug(probe.summary())
            if probe.note:
                self.ptdebug(f"{probe.name}: {probe.note}")

    def _output_rdp_security_text(self, result: RDPSecurityResult) -> None:
        self.ptprint("RDP Security test", Out.INFO)
        if result.status == "allowed":
            self._print_status(
                "Legacy Standard RDP Security is allowed",
                self._rdp_security_output_category(result),
            )
        elif result.status == "not_allowed":
            self._print_status(
                "Legacy Standard RDP Security is not allowed",
                self._rdp_security_output_category(result),
            )
        elif result.status == "error":
            self._print_status(
                str(result.probe.error),
                self._rdp_security_output_category(result),
            )
        else:
            self._print_status(
                "RDP Security status is inconclusive",
                self._rdp_security_output_category(result),
            )
        self.ptdebug(result.probe.summary())

    def _output_credssp_text(self, result: CredSSPResult) -> None:
        self.ptprint("CredSSP test", Out.INFO)
        if result.status == "supported":
            self._print_status(
                "CredSSP is supported",
                self._credssp_output_category(result),
            )
            if result.hybrid_ex_supported:
                self._print_status(
                    "CredSSP HYBRID_EX is supported",
                    self._credssp_output_category(result),
                )
        elif result.status == "not_supported":
            self._print_status(
                "CredSSP is not supported",
                self._credssp_output_category(result),
            )
        elif result.status == "error":
            probe = next(p for p in result.probes if p.name == "CredSSP/NLA only")
            self._print_status(
                str(probe.error),
                self._credssp_output_category(result),
            )
        else:
            self._print_status(
                "CredSSP status is inconclusive",
                self._credssp_output_category(result),
            )
        for probe in result.probes:
            self.ptdebug(probe.summary())

    @staticmethod
    def _targeted_security_protocol_status(probe: NegotiationProbe) -> str:
        if probe.selected_protocol == probe.requested_protocols:
            return "accepted"
        if probe.failed_by_server:
            return "rejected"
        if probe.successful and not probe.note:
            return "different_protocol"
        return "inconclusive"

    def _output_targeted_security_protocol_text(self, probe: NegotiationProbe) -> None:
        status = self._targeted_security_protocol_status(probe).replace("_", " ")
        details = probe.note or probe.summary()
        self._print_status(
            f"{details} ({status})", self._security_protocol_output_category(probe)
        )

    def _output_negotiation_check_text(self, result: NegotiationCheckResult) -> None:
        evidence = result.probe.note or result.probe.summary()
        category = Out.OK if result.status in {"identified", "accepted"} else Out.TITLE
        self._print_status(f"{evidence} ({result.status})", category)

    def _output_rdp_encryption_text(self, result: RDPEncryptionResult) -> None:
        self.ptprint("RDP security and encryption enumeration", Out.INFO)
        if result.status == "error":
            self._print_status(str(result.error), Out.TITLE)
            return

        self.ptprint("    Security protocols", Out.TEXT)
        for probe in result.protocol_probes:
            supported = probe.selected_protocol == probe.requested_protocols
            if supported:
                state = "supported"
            elif probe.failed_by_server:
                state = "not supported"
            elif probe.error:
                state = f"unknown ({probe.error})"
            else:
                state = f"selected {protocol_name(probe.selected_protocol)}"
            self._print_status(
                f"{probe.name}: {state}",
                self._security_protocol_output_category(probe),
                indent=8,
            )

        if result.response_flags:
            self.ptprint("    Negotiation capabilities", Out.TEXT)
            for flag, name in NEGOTIATION_RESPONSE_FLAGS.items():
                if result.response_flags & flag:
                    self._print_status(name, Out.OK, indent=8)

        self.ptprint("    Standard RDP encryption", Out.TEXT)
        if result.legacy_status == "not_allowed":
            self._print_status(
                "Standard RDP Security is not accepted",
                Out.NOTVULN,
                indent=8,
            )
        elif not result.legacy_probes:
            self._print_status(
                "Encryption methods could not be enumerated",
                Out.TITLE,
                indent=8,
            )
        else:
            levels = {
                probe.encryption_level
                for probe in result.legacy_probes
                if probe.encryption_level is not None
            }
            for legacy_probe in result.legacy_probes:
                method_name = ENCRYPTION_METHOD_NAMES[legacy_probe.requested_method]
                if legacy_probe.accepted is True:
                    status_out = Out.VULN
                    state = "accepted"
                elif legacy_probe.accepted is False:
                    status_out = Out.NOTVULN
                    state = "not accepted"
                else:
                    status_out = Out.TITLE
                    state = f"unknown ({legacy_probe.error})"
                self._print_status(
                    f"{method_name}: {state}",
                    status_out,
                    indent=8,
                )
            for level in sorted(levels):
                assessment = self._encryption_level_assessment(level)
                self._print_status(
                    "Encryption level: "
                    + ENCRYPTION_LEVEL_NAMES.get(level, f"Unknown ({level})"),
                    {
                        "error": Out.ERROR,
                        "warning": Out.WARNING,
                        "unknown": Out.TITLE,
                    }[assessment],
                    indent=8,
                )
        for probe in result.protocol_probes:
            self.ptdebug(probe.summary())

    def _output_capabilities_text(self, result: CapabilityResult) -> None:
        self.ptprint("RDP capabilities", Out.INFO)
        for finding in result.findings:
            if finding.status == "supported":
                status_out = Out.OK
                state = "supported (advertised by server)"
            elif finding.status == "allocated":
                status_out = Out.TITLE
                state = "channel allocated; feature/policy not verified"
            elif finding.status == "not_advertised":
                status_out = Out.WARNING
                state = "not advertised"
            elif finding.status == "not_allocated":
                status_out = Out.WARNING
                state = "channel not allocated"
            elif finding.status == "not_tested":
                status_out = Out.TITLE
                state = f"not tested ({finding.evidence})"
            elif finding.status == "invalid":
                status_out = Out.WARNING
                state = f"invalid ({finding.evidence})"
            else:
                status_out = Out.TITLE
                state = (
                    finding.evidence
                    if finding.evidence.startswith("requires")
                    else f"unknown ({finding.evidence})"
                )
            self._print_status(f"{finding.name}: {state}", status_out)
            self.ptdebug(f"{finding.name}: {finding.evidence}")

        if result.error:
            self.ptdebug(f"Capability probe error: {result.error}")

    def _output_version_text(self, result: RDPVersionResult) -> None:
        self.ptprint("RDP protocol version", Out.INFO)
        if result.status in ("ok", "ambiguous"):
            self._print_status(
                f"Server protocol version: {result.version_name}",
                Out.TITLE,
            )
            if result.status == "ambiguous":
                self._print_status(
                    "Exact RDP version cannot be determined from this shared value",
                    Out.TITLE,
                )
        elif result.status == "unknown":
            self._print_status(
                f"Unrecognized server version: {result.version_name}",
                self._version_output_category(result),
            )
        elif result.status == "unavailable":
            self._print_status(
                "Version is not available before authentication: "
                f"{result.error}",
                self._version_output_category(result),
            )
        else:
            self._print_status(
                f"Version probe failed: {result.error}",
                self._version_output_category(result),
            )

        if result.transport is not None:
            self.ptdebug(f"Basic Settings Exchange transport: {result.transport}")
        if result.source is not None:
            self.ptdebug(f"Version source: {result.source}")

    def _output_os_detection_text(self, result: RDPVersionResult) -> None:
        self.ptprint("OS detection", Out.INFO)
        if result.status in {"ok", "ambiguous"}:
            candidates = self._version_json(result)["typicalWindowsOs"]
            if candidates:
                self._print_status(
                    "Typical Windows OS candidates: " + ", ".join(candidates),
                    Out.TITLE,
                )
            self._print_status(
                "Exact OS cannot be determined from the advertised RDP version alone",
                Out.TITLE,
            )
        elif result.status == "unknown":
            self._print_status(
                f"OS cannot be inferred from unrecognized RDP version: {result.version_name}",
                Out.TITLE,
            )
        else:
            self._print_status(
                "OS detection is unavailable: " + (result.error or "RDP version unavailable"),
                Out.TITLE,
            )

    def _output_ntlminfo_text(self, result: NTLMInfoResult) -> None:
        self.ptprint("RDP NTLM information", Out.INFO)
        if result.status == "ok" and result.info is not None:
            protocol = result.selected_protocol or "unknown protocol"
            self._print_status(
                f"NTLM challenge exposes server information via {protocol}",
                self._ntlm_info_output_category(result),
            )
            for line in self._ntlm_info_output_lines(result.info):
                self.ptprint(f"        {line}", Out.TEXT)
        elif result.status == "empty":
            self._print_status(
                "NTLM challenge was received but no server fields were decoded",
                self._ntlm_info_output_category(result),
            )
        elif result.status == "not_supported":
            detail = f": {result.error}" if result.error else ""
            self._print_status(
                f"NTLM information not available{detail}",
                self._ntlm_info_output_category(result),
            )
        else:
            self._print_status(
                f"NTLM information test failed: {result.error}",
                self._ntlm_info_output_category(result),
            )

        if result.negotiation_probe is not None:
            self.ptdebug(result.negotiation_probe.summary())

    def _output_ssl_text(self, result: SSLResult) -> None:
        self.ptprint("TLS / SSL configuration test", Out.INFO)
        if result.status in ("ok", "weak", "partial"):
            detail = result.selected_tls_version or "unknown TLS version"
            if result.selected_cipher:
                detail = f"{detail}, {result.selected_cipher}"
            self._print_status(
                f"TLS handshake successful ({detail})",
                Out.OK,
            )
            for finding in result.weak_findings:
                self._print_status(finding, Out.VULN)
        else:
            self._print_status(
                f"TLS handshake failed: {result.error}",
                Out.TITLE,
            )

        if result.certificate and result.certificate.parse_error:
            self._print_status(
                f"Certificate parse error: {result.certificate.parse_error}",
                Out.TITLE,
            )

        if result.certificate and result.certificate.subject:
            self.ptdebug(f"Certificate subject: {result.certificate.subject}")
            self.ptdebug(f"Certificate issuer: {result.certificate.issuer}")
            self.ptdebug(f"Certificate notAfter: {result.certificate.not_after}")
            self.ptdebug(
                "Certificate SHA-256: "
                f"{result.certificate.sha256_fingerprint or 'unavailable'}"
            )
        if result.weak_cipher_scan is not None:
            scan = result.weak_cipher_scan
            if scan.status == "complete" and not scan.accepted_ciphers:
                self._print_status(
                    "No locally offerable weak TLSv1.2 cipher "
                    f"accepted ({scan.tested_count} tested)",
                    Out.NOTVULN,
                )
            elif scan.status in {"inconclusive", "unavailable", "truncated"}:
                detail = scan.error or "scan did not complete"
                self._print_status(
                    f"Weak TLSv1.2 cipher scan {scan.status}: {detail}",
                    Out.TITLE,
                )
            self.ptdebug(
                f"Weak TLSv1.2 cipher candidates: {scan.tested_count}; "
                f"accepted: {len(scan.accepted_ciphers)}"
            )
        for probe in result.version_probes:
            status = "supported" if probe.supported else f"not supported ({probe.error})"
            self.ptdebug(f"{probe.version}: {status}")

    def _output_auth_text(self, result: RDPAuthResult) -> None:
        self.ptprint("RDP authentication test", Out.INFO)
        if result.status == "authenticated":
            selected_protocol = protocol_name(result.selected_protocol)
            self._print_status(
                "CredSSP/NTLM authentication succeeded "
                f"({selected_protocol})",
                self._auth_output_category(result),
            )
        elif result.status == "tls_error":
            self._print_status(
                f"Credentials were not used: {result.error}",
                self._auth_output_category(result),
            )
        elif result.status == "missing_credentials":
            self._print_status(
                "AUTH requires both --user and --password",
                Out.TITLE,
            )
        elif result.status == "not_supported":
            self._print_status(
                "CredSSP/NTLM authentication is not supported",
                Out.WARNING,
            )
            if result.error:
                self.ptdebug(result.error)
        elif result.communication_error or result.status == "error":
            self._print_status(
                f"Authentication test failed: {result.error}",
                self._auth_output_category(result),
            )
        else:
            self._print_status(
                "Authentication or RDP session setup failed",
                self._auth_output_category(result),
            )
            if result.error:
                self.ptdebug(result.error)

        if result.tls_verification == "insecure":
            self._print_status(
                "TLS certificate validation was explicitly disabled",
                Out.WARNING,
            )
        if result.certificate_sha256 is not None:
            self.ptdebug(
                "Authentication TLS certificate SHA-256: "
                f"{result.certificate_sha256}"
            )

    def _output_auth_methods_text(self, result: RDPAuthMethodsResult) -> None:
        self.ptprint("RDP authentication methods", Out.INFO)
        if result.note:
            self._print_status(
                result.note,
                Out.WARNING if result.status == "error" else Out.TITLE,
            )

        labels = {
            AuthMechanism.NTLM.value: "Username/password via NTLM",
            AuthMechanism.KERBEROS.value: "Username/password via Kerberos",
        }
        for method in result.methods:
            label = labels.get(method.mechanism, method.mechanism)
            reason = method.reason or method.status.replace("_", " ")
            self._print_status(
                f"{label}: {method.status.replace('_', ' ')} ({reason})",
                self._auth_method_output_category(method),
            )
            attempt = method.attempt
            if attempt is None:
                continue
            connection_timing_ms = (
                attempt.connection_duration_ms
                if attempt.connection_duration_ms is not None
                else attempt.duration_ms
            )
            self.ptdebug(
                f"{label}: phase={attempt.phase.value}, "
                f"outcome={attempt.outcome.value}, "
                f"credentials={attempt.credential_source.value}, "
                f"connection-attempt timing={connection_timing_ms:.1f} ms"
            )
            if attempt.server_error_name or attempt.server_error_hex:
                status_label = (
                    "CredSSP server status"
                    if attempt.server_error_from_credssp
                    else "unverified parsed status"
                )
                self.ptdebug(
                    f"{label}: {status_label}="
                    f"{attempt.server_error_name or attempt.server_error_hex}"
                )
            for evidence in attempt.evidence:
                self.ptdebug(f"{label}: {evidence}")

    def _output_user_enumeration_text(
        self,
        result: UserEnumerationResult,
    ) -> None:
        self.ptprint("RDP user enumeration", Out.INFO)
        self.ptdebug("Scope: RDP CredSSP/NLA username-password authentication via NTLM")
        messages = {
            "enumerable": (
                "Account enumeration was confirmed by distinct account-specific "
                "server responses"
            ),
            "enumerable_partial": (
                "Account enumeration was confirmed, but candidate testing stopped early"
            ),
            "not_observed": (
                "No distinguishable account-enumeration response was observed "
                "within this sample"
            ),
            "blocked": "User-enumeration test was not run",
            "not_applicable": "NTLM-based RDP user enumeration is not applicable",
            "inconclusive": "User-enumeration result is inconclusive",
            "error": "User-enumeration test failed",
        }
        message = messages.get(result.status, f"User-enumeration status: {result.status}")
        if result.reason:
            message = f"{message} ({result.reason})"
        self._print_status(message, self._user_enumeration_output_category(result))
        self.ptdebug(
            f"Baseline attempts: {result.baseline_attempts}; random-invalid "
            f"responses consistent: {result.invalid_baselines_consistent}"
        )
        self.ptdebug(
            f"Wordlist candidates: {result.candidate_count_requested} requested, "
            f"{result.candidate_count_tested} probed, "
            f"{result.candidate_count_baseline_reused} reused from baseline, "
            f"{result.candidate_count_skipped} skipped"
        )

        for login in result.existing_users:
            self._print_status(f"Existing account: {login}", Out.VULN, indent=8)
        if result.non_existing_users:
            self.ptdebug(
                "Non-existing candidates: " + ", ".join(result.non_existing_users)
            )
        for login in result.inconclusive_users:
            self._print_status(
                f"Candidate could not be classified: {login}",
                Out.TITLE,
                indent=8,
            )

    def _output_brute_protection_text(
        self,
        result: RDPBruteProtectionResult,
    ) -> None:
        self.ptprint("RDP password-guessing protections", Out.INFO)
        self.ptdebug("Scope: RDP CredSSP/NLA username-password authentication via NTLM")
        analysis = result.analysis
        messages = {
            "protection_observed": (
                "Blocking or timeout behavior was observed during the bounded "
                "failed-login series; its cause cannot be proven from the wire alone"
            ),
            "not_observed": (
                "Chybějící ochrana před hádáním hesel: no source-wide blocking "
                "was observed "
                f"within {analysis.attempts_performed} tested attempts "
                + (
                    "using supplied credentials"
                    if result.credential_guessing is not None
                    else "against random nonexistent identities; account-specific "
                    "lockout was not established"
                )
            ),
            "response_changed": (
                "Server responses changed during the failed-login series, but the "
                "change does not prove blocking"
            ),
            "slowdown_signal": (
                "A connection-attempt slowdown signal was observed; server load "
                "or network effects cannot be excluded"
            ),
            "insufficient_samples": (
                "The failed-login series was too small to evaluate slowdown"
            ),
            "not_applicable": "NTLM-based password-guessing test is not applicable",
            "inconclusive": "Password-guessing protection result is inconclusive",
            "blocked": "Password-guessing protection test was not run",
            "error": "Password-guessing protection test failed",
        }
        if result.credential_guessing is not None:
            messages["protection_observed"] = (
                "The server blocked authentication during supplied credential attempts"
            )
            messages["insufficient_samples"] = (
                "Too few supplied credential attempts to assess blocking"
            )
        message = messages.get(analysis.status, analysis.status.replace("_", " "))
        if analysis.reason:
            message = f"{message} ({analysis.reason})"
        self._print_status(message, self._brute_protection_output_category(analysis))

        credential_guessing = result.credential_guessing
        if (
            credential_guessing is not None
            and credential_guessing.matched_username is not None
            and credential_guessing.matched_password is not None
        ):
            self._print_status(
                "Valid CredSSP credentials: "
                f"{credential_guessing.matched_username!r} / "
                f"{credential_guessing.matched_password!r}",
                Out.VULN,
            )

        if (
            analysis.status != "blocked"
            and analysis.first_median_ms is not None
            and analysis.last_median_ms is not None
        ):
            ratio = (
                f", ratio {analysis.median_ratio:.2f}x"
                if analysis.median_ratio is not None
                else ""
            )
            self.ptdebug(
                "Connection-attempt timing diagnostic: first median "
                f"{analysis.first_median_ms:.1f} ms, last median "
                f"{analysis.last_median_ms:.1f} ms{ratio}; timing alone does not "
                "prove throttling"
            )

        lockout = analysis.account_lockout
        if lockout.status == "lockout_observed":
            self._print_status(
                "Disposable account lockout was observed"
                + (
                    f" at wrong-password attempt {lockout.locked_at_attempt}"
                    if lockout.locked_at_attempt is not None
                    else ""
                ),
                Out.WARNING,
            )
        elif lockout.status == "not_observed":
            self._print_status(
                "Disposable account remained usable after "
                f"{lockout.bad_attempts_performed} wrong-password attempts",
                Out.OK,
            )
        elif lockout.status != "not_run":
            self._print_status(
                f"Account-lockout test {lockout.status.replace('_', ' ')}"
                + (f": {lockout.reason}" if lockout.reason else ""),
                Out.WARNING if lockout.status == "blocked" else Out.TITLE,
            )

        if result.service_recovery_probe is not None:
            recovery = result.service_recovery_probe
            recovered = recovery.selected_protocol is not None
            self._print_status(
                "RDP negotiation recovered after the authentication series"
                if recovered
                else "RDP negotiation did not recover after the authentication series",
                Out.OK if recovered else Out.ERROR,
            )
        for label, attempt in (
            ("Valid-credential baseline", result.valid_baseline),
            ("Valid-credential final probe", result.valid_final),
        ):
            if attempt is not None:
                self.ptdebug(f"{label}: {attempt.outcome.value}")

    @staticmethod
    def _rate_metrics_summary(metrics: RateProbeMetrics) -> str:
        if metrics.attempted == 0:
            return f"not attempted ({metrics.requested} configured)"
        timing = ""
        if metrics.median_ms is not None:
            timing = f", median {metrics.median_ms:.1f} ms"
        if metrics.p95_ms is not None:
            timing += f", p95 {metrics.p95_ms:.1f} ms"
        failures = ", ".join(
            f"{outcome.replace('_', ' ')}: {count}"
            for outcome, count in metrics.outcome_counts.items()
            if outcome != RateProbeOutcome.ACCEPTED.value and count
        )
        failure_summary = f"; {failures}" if failures else ""
        return (
            f"accepted {metrics.accepted}/{metrics.attempted} attempted "
            f"({metrics.requested} configured){timing}{failure_summary}"
        )

    def _output_rate_limit_text(self, result: RDPConnectionLimitResult) -> None:
        self.ptprint("RDP connection rate limiting", Out.INFO)
        if not result.scenarios:
            detail = f": {result.error}" if result.error else ""
            self._print_status(
                f"Connection rate-limit test {result.status.replace('_', ' ')}{detail}",
                self._rate_limit_output_category(result),
            )
            return

        overall_messages = {
            "limiting_observed": (
                "Connection failures were observed during load and recovery "
                "succeeded; policy limiting cannot be distinguished from capacity "
                "or network effects"
            ),
            "slowdown_observed": (
                "Connection slowdown crossed the configured thresholds; its cause "
                "cannot be determined from the wire response"
            ),
            "behavior_observed": (
                "Connection-pressure behavior was observed, with different results "
                "between scenarios"
            ),
            "not_observed": (
                "Connection limiting was not observed within the configured sample"
            ),
            "possible_ip_block_or_service_impact": (
                "RDP failures persisted after load and cooldown; possible source-IP "
                "blocking or service/network impact"
            ),
            "error": "Connection rate-limit test failed",
            "partial": "Connection rate-limit scenarios produced mixed results",
            "inconclusive": "Connection rate-limit result is inconclusive",
        }
        self._print_status(
            overall_messages.get(result.status, result.status.replace("_", " ")),
            self._rate_limit_output_category(result),
        )

        scenario_categories = {
            "limiting_observed": Out.WARNING,
            "slowdown_observed": Out.WARNING,
            "not_observed": Out.WARNING,
            "impact_persisted": Out.TITLE,
            "error": Out.TITLE,
        }
        for scenario in result.scenarios:
            name = (
                "completed connect/close"
                if scenario.scenario.value == "completed"
                else "held-open connections"
            )
            self._print_status(
                f"{name}: {scenario.verdict.value.replace('_', ' ')}",
                scenario_categories.get(scenario.verdict.value, Out.TITLE),
                indent=8,
            )
            self.ptprint(
                f"            Baseline: {self._rate_metrics_summary(scenario.baseline)}"
            )
            self.ptprint(
                f"            Load:     {self._rate_metrics_summary(scenario.load)}"
            )
            if scenario.control is not None:
                self.ptprint(
                    f"            Control:  {self._rate_metrics_summary(scenario.control)}"
                )
            self.ptprint(
                f"            Recovery: {self._rate_metrics_summary(scenario.recovery)}"
            )
            if scenario.held_open_count:
                self.ptprint(
                    f"            {scenario.held_open_count} client socket handles were "
                    "retained after X.224 acceptance; peer-side liveness snapshot: "
                    f"{scenario.held_alive_count} alive, "
                    f"{scenario.held_closed_count} closed, "
                    f"{scenario.held_liveness_unknown_count} unknown"
                )
            for note in scenario.notes:
                self.ptprint(f"            {note}")

    def _nla_json(self, result: NLAResult) -> dict:
        return {
            "status": result.status,
            "error": result.error,
            "probes": [
                {
                    "name": probe.name,
                    "requestedProtocols": protocol_mask_to_string(probe.requested_protocols),
                    "selectedProtocol": protocol_name(probe.selected_protocol),
                    "failureCode": probe.failure_code,
                    "failureReason": FAILURE_CODES.get(probe.failure_code)
                    if probe.failure_code is not None
                    else None,
                    "error": probe.error,
                    "note": probe.note,
                }
                for probe in result.probes
            ],
        }

    def _rdp_security_json(self, result: RDPSecurityResult) -> dict:
        return {
            "status": result.status,
            "probe": self._negotiation_probe_json(result.probe),
        }

    def _credssp_json(self, result: CredSSPResult) -> dict:
        return {
            "status": result.status,
            "hybridExSupported": result.hybrid_ex_supported,
            "probes": [self._negotiation_probe_json(probe) for probe in result.probes],
        }

    def _rdp_encryption_json(self, result: RDPEncryptionResult) -> dict:
        return {
            "status": result.status,
            "error": result.error,
            "securityProtocols": [
                {
                    **self._negotiation_probe_json(probe),
                    "supported": probe.selected_protocol == probe.requested_protocols,
                }
                for probe in result.protocol_probes
            ],
            "negotiationCapabilities": [
                name
                for flag, name in NEGOTIATION_RESPONSE_FLAGS.items()
                if result.response_flags & flag
            ],
            "standardRdpEncryption": {
                "status": result.legacy_status,
                "serverProtocolVersions": sorted(
                    {
                        SERVER_RDP_VERSION_NAMES.get(
                            probe.server_rdp_version,
                            f"Unknown (0x{probe.server_rdp_version:08x})",
                        )
                        for probe in result.legacy_probes
                        if probe.server_rdp_version is not None
                    }
                ),
                "methods": [
                    {
                        "name": ENCRYPTION_METHOD_NAMES[probe.requested_method],
                        "requestedMethod": probe.requested_method,
                        "accepted": probe.accepted,
                        "selectedMethod": probe.selected_method,
                        "encryptionLevel": probe.encryption_level,
                        "encryptionLevelName": ENCRYPTION_LEVEL_NAMES.get(
                            probe.encryption_level
                        ),
                        "encryptionLevelAssessment": (
                            self._encryption_level_assessment(probe.encryption_level)
                            if probe.encryption_level is not None
                            else None
                        ),
                        "serverRdpVersion": probe.server_rdp_version,
                        "error": probe.error,
                    }
                    for probe in result.legacy_probes
                ],
            },
        }

    def _capabilities_json(self, result: CapabilityResult) -> dict:
        return {
            "status": result.status,
            "error": result.error,
            "findings": [
                {
                    "name": finding.name,
                    "status": finding.status,
                    "evidence": finding.evidence,
                }
                for finding in result.findings
            ],
        }

    def _version_json(self, result: RDPVersionResult) -> dict:
        return {
            "status": result.status,
            "advertisedVersion": result.advertised_version,
            "advertisedVersionHex": (
                f"0x{result.advertised_version:08x}"
                if result.advertised_version is not None
                else None
            ),
            "versionName": result.version_name,
            "typicalWindowsOs": (
                [
                    f"Windows {release}"
                    for release in RDP_5_TO_8_TYPICAL_WINDOWS_RELEASES
                ]
                + [
                    f"Windows Server {release}"
                    for release in RDP_5_TO_8_TYPICAL_SERVER_RELEASES
                ]
                if result.advertised_version == 0x00080004
                else []
            ),
            "exactOsIdentified": False,
            "transport": result.transport,
            "source": result.source,
            "error": result.error,
            "isSupportedVersionList": False,
        }

    def _os_detection_json(self, result: RDPVersionResult) -> dict:
        version = self._version_json(result)
        return {
            "status": "inconclusive" if result.status in {"ok", "ambiguous", "unknown"} else result.status,
            "typicalWindowsOs": version["typicalWindowsOs"],
            "exactOsIdentified": False,
            "advertisedRdpVersion": result.advertised_version,
            "rdpVersionName": result.version_name,
            "source": result.source,
            "error": result.error,
        }

    def _auth_json(self, result: RDPAuthResult) -> dict:
        return {
            "status": result.status,
            "selectedProtocol": protocol_name(result.selected_protocol),
            "sessionEstablished": result.session_established,
            "tlsVerification": result.tls_verification,
            "certificateSha256": result.certificate_sha256,
            "error": result.error,
        }

    @staticmethod
    def _auth_attempt_json(result: FreshAuthAttemptResult | None) -> dict | None:
        if result is None:
            return None
        return {
            "mechanism": result.mechanism.value,
            "credentialKind": result.credential_kind.value,
            "credentialSource": result.credential_source.value,
            "outcome": result.outcome.value,
            "phase": result.phase.value,
            "durationMs": round(result.duration_ms, 3),
            "connectionDurationMs": (
                round(result.connection_duration_ms, 3)
                if result.connection_duration_ms is not None
                else None
            ),
            "selectedProtocol": result.selected_protocol_name,
            "selectedProtocolValue": result.selected_protocol,
            "selectedMechanism": result.selected_mechanism,
            "serverResponseObserved": result.server_response_observed,
            "credsspAuthenticated": result.credssp_authenticated,
            "sessionEstablished": result.session_established,
            "rdpAuthorized": result.rdp_authorized,
            "tlsVerification": (
                result.tls_verification.value
                if result.tls_verification is not None
                else None
            ),
            "certificateSha256": result.certificate_sha256,
            "serverErrorCode": result.server_error_code,
            "serverErrorHex": result.server_error_hex,
            "serverErrorName": result.server_error_name,
            "serverErrorFromCredssp": result.server_error_from_credssp,
            "error": result.error,
            "evidence": list(result.evidence),
        }

    def _auth_methods_json(self, result: RDPAuthMethodsResult) -> dict:
        return {
            "status": result.status,
            "note": result.note,
            "credentialType": "username_password",
            "methods": [
                {
                    "mechanism": method.mechanism,
                    "credentialSource": method.credential_source,
                    "status": method.status,
                    "reason": method.reason,
                    "attempt": self._auth_attempt_json(method.attempt),
                }
                for method in result.methods
            ],
        }

    @staticmethod
    def _semantic_fingerprint_json(fingerprint) -> dict | None:
        if fingerprint is None:
            return None
        return {
            "outcome": fingerprint.outcome,
            "failureStage": fingerprint.failure_stage,
            "ntstatus": fingerprint.ntstatus,
            "serverErrorFromCredssp": fingerprint.server_error_from_credssp,
            "selectedProtocol": fingerprint.selected_protocol,
        }

    def _user_enumeration_json(self, result: UserEnumerationResult) -> dict:
        return {
            "status": result.status,
            "mechanism": "credssp_ntlm",
            "scope": "RDP CredSSP/NLA username-password authentication",
            "reason": result.reason,
            "baselineAttempts": result.baseline_attempts,
            "candidateCountRequested": result.candidate_count_requested,
            "candidateCountTested": result.candidate_count_tested,
            "candidateCountBaselineReused": result.candidate_count_baseline_reused,
            "candidateCountSkipped": result.candidate_count_skipped,
            "invalidBaselinesConsistent": result.invalid_baselines_consistent,
            "knownUserFingerprint": self._semantic_fingerprint_json(
                result.known_user_fingerprint
            ),
            "invalidUserFingerprint": self._semantic_fingerprint_json(
                result.invalid_user_fingerprint
            ),
            "existingUsers": list(result.existing_users),
            "nonExistingUsers": list(result.non_existing_users),
            "inconclusiveUsers": list(result.inconclusive_users),
            "candidates": [
                {
                    "login": candidate.login,
                    "classification": candidate.classification,
                    "baselineReused": candidate.baseline_reused,
                    "durationMs": (
                        round(candidate.duration_ms, 3)
                        if candidate.duration_ms is not None
                        else None
                    ),
                    "fingerprint": self._semantic_fingerprint_json(
                        candidate.fingerprint
                    ),
                }
                for candidate in result.candidates
            ],
            "timingUsedForClassification": False,
        }

    @staticmethod
    def _credential_guessing_json(result: RDPCredentialGuessResult) -> dict:
        return {
            "status": result.status,
            "mechanism": "credssp_ntlm",
            "reason": result.reason,
            "userCandidateCount": result.user_count,
            "passwordCandidateCount": result.password_count,
            "candidatePairCount": result.pair_count,
            "attemptLimit": result.attempt_limit,
            "attemptsPerformed": result.attempts_performed,
            "matchedUserIndex": result.matched_user_index,
            "matchedPasswordIndex": result.matched_password_index,
            "serverBlockObserved": result.server_block_observed,
            "stoppedEarly": result.stopped_early,
        }

    def _brute_protection_json(self, result: RDPBruteProtectionResult) -> dict:
        analysis = result.analysis
        lockout = analysis.account_lockout
        config = result.config
        credential_guessing = result.credential_guessing
        return {
            "status": result.overall_status,
            "seriesStatus": analysis.status,
            "mechanism": "credssp_ntlm",
            "scope": "RDP CredSSP/NLA username-password authentication",
            "identityStrategy": (
                "provided_candidates"
                if credential_guessing is not None
                else "random_nonexistent_identities"
            ),
            "configuredAttempts": (
                config.attempts
                if config is not None
                else credential_guessing.attempt_limit
                if credential_guessing is not None
                else None
            ),
            "interAttemptDelayMs": (
                config.inter_attempt_delay_ms
                if config is not None
                else getattr(self.args, "guess_delay_ms", 100)
                if credential_guessing is not None
                else None
            ),
            "reason": result.overall_reason,
            "seriesReason": analysis.reason,
            "attemptsPerformed": analysis.attempts_performed,
            "credentialAttemptSummary": (
                self._credential_guessing_json(credential_guessing)
                if credential_guessing is not None
                else None
            ),
            "validCredential": (
                {
                    "username": credential_guessing.matched_username,
                    "password": credential_guessing.matched_password,
                }
                if credential_guessing is not None
                and credential_guessing.matched_username is not None
                and credential_guessing.matched_password is not None
                else None
            ),
            "firstMedianMs": analysis.first_median_ms,
            "lastMedianMs": analysis.last_median_ms,
            "medianChangeMs": analysis.median_change_ms,
            "medianRatio": analysis.median_ratio,
            "outcomeChanged": analysis.outcome_changed,
            "timeoutObserved": analysis.timeout_observed,
            "slowdownSignal": analysis.slowdown_signal,
            "earlyStopped": analysis.early_stopped,
            "timingSignalOnly": analysis.status == "slowdown_signal",
            "timingProvesProtection": False,
            "observations": [
                {
                    "index": observation.index,
                    "durationMs": observation.duration_ms,
                    "timedOut": observation.timed_out,
                    "fingerprint": self._semantic_fingerprint_json(
                        observation.fingerprint
                    ),
                }
                for observation in analysis.observations
            ],
            "accountLockout": {
                "status": lockout.status,
                "enabled": (
                    config.account_lockout.enabled if config is not None else False
                ),
                "configuredBadAttempts": (
                    config.account_lockout.bad_attempts
                    if config is not None and config.account_lockout.enabled
                    else None
                ),
                "reason": lockout.reason,
                "badAttemptsPerformed": lockout.bad_attempts_performed,
                "lockedAtAttempt": lockout.locked_at_attempt,
                "baselineFingerprint": self._semantic_fingerprint_json(
                    lockout.baseline_fingerprint
                ),
                "finalFingerprint": self._semantic_fingerprint_json(
                    lockout.final_fingerprint
                ),
            },
            "serviceRecoveryProbe": (
                self._negotiation_probe_json(result.service_recovery_probe)
                if result.service_recovery_probe is not None
                else None
            ),
            "validCredentialBaseline": self._auth_attempt_json(
                result.valid_baseline
            ),
            "validCredentialFinal": self._auth_attempt_json(result.valid_final),
        }

    @staticmethod
    def _rate_metrics_json(metrics: RateProbeMetrics | None) -> dict | None:
        if metrics is None:
            return None
        return {
            "requested": metrics.requested,
            "attempted": metrics.attempted,
            "accepted": metrics.accepted,
            "failures": metrics.failures,
            "outcomeCounts": dict(metrics.outcome_counts),
            "medianMs": metrics.median_ms,
            "p95Ms": metrics.p95_ms,
            "firstFailureAttempt": metrics.first_failure_attempt,
            "complete": metrics.complete,
            "healthy": metrics.healthy,
        }

    def _rate_limit_json(self, result: RDPConnectionLimitResult) -> dict:
        config = result.config
        return {
            "status": result.status,
            "error": result.error,
            "mode": result.mode,
            "probeLayer": result.probe_layer,
            "stoppedAfterCompleted": result.stopped_after_completed,
            "config": (
                {
                    "completedConnections": config.completed_connections,
                    "heldConnections": config.held_connections,
                    "concurrency": config.concurrency,
                    "baselineProbes": config.baseline_probes,
                    "controlProbes": config.control_probes,
                    "recoveryProbes": config.recovery_probes,
                    "holdSeconds": config.hold_seconds,
                    "cooldownSeconds": config.cooldown_seconds,
                    "failureThreshold": config.failure_threshold,
                    "minAttemptsBeforeStop": config.min_attempts_before_stop,
                    "slowdownFactor": config.slowdown_factor,
                    "slowdownAbsoluteMs": config.slowdown_absolute_ms,
                    "minTimingSamples": config.min_timing_samples,
                }
                if config is not None
                else None
            ),
            "scenarios": [
                {
                    "scenario": scenario.scenario.value,
                    "verdict": scenario.verdict.value,
                    "baseline": self._rate_metrics_json(scenario.baseline),
                    "load": self._rate_metrics_json(scenario.load),
                    "control": self._rate_metrics_json(scenario.control),
                    "recovery": self._rate_metrics_json(scenario.recovery),
                    "retainedSocketHandles": scenario.held_open_count,
                    "heldSocketsAlive": scenario.held_alive_count,
                    "heldSocketsClosed": scenario.held_closed_count,
                    "heldSocketLivenessUnknown": (
                        scenario.held_liveness_unknown_count
                    ),
                    "serverLivenessRevalidatedDuringHold": (
                        scenario.server_liveness_revalidated_during_hold
                    ),
                    "earlyStopped": scenario.early_stopped,
                    "safeToContinue": scenario.safe_to_continue,
                    "slowdownObserved": scenario.slowdown_observed,
                    "slowdownRatio": scenario.slowdown_ratio,
                    "cleanupErrors": list(scenario.cleanup_errors),
                    "notes": list(scenario.notes),
                }
                for scenario in result.scenarios
            ],
        }

    def _ntlminfo_json(self, result: NTLMInfoResult) -> dict:
        return {
            "status": result.status,
            "selectedProtocol": result.selected_protocol,
            "error": result.error,
            "negotiationProbe": self._negotiation_probe_json(result.negotiation_probe)
            if result.negotiation_probe is not None
            else None,
            "serverInfo": self._ntlm_info_json(result.info)
            if result.info is not None
            else None,
        }

    def _ntlm_info_json(self, info: RDPNTLMInfo) -> dict:
        return {
            "targetName": info.target_name,
            "netbiosDomainName": info.netbios_domain,
            "netbiosComputerName": info.netbios_computer,
            "dnsDomainName": info.dns_domain,
            "dnsComputerName": info.dns_computer,
            "dnsTree": info.dns_tree,
            "osVersion": info.os_version,
            "serverTime": info.server_time,
            "clockSkewSeconds": info.clock_skew_seconds,
        }

    def _ntlm_info_output_lines(self, info: RDPNTLMInfo) -> list[str]:
        values = (
            ("Target name", info.target_name),
            ("NetBIOS domain/workgroup", info.netbios_domain),
            ("NetBIOS computer name", info.netbios_computer),
            ("DNS domain name", info.dns_domain),
            ("DNS computer name", info.dns_computer),
            ("DNS tree", info.dns_tree),
            ("NTLM OS version (self-reported)", info.os_version),
            ("Server time (NTLM, UTC)", info.server_time),
            (
                "Approximate server clock skew (server minus scanner)",
                f"{info.clock_skew_seconds:+.3f} seconds"
                if info.clock_skew_seconds is not None
                else None,
            ),
        )
        return [f"{label}: {value}" for label, value in values if value is not None]

    def _ssl_json(self, result: SSLResult) -> dict:
        return {
            "status": result.status,
            "selectedProtocol": result.selected_protocol,
            "selectedTlsVersion": result.selected_tls_version,
            "selectedCipher": result.selected_cipher,
            "weakFindings": result.weak_findings,
            "error": result.error,
            "negotiationProbe": self._negotiation_probe_json(result.negotiation_probe)
            if result.negotiation_probe is not None
            else None,
            "certificate": self._certificate_json(result.certificate)
            if result.certificate is not None
            else None,
            "versionProbes": [
                {
                    "version": probe.version,
                    "supported": probe.supported,
                    "selectedCipher": probe.selected_cipher,
                    "error": probe.error,
                }
                for probe in result.version_probes
            ],
            "weakCipherScan": (
                {
                    "status": result.weak_cipher_scan.status,
                    "testedCount": result.weak_cipher_scan.tested_count,
                    "acceptedCiphers": list(
                        result.weak_cipher_scan.accepted_ciphers
                    ),
                    "error": result.weak_cipher_scan.error,
                }
                if result.weak_cipher_scan is not None
                else None
            ),
        }

    def _negotiation_probe_json(self, probe: NegotiationProbe) -> dict:
        return {
            "name": probe.name,
            "requestedProtocols": protocol_mask_to_string(probe.requested_protocols),
            "selectedProtocol": protocol_name(probe.selected_protocol),
            "failureCode": probe.failure_code,
            "responseFlags": probe.response_flags,
            "responseFlagNames": [
                name
                for flag, name in NEGOTIATION_RESPONSE_FLAGS.items()
                if probe.response_flags is not None and probe.response_flags & flag
            ],
            "failureReason": FAILURE_CODES.get(probe.failure_code)
            if probe.failure_code is not None
            else None,
            "error": probe.error,
            "note": probe.note,
        }

    def _certificate_json(self, certificate: CertificateInfo) -> dict:
        return {
            "subject": certificate.subject,
            "issuer": certificate.issuer,
            "serial": certificate.serial,
            "notBefore": certificate.not_before,
            "notAfter": certificate.not_after,
            "dnsNames": certificate.dns_names,
            "ipAddresses": certificate.ip_addresses,
            "expired": certificate.expired,
            "notYetValid": certificate.not_yet_valid,
            "selfSigned": certificate.self_signed,
            "parseError": certificate.parse_error,
            "commonNames": certificate.common_names,
            "sanPresent": certificate.san_present,
            "targetMatchesSan": certificate.target_matches_san,
            "signatureHashAlgorithm": certificate.signature_hash_algorithm,
            "sha256Fingerprint": certificate.sha256_fingerprint,
        }

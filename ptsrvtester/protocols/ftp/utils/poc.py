"""FTP PoC text.

The last reply is the proof. A one-line reply is wrapped in ``**``.
A multiline reply is left as sent, so the caller marks the proving line.
"""
from __future__ import annotations


def _crlf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")


def format_poc(*pairs: tuple[str, str], mark_last: bool = True) -> str:
    """Join Send/Receive exchanges. Empty sends are skipped.

    ``mark_last`` wraps the last one-line reply in ``**``.
    """
    usable = [(send, recv) for send, recv in pairs if send]
    blocks: list[str] = []
    last = len(usable) - 1
    for index, (send, recv) in enumerate(usable):
        send_s = _crlf(str(send))
        if recv in (None, ""):
            recv_s = "(no reply)"
        else:
            recv_s = str(recv).replace("\r\n", "\n").replace("\r", "\n")
            if mark_last and index == last and "**" not in recv_s and "\n" not in recv_s.strip("\n"):
                recv_s = f"**{recv_s.strip()}**"
            recv_s = recv_s.replace("\n", "\r\n")
        blocks.append(f"Send:\r\n{send_s}\r\n\r\nReceive:\r\n{recv_s}")
    return "\r\n\r\n".join(blocks)


def format_fileenum_exchange(pairs: list[tuple[str, str]], *, indent: str = "") -> str:
    """One line for Send and one for Receive. A blank line separates findings.

    ``Send:`` is padded so the command starts in the same column as the reply.
    """
    blocks: list[str] = []
    for send, recv in pairs:
        if not send:
            continue
        reply = "(no reply)" if recv in (None, "") else str(recv)
        send_s = " ".join(str(send).replace("\r", " ").replace("\n", " ").split())
        recv_s = " ".join(reply.replace("\r", " ").replace("\n", " ").split())
        blocks.append(f"{indent}Send:    {send_s}\r\n{indent}Receive: {recv_s}")
    return "\r\n\r\n".join(blocks)


def _access_poc_path(path: str) -> str:
    """Absolute directory path for the PoC. Root stays ``/``; other paths have no trailing slash."""
    text = (path or "/").strip().replace("\\", "/") or "/"
    if not text.startswith("/"):
        text = "/" + text
    while "//" in text:
        text = text.replace("//", "/")
    if len(text) > 1:
        text = text.rstrip("/")
    return text or "/"


def format_access_poc(rows: list[tuple[str, list[str], tuple]]) -> str:
    """One ``Directory:`` block per writable path, then the exchanges that prove that write."""
    sections: list[tuple[str, list[tuple[str, str]]]] = []
    for path, forms, proofs in rows:
        if not forms:
            continue
        pairs: list[tuple[str, str]] = []
        for item in proofs:
            if len(item) >= 3:
                send, recv = item[-2], item[-1]
            elif len(item) == 2:
                send, recv = item
            else:
                continue
            if send:
                pairs.append((str(send), str(recv or "(no reply)")))
        sections.append((_access_poc_path(path), pairs))
    if not sections:
        return ""
    last_with_pairs = max((index for index, (_path, pairs) in enumerate(sections) if pairs), default=-1)
    blocks: list[str] = []
    for index, (path, pairs) in enumerate(sections):
        block = f"Directory: {path}"
        if pairs:
            body = format_poc(*pairs, mark_last=(index == last_with_pairs))
            if body:
                block += "\r\n\r\n" + body
        blocks.append(block)
    return "\r\n\r\n".join(blocks)


def format_pasvport_poc(
    connections: int,
    low_command: str,
    low_reply: str,
    low_port: int,
    high_command: str,
    high_reply: str,
    high_port: int,
    span: int,
) -> str:
    """Passive port range proof: how many connections, then the low and high ports."""

    def block(title: str, command: str, reply: str, port: int) -> str:
        reply_s = str(reply).replace("\r\n", "\n").replace("\r", "\n").strip("\n")
        lines = [line for line in reply_s.split("\n") if line.strip()] or ["(no reply)"]
        body = [f"  {command}", f"  Receive: {lines[0]}"]
        body.extend(f"  {line}" for line in lines[1:])
        body.append(f"  Port **{port}**")
        return title + "\r\n" + "\r\n".join(body)

    return "\r\n".join(
        (
            f"Connection count: {connections}",
            block("Lowest port offered during the test", low_command, low_reply, low_port),
            block("Highest port offered during the test", high_command, high_reply, high_port),
            f"Range: **{span}** open ports",
        )
    )


def format_brute_poc(first: tuple[tuple[str, str], ...], last: tuple[tuple[str, str], ...], following: int) -> str:
    """First authorization exchange, how many came after it, and the last of those."""
    first_body = format_poc(*first)
    if following <= 0:
        return "First request to authorization:\r\n" + first_body
    last_body = format_poc(*last)
    return (
        "First request to authorization:\r\n"
        f"{first_body}\r\n\r\n"
        f"Send next {following} request to authorization\r\n\r\n"
        f"Last request to authorization from {following} requests\r\n"
        f"{last_body}"
    )

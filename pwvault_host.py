#!/usr/bin/env python3
"""Chrome native-messaging host for the pwvault browser extension.

Chrome starts this process when the extension connects, speaks length-prefixed JSON over
stdin/stdout, and closes the pipe when the extension disconnects. The vault is unlocked in this
process only, and locks (the process exits) after IDLE_SECONDS without a request. Passwords are
only returned for an entry whose URL matches the page the extension is filling.
"""

import json
import select
import struct
import sys
import time
import urllib.parse
from pathlib import Path

import pwvault
from pwvault import DEFAULT_VAULT, Vault, VaultError

IDLE_SECONDS = 5 * 60
MAX_MESSAGE = 1024 * 1024  # Chrome's own limit for messages to the host


def page_host(url: str) -> str | None:
    """The host of a page we may fill: https, or http on localhost. None for anything else."""
    try:
        u = urllib.parse.urlsplit(url)
        host = (u.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not host:
        return None
    if u.scheme == "https" or (u.scheme == "http" and host in ("localhost", "127.0.0.1")):
        return host
    return None


def entry_matches(entry_url: str, host: str) -> bool:
    """True if the entry's URL is this host or a parent domain of it (login.example.com <- example.com)."""
    if not entry_url:
        return False
    if "://" not in entry_url:
        entry_url = "https://" + entry_url
    try:
        eh = (urllib.parse.urlsplit(entry_url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not eh or "." not in eh and eh != "localhost":
        return False  # a bare label like "com" would match everything under it
    return host == eh or host.endswith("." + eh)


def has_totp(entry) -> bool:
    try:
        return pwvault.entry_totp(entry) is not None
    except VaultError:
        return False


class Host:
    def __init__(self, vault_path: Path = DEFAULT_VAULT):
        self.vault_path = vault_path
        self.vault: Vault | None = None

    def handle(self, req: dict) -> dict:
        kind = req.get("type")
        try:
            method = getattr(self, f"do_{kind}", None) if isinstance(kind, str) else None
            if method is None:
                return {"ok": False, "error": "Unknown request."}
            return {"ok": True, **method(req)}
        except VaultError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:  # never let one bad request kill the host or leak a traceback
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def do_status(self, req):
        return {"unlocked": self.vault is not None, "vault": str(self.vault_path)}

    def do_unlock(self, req):
        password, keyfile = req.get("password"), req.get("keyfile") or None
        if not isinstance(password, str) or (keyfile is not None and not isinstance(keyfile, str)):
            raise VaultError("Bad unlock request.")
        self.vault = Vault.open(self.vault_path, password, Path(keyfile).expanduser() if keyfile else None)
        return {"unlocked": True}

    def do_lock(self, req):
        self.vault = None
        return {"unlocked": False}

    def _unlocked(self) -> Vault:
        if self.vault is None:
            raise VaultError("Vault is locked.")
        return self.vault

    def _entry_for(self, req):
        """The requested entry, only if it belongs to the page the request came from."""
        vault = self._unlocked()
        host = page_host(str(req.get("url", "")))
        if host is None:
            raise VaultError("Fill only works on https pages.")
        for e in vault.kp.entries:
            if str(e.uuid) == req.get("entry") and not vault.in_recycle_bin(e):
                if not entry_matches(e.url or "", host):
                    raise VaultError("That entry is not for this site.")
                return e
        raise VaultError("Entry not found.")

    def do_matches(self, req):
        vault = self._unlocked()
        host = page_host(str(req.get("url", "")))
        if host is None:
            return {"entries": []}
        found = [e for e in vault.kp.entries
                 if not vault.in_recycle_bin(e) and entry_matches(e.url or "", host)]
        found.sort(key=lambda e: (e.title or "").lower())
        return {"entries": [{"id": str(e.uuid), "title": e.title or "", "username": e.username or "",
                             "totp": has_totp(e)} for e in found]}

    def do_credentials(self, req):
        e = self._entry_for(req)
        return {"username": e.username or "", "password": e.password or ""}

    def do_totp(self, req):
        e = self._entry_for(req)
        t = pwvault.entry_totp(e)
        if t is None:
            raise VaultError("This entry has no 2FA secret.")
        code, seconds = pwvault.totp_code(t)
        return {"code": code, "seconds": seconds}


def read_message(stream) -> dict | None:
    head = stream.read(4)
    if len(head) < 4:
        return None
    (n,) = struct.unpack("=I", head)
    if n > MAX_MESSAGE:
        return None
    body = stream.read(n)
    if len(body) < n:
        return None
    msg = json.loads(body)
    return msg if isinstance(msg, dict) else {}


def write_message(stream, msg: dict) -> None:
    data = json.dumps(msg).encode()
    stream.write(struct.pack("=I", len(data)) + data)
    stream.flush()


def main() -> int:
    host = Host()
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    last = time.monotonic()
    while True:
        wait = IDLE_SECONDS - (time.monotonic() - last)
        if wait <= 0 or not select.select([stdin], [], [], wait)[0]:
            return 0  # idle: exiting drops the unlocked vault
        try:
            req = read_message(stdin)
        except (ValueError, struct.error):
            return 1
        if req is None:
            return 0
        last = time.monotonic()
        reply = host.handle(req)
        reply["id"] = req.get("id")
        write_message(stdout, reply)


if __name__ == "__main__":
    sys.exit(main())

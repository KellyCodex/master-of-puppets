"""Protects the master itself: a passcode, sealed memory, private files and no redirects.

The seal's key is kept outside this folder, so someone who can only change files here can't
forge it. It can't stop a program that already runs as you. Nothing on the same computer can.
"""
import contextlib
import getpass
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time
import urllib.request
from pathlib import Path

TRIES, LOCKED_FOR = 5, 15 * 60


def private(path):
    """Lets only the current user open a file."""
    try:
        if os.name == "nt":
            subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"], capture_output=True, check=True)
            try:
                with open(path, "rb"):
                    pass
            except OSError:  # never lock the owner out
                subprocess.run(["icacls", str(path), "/reset"], capture_output=True)
                return False
        else:
            os.chmod(path, 0o600)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def key_folder(home):
    """The real one keeps its key in your user folder. Demos and tests keep theirs beside them."""
    return Path.home() / ".master-of-puppets" if Path(home).resolve() == Path.cwd().resolve() else Path(home) / ".key"


class Seal:
    def __init__(self, home):
        self.file = key_folder(home) / hashlib.sha256(str(Path(home).resolve()).lower().encode()).hexdigest()[:16]
        self.new = not self.file.exists()
        if self.new:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            self.file.touch()
            private(self.file)
            self.file.write_text(secrets.token_hex(32))
        self.key = bytes.fromhex(self.file.read_text().strip())

    def sign(self, name, data):
        body = json.dumps(data, sort_keys=True).encode()
        return hmac.new(self.key, name.encode() + b"\0" + body, hashlib.sha256).hexdigest()

    def load(self, path, default):
        """Returns (data, trusted). A file from before seals existed is accepted once, on first use."""
        path = Path(path)
        if not path.exists():
            return default, self.new
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeError):
            return default, False
        if isinstance(raw, dict) and set(raw) == {"seal", "data"}:
            return raw["data"], hmac.compare_digest(str(raw["seal"]), self.sign(path.name, raw["data"]))
        return raw, self.new

    def save(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        spare = path.with_suffix(".tmp")
        spare.write_text(json.dumps({"seal": self.sign(path.name, data), "data": data}, indent=1), encoding="utf-8")
        os.replace(spare, path)  # a crash can't leave half a file


def hashed(code, salt):
    return hashlib.scrypt(code.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()


def set_passcode(state, code):
    if len(code) < 8:
        raise ValueError("Use at least 8 characters.")
    salt = secrets.token_hex(16)
    state["passcode"] = {"salt": salt, "hash": hashed(code, salt), "wrong": 0, "locked_until": 0}


def check_passcode(state, code, now=None):
    """Returns (right or not, what to say). Five wrong tries lock it for 15 minutes."""
    now, p = now or time.time(), state["passcode"]
    if now < p["locked_until"]:
        return False, f"Locked for {round((p['locked_until'] - now) / 60) or 1} more minutes."
    if hmac.compare_digest(hashed(code, p["salt"]), p["hash"]):
        p["wrong"] = 0
        return True, ""
    p["wrong"] += 1
    if p["wrong"] >= TRIES:
        p.update(wrong=0, locked_until=now + LOCKED_FOR)
        state.setdefault("lockouts", []).append(int(now))
        return False, "Too many wrong tries. Locked for 15 minutes."
    return False, "That isn't it."


class Busy(RuntimeError):
    pass


@contextlib.contextmanager
def one_at_a_time(home, wait=20):
    """Stops a check, a menu and a Slack click from overwriting each other's changes."""
    file, end = Path(home) / ".puppetmaster" / "busy", time.time() + wait
    file.parent.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            os.close(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            break
        except FileExistsError:
            try:
                if time.time() - file.stat().st_mtime > 600:  # left behind by a crash
                    file.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
        except PermissionError:  # Windows, while another copy is deleting it
            pass
        if time.time() > end:
            raise Busy
        time.sleep(0.2)
    try:
        yield
    finally:
        file.unlink(missing_ok=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry our keys to wherever it points."""
    def redirect_request(self, *args):
        return None


direct = urllib.request.build_opener(NoRedirect)

"""purple licensing for Python apps and tools: activation, offline checks with signed replies, free trials, floating
seats, offline activation, update checks and a Beta toggle. It behaves exactly like every other purple SDK.

    from usepurple import Purple

    purple = Purple(product_id="prod_...", public_keys=["YOUR_PUBLIC_KEY"], app_version="2.4.0")
    state = purple.check()                  # at launch: online if possible, the saved reply if not
    if not state.valid:
        show_license_window(state.reason, state.message)

Nothing raises for an ordinary "no" (a wrong key, no network, an expired license): it's all in the returned
LicenseState. Calls block, so run them off your UI thread. Python 3.9 and later; no required dependencies (the
`cryptography` package is used for signatures when it's installed, and a built-in checker when it isn't).
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import platform as _platform
import re
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol

from . import _chacha, _ed25519

__version__ = "1.3.1"
__all__ = [
    "Purple", "LicenseState", "License", "Reason", "Outcome", "Usage", "UsageResult", "Bundle", "Update", "UpdateFile", "UpdateCheck",
    "Store", "FileStore", "MemoryStore", "verify_signature", "decode_payload", "device_id_for", "raw_machine_id",
    "managed_license_key", "open_sealed", "integrity_report", "vm_classify", "vm_report", "compare_versions",
    "is_strict_checkpoint", "debugger_attached",
]

def _reveal(hex_text: str) -> str:
    k = (0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15)
    return bytes(b ^ k[i % len(k)] ^ ((i * 47) & 0xFF) for i, b in enumerate(bytes.fromhex(hex_text))).decode("utf-8")


_API = _reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f")
_LICENSES = _reveal("74b8c8abec5036a287bf9e06df")
_TRIALS = _reveal("74b8c8abf44b3ca685bfd40684387ea0")
_UPDATES = _reveal("74b8c8abf54931a69da988")
_DEVICE = _reveal("2bbb8bf4ec5c78a38cba921695747ae591")
_CHECKPOINT = _reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa")
DEFAULT_API = _API
_DAY_MS = 86_400_000
_UNREACHABLE = "Couldn't reach the license server. Check your internet connection and try again."


class Reason(str, Enum):
    """Why a license isn't valid. The same names as every purple SDK; it's a str, so it compares to "no_license"."""

    NO_LICENSE = "no_license"
    NOT_ACTIVATED = "not_activated"
    EXPIRED = "expired"
    DISABLED = "disabled"
    WRONG_PRODUCT = "wrong_product"
    WRONG_DEVICE = "wrong_device"
    OFFLINE_TOO_LONG = "offline_too_long"
    CLOCK_CHANGED = "clock_changed"
    BAD_SIGNATURE = "bad_signature"
    NO_SEATS = "no_seats"
    WRONG_VERSION = "wrong_version"
    NO_LAUNCHES = "no_launches"
    ACTIVATION_LIMIT = "activation_limit"
    TAMPERED = "tampered"
    VM_LIMIT = "vm_limit"
    SERVER = "server"

    def __str__(self) -> str:
        return self.value


_FROM_CODE = {
    "key_not_found": Reason.NO_LICENSE, "instance_not_found": Reason.NOT_ACTIVATED, "disabled": Reason.DISABLED,
    "expired": Reason.EXPIRED, "wrong_version": Reason.WRONG_VERSION, "no_launches": Reason.NO_LAUNCHES,
    "activation_limit": Reason.ACTIVATION_LIMIT, "no_seats": Reason.NO_SEATS,
    "tampered": Reason.TAMPERED, "vm_limit": Reason.VM_LIMIT,
}


def _reason_for(code: Any, fallback: Reason) -> Reason:
    return _FROM_CODE.get(code, fallback) if isinstance(code, str) else fallback


@dataclass
class License:
    """What purple signed about the license. Every field, including ones this version doesn't know, is in `raw`."""

    raw: Dict[str, Any]

    def __getattr__(self, name: str) -> Any:
        if name == "raw":
            raise AttributeError(name)
        return self.raw.get(name)

    @property
    def product_id(self) -> str: return str(self.raw.get("product_id") or "")
    @property
    def status(self) -> str: return str(self.raw.get("status") or "")
    @property
    def valid(self) -> bool: return self.raw.get("valid") is True
    @property
    def trial(self) -> bool: return self.raw.get("trial") is True
    @property
    def floating(self) -> bool: return self.raw.get("floating") is True
    @property
    def features(self) -> List[str]:
        f = self.raw.get("features")
        return [x for x in f if isinstance(x, str)] if isinstance(f, list) else []


@dataclass
class LicenseState:
    valid: bool
    """Use the paid features."""
    reason: Optional[Reason] = None
    """Why not, when valid is False."""
    message: Optional[str] = None
    """purple's own words, to show the person."""
    offline: bool = False
    """This answer came from the saved reply, not from purple just now."""
    license: Optional[License] = None
    valid_until: Optional[_dt.datetime] = None
    """When the saved reply stops working without going online."""
    license_key: Optional[str] = None
    registration_url: Optional[str] = None
    """Where to send the person if their key has to be registered first."""
    error_code: Optional[str] = None
    """purple's stable code when it refused this request just now (key_not_found, instance_not_found, expired,
    wrong_version, no_seats, ...). The message may be reworded; codes don't change."""


@dataclass
class Outcome:
    ok: bool
    message: Optional[str] = None


@dataclass
class Usage:
    limit: Optional[int] = None
    used: int = 0
    left: Optional[int] = None
    resets_at: Optional[_dt.datetime] = None


@dataclass
class Bundle:
    id: str
    name: str = ""
    tier_id: str = ""
    tier: str = ""


@dataclass
class UsageResult:
    ok: bool
    error_code: Optional[str] = None
    message: Optional[str] = None
    usage: Usage = field(default_factory=Usage)


@dataclass
class UpdateFile:
    url: str
    filename: str
    size: int
    sha256: str
    ed_signature: Optional[str] = None
    platform: Optional[str] = None
    arch: Optional[str] = None
    min_os: Optional[str] = None


@dataclass
class Update:
    version: str
    build: Optional[str]
    channel: str
    released_at: str
    notes: str
    notes_html: str
    install: str
    """"in_app": download and install it. "manual": open page_url or the file for the person."""
    page_url: Optional[str]
    critical: bool
    """The person must update before using the app again."""
    file: Optional[UpdateFile]


@dataclass
class UpdateCheck:
    available: bool
    update: Optional[Update]
    channel: str
    beta_allowed: bool
    """Show the Beta toggle only when this is True."""
    blocked: Optional[Dict[str, str]] = None
    """A newer version the key doesn't cover: version, reason and a message to show (for example, to renew)."""
    error: Optional[str] = None


# --------------------------------------------------------------------------------------------------------------------
# Saving

class Store(Protocol):
    def read(self) -> Optional[str]: ...
    def write(self, text: str) -> None: ...
    def remove(self) -> None: ...


class FileStore:
    """One JSON file, readable only by this user."""

    def __init__(self, path: "str | os.PathLike[str]") -> None:
        self.path = Path(path)

    def read(self) -> Optional[str]:
        try:
            return self.path.read_text("utf-8")
        except OSError:
            return None

    def write(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, self.path)

    def remove(self) -> None:
        try:
            self.path.unlink()
        except OSError:
            pass


class MemoryStore:
    """Keeps everything in memory (tests, or apps that save state themselves)."""

    def __init__(self) -> None:
        self.text: Optional[str] = None

    def read(self) -> Optional[str]: return self.text
    def write(self, text: str) -> None: self.text = text
    def remove(self) -> None: self.text = None


def _empty() -> Dict[str, Any]:
    return {"v": 1, "license_key": None, "instance_id": None, "payload": None, "signature": None, "latest_seen": None, "beta": False, "beta_allowed": None}


def _default_store(product_id: str) -> FileStore:
    home = Path.home()
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    elif sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    return FileStore(base / "purple" / (re.sub(r"[^\w.-]", "_", product_id) + ".json"))


# --------------------------------------------------------------------------------------------------------------------
# Signatures, time and the device

def _b64url(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _is_signing_key(k: Any) -> bool:
    if not isinstance(k, str):
        return False
    t = k.strip().replace("-", "+").replace("_", "/").rstrip("=")
    try:
        return len(base64.b64decode(t + "=" * (-len(t) % 4), validate=True)) == 32
    except ValueError:
        return False


def _ed_verify(key: bytes, message: bytes, sig: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
            return True
        except Exception:
            return False
    except ImportError:
        return _ed25519.verify(key, message, sig)


_KEPT_REFUSALS = ("disabled", "expired", "wrong_version", "no_launches", "tampered", "vm_limit")


def compare_versions(a: str, b: str) -> int:
    def split(v: str):
        t = re.sub(r"^v", "", str(v).strip(), flags=re.I)
        main, _, pre = t.partition("-")
        return [x.strip() for x in re.split(r"[.+_]", main)], (pre.split(".") if pre else None)

    def part(x: Optional[str], y: Optional[str]) -> int:
        xs, ys = "0" if x is None else x, "0" if y is None else y
        xn, yn = re.fullmatch(r"\d+", xs) is not None, re.fullmatch(r"\d+", ys) is not None
        if xn and yn:
            xi, yi = int(xs), int(ys)
            return (xi > yi) - (xi < yi)
        if xn != yn:
            return 1 if xn else -1
        return (xs > ys) - (xs < ys)

    am, ap = split(a)
    bm, bp = split(b)
    for i in range(max(len(am), len(bm))):
        d = part(am[i] if i < len(am) else None, bm[i] if i < len(bm) else None)
        if d:
            return d
    if ap is None and bp is None:
        return 0
    if ap is None:
        return 1
    if bp is None:
        return -1
    for i in range(max(len(ap), len(bp))):
        if i >= len(ap):
            return -1
        if i >= len(bp):
            return 1
        d = part(ap[i], bp[i])
        if d:
            return d
    return 0


def verify_signature(payload: str, signature: str, public_keys: Iterable[str]) -> bool:
    """True if `signature` (base64url) is a valid Ed25519 signature of `payload` by one of `public_keys` (base64, raw
    32 bytes)."""
    try:
        sig = _b64url(signature)
    except Exception:
        return False
    if len(sig) != 64:
        return False
    for k in public_keys:
        try:
            raw = _b64url(k)
        except Exception:
            continue
        if len(raw) == 32 and _ed_verify(raw, payload.encode("utf-8"), sig):
            return True
    return False


def decode_payload(payload: str) -> Optional[License]:
    """The signed license inside a payload (base64url JSON)."""
    try:
        raw = json.loads(_b64url(payload).decode("utf-8"))
        return License(raw) if isinstance(raw, dict) else None
    except Exception:
        return None


def device_id_for(product_id: str, machine_id: str) -> str:
    """The same on every purple SDK."""
    return hashlib.sha256(f"{_DEVICE}{product_id}:{machine_id.strip().lower()}".encode("utf-8")).hexdigest()


def raw_machine_id() -> str:
    """The machine's own id: the Mac's IOPlatformUUID, Windows' MachineGuid, or Linux's /etc/machine-id."""
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            if m:
                return m.group(1)
        elif sys.platform == "win32":
            import winreg  # type: ignore
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return str(winreg.QueryValueEx(k, "MachineGuid")[0])
        else:
            for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                try:
                    v = Path(p).read_text().strip()
                    if v:
                        return v
                except OSError:
                    pass
    except Exception:
        pass
    return f"host:{socket.gethostname()}"


# --------------------------------------------------------------------------------------------------------------------
# Business deployment: a key set by IT. The same places, in the same order, in every purple SDK.

def _clean_key(v: Any) -> Optional[str]:
    t = str(v or "").strip()
    return t if 4 <= len(t) <= 200 and not re.search(r"\s", t) else None


def managed_license_key(product_id: str, *, bundle_id: Optional[str] = None, vendor: Optional[str] = None,
                        app_name: Optional[str] = None, state_dir: "Optional[str | os.PathLike[str]]" = None) -> Optional[str]:
    """The license key IT set for this app on this computer, or None. The first of: the Mac's managed preferences for
    `bundle_id` (key LicenseKey); Windows' HKLM, then HKCU, SOFTWARE\\Policies\\<vendor>\\<app_name> (value LicenseKey);
    the PURPLE_LICENSE_KEY environment variable; a <product_id>.license-key file in `state_dir`, then in /etc/purple
    (Mac and Linux) or %ProgramData%\\purple (Windows)."""
    if sys.platform == "darwin" and bundle_id:
        import plistlib
        try:
            user = os.environ.get("USER") or Path.home().name
        except Exception:
            user = ""
        for p in ([Path("/Library/Managed Preferences") / user / f"{bundle_id}.plist"] if user else []) + [Path("/Library/Managed Preferences") / f"{bundle_id}.plist"]:
            try:
                with open(p, "rb") as f:
                    v = _clean_key(plistlib.load(f).get("LicenseKey"))
                if v:
                    return v
            except Exception:
                pass
    if sys.platform == "win32" and vendor and app_name:
        try:
            import winreg  # type: ignore
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    with winreg.OpenKey(hive, f"SOFTWARE\\Policies\\{vendor}\\{app_name}") as k:
                        v = _clean_key(winreg.QueryValueEx(k, "LicenseKey")[0])
                    if v:
                        return v
                except OSError:
                    pass
        except ImportError:
            pass
    v = _clean_key(os.environ.get("PURPLE_LICENSE_KEY"))
    if v:
        return v
    name = re.sub(r"[^\w.-]", "_", product_id) + ".license-key"
    system = Path(os.environ.get("ProgramData") or "C:\\ProgramData") / "purple" if sys.platform == "win32" else Path("/etc/purple")
    for d in ([Path(state_dir)] if state_dir else []) + [system]:
        try:
            v = _clean_key((d / name).read_text("utf-8"))
            if v:
                return v
        except OSError:
            pass
    return None


def _parse_time(s: Optional[str]) -> Optional[int]:
    """Milliseconds since 1970 for an ISO 8601 time."""
    if not s:
        return None
    try:
        t = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$", s)
        if not m:
            return None
        t = _dt.datetime.fromisoformat(m.group(1) + "." + (m.group(2) or "0")[:6].ljust(6, "0") + ((m.group(3) or "Z").replace("Z", "+00:00")))
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.timezone.utc)
    return int(round(t.timestamp() * 1000))


def _format_time(ms: int) -> str:
    t = _dt.datetime.fromtimestamp(ms / 1000, tz=_dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


# --------------------------------------------------------------------------------------------------------------------

_INTEGRITY: Dict[str, str] = {}


def _sha256_file(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def integrity_report(exe: Optional[str] = None, code_file: Optional[str] = None) -> Optional[str]:
    """Tamper checks: this app's own code signature as one short JSON string, worked out once per run.
    {"os","signed","signer","sha256"}; signed is None when it can't be told (Linux, or the system tool is missing)."""
    path = exe or (sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0] or sys.executable))
    memo = f"{path}\n{code_file or ''}"
    if memo in _INTEGRITY:
        return _INTEGRITY[memo]
    signed: Optional[bool] = None
    signer: Optional[str] = None
    digest: Optional[str] = None
    try:
        if sys.platform == "darwin":
            m = re.match(r"^(.*?\.app)/", path)
            target = m.group(1) if m else path
            v = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", target], capture_output=True, text=True, timeout=30)
            signed = True if v.returncode == 0 else False if v.returncode in (1, 3) else None
            if signed:
                d = subprocess.run(["/usr/bin/codesign", "-dv", "--verbose=2", target], capture_output=True, text=True, timeout=30)
                t = re.search(r"^TeamIdentifier=(.+)$", d.stderr + d.stdout, re.M)
                signer = t.group(1).strip() if t and t.group(1).strip() != "not set" else None
        elif sys.platform == "win32":
            q = path.replace("'", "''")
            r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                f"$s = Get-AuthenticodeSignature -LiteralPath '{q}'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject"],
                               capture_output=True, text=True, timeout=30, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            lines = [x.strip() for x in r.stdout.splitlines()] + ["", ""]
            signed = True if lines[0] in ("Valid", "NotTrusted") else False if lines[0] in ("NotSigned", "HashMismatch") else None
            cn = re.search(r'CN=("[^"]+"|[^,]+)', lines[1]) if signed else None
            signer = cn.group(1).strip('"').strip() if cn else None
    except (OSError, subprocess.SubprocessError):
        signed, signer = None, None
    digest = _sha256_file(path)
    code = _sha256_file(code_file) if code_file else None
    os_name = {"darwin": "darwin", "win32": "win32"}.get(sys.platform, "linux" if sys.platform.startswith("linux") else sys.platform)
    report: Dict[str, Any] = {"v": 1, "os": os_name, "signed": signed, "signer": signer, "sha256": digest}
    if code:
        report["code"] = code
    out = json.dumps(report)
    _INTEGRITY[memo] = out
    return out


_VM_PATTERNS = (
    ((" vmware",), "vmware"),
    ((" virtualbox", " innotek"), "virtualbox"),
    ((" parallels",), "parallels"),
    ((" qemu",), "qemu"),
    ((" kvm ",), "kvm"),
    ((" xen ", " hvm domu "), "xen"),
    ((" bochs",), "bochs"),
    ((" bhyve",), "bhyve"),
    ((" virtualmac",), "apple"),
    ((" microsoft corporation virtual machine ",), "hyperv"),
    ((" amazon ec2 ",), "amazon"),
    ((" google compute engine ",), "google"),
    ((" digitalocean",), "digitalocean"),
    ((" openstack",), "openstack"),
    ((" goldfish ", " ranchu ", " sdk gphone"), "android_emulator"),
)


def vm_classify(vendor: str, product: str, hypervisor: bool) -> str:
    text = " " + " ".join(re.sub(r"[^a-z0-9]+", " ", f"{vendor or ''} {product or ''}".lower()).split()) + " "
    for needles, name in _VM_PATTERNS:
        if any(n in text for n in needles):
            return name
    return "other" if hypervisor else ""


_VM: List[Optional[str]] = []


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def _vm_inputs() -> "tuple[str, str, bool]":
    if sys.platform == "darwin":
        def sysctl(name: str) -> str:
            try:
                return subprocess.run(["/usr/sbin/sysctl", "-n", name], capture_output=True, text=True, timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                return ""
        return "", sysctl("hw.model"), sysctl("kern.hv_vmm_present") == "1"
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as k:
                def value(name: str) -> str:
                    try:
                        return str(winreg.QueryValueEx(k, name)[0])
                    except OSError:
                        return ""
                return value("SystemManufacturer"), value("SystemProductName"), False
        except (OSError, ImportError):
            return "", "", False
    dmi = "/sys/class/dmi/id/"
    vendor = " ".join(x for x in (_read_text(dmi + "sys_vendor"), _read_text(dmi + "board_vendor"), _read_text("/sys/hypervisor/type")) if x)
    flags = next((line for line in _read_text("/proc/cpuinfo").splitlines() if line.startswith("flags")), "")
    return vendor, _read_text(dmi + "product_name"), " hypervisor" in f" {flags} "


def vm_report() -> Optional[str]:
    if not _VM:
        try:
            vendor, product, hypervisor = _vm_inputs()
            _VM.append(vm_classify(vendor, product, hypervisor) or None)
        except Exception:
            _VM.append(None)
    return _VM[0]


def open_sealed(device_secret: str, instance_id: str, sealed: Dict[str, Any]) -> str:
    """Opens protected content: ChaCha20-Poly1305 with the copy's secret, bound to its instance ID. Raises ValueError."""
    if sealed.get("alg") != "chacha20-poly1305":
        raise ValueError("unknown sealing")
    d = lambda v: base64.urlsafe_b64decode(str(v) + "=" * (-len(str(v)) % 4))
    return _chacha.open_sealed(d(device_secret), d(sealed["nonce"]), d(sealed["data"]), instance_id.encode()).decode("utf-8")


def is_strict_checkpoint(product_id: str, app_version: str, seed: str, name: str) -> bool:
    return hashlib.sha256(f"{_CHECKPOINT}{product_id}:{app_version}:{seed}:{name}".encode("utf-8")).digest()[0] < 128


def debugger_attached() -> bool:
    if sys.gettrace() is not None:
        return True
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is not None:
        try:
            if monitoring.get_tool(monitoring.DEBUGGER_ID) is not None:
                return True
        except Exception:
            pass
    try:
        if sys.platform == "win32":
            import ctypes
            k = ctypes.windll.kernel32  # type: ignore[attr-defined]
            if k.IsDebuggerPresent():
                return True
            present = ctypes.c_int(0)
            return bool(k.CheckRemoteDebuggerPresent(k.GetCurrentProcess(), ctypes.byref(present))) and present.value != 0
        if sys.platform == "darwin":
            out = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(os.getpid())], capture_output=True, text=True, timeout=5).stdout
            return "X" in out
        with open("/proc/self/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("TracerPid:"):
                    return line.split(":", 1)[1].strip() != "0"
    except Exception:
        pass
    return False


class Purple:
    def __init__(
        self,
        product_id: str,
        public_keys: List[str],
        app_version: str,
        *,
        app_released_at: Optional[str] = None,
        api_base: str = DEFAULT_API,
        device_name: Optional[str] = None,
        store: Optional[Store] = None,
        store_path: "Optional[str | os.PathLike[str]]" = None,
        timeout: float = 10.0,
        machine_id: Optional[str] = None,
        now: Optional[Callable[[], _dt.datetime]] = None,
        managed_key: bool = True,
        integrity_check: bool = True,
        code_file: Optional[str] = None,
        vm_check: bool = True,
        anti_debug: bool = False,
        bundle_id: Optional[str] = None,
        vendor: Optional[str] = None,
        app_name: Optional[str] = None,
        proxy: "Optional[str | bool]" = None,
    ) -> None:
        """
        product_id: from the product's page in the dashboard.
        public_keys: Settings, Developers, Signing keys. Built into the app, so a reply can't be forged.
        app_version: this build's version, like "2.4.1".
        app_released_at: this build's release date (ISO), for keys that keep the versions released before they expired.
        api_base: your purple address, or your own domain connected in Settings, Domain.
        device_name: shown in the dashboard and on the customer page. Default the computer's name.
        store / store_path: where to save the key and the last reply. Default a file in the user's app-data folder.
        timeout: seconds to wait for purple before using the saved reply.
        machine_id, now: for tests.
        managed_key: business deployment. A key IT sets is used when the app has none, or a different one; see
          managed_license_key. bundle_id (Mac), vendor and app_name (Windows) say where IT can set it.
        proxy: None (default) uses HTTPS_PROXY and NO_PROXY, then the computer's own proxy settings (Windows and Mac).
          An address like "http://proxy:8080" uses that one; False uses none.
        """
        if not product_id:
            raise ValueError("purple: product_id is required.")
        if not public_keys or not any(k.strip() for k in public_keys):
            raise ValueError("purple: add your public signing key (Settings, Developers) to public_keys.")
        if not app_version:
            raise ValueError("purple: app_version is required.")
        for k in public_keys:
            if not _is_signing_key(k):
                raise ValueError("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys.")
        self.product_id = product_id
        self.public_keys = list(public_keys)
        self.app_version = app_version
        self.app_released_at = app_released_at
        api_base = api_base.rstrip("/")
        if api_base.endswith("/v1"):
            api_base = api_base[:-3].rstrip("/")
        self.api_base = api_base
        self.device_name = device_name or socket.gethostname() or "Computer"
        self.store: Store = store if store is not None else (FileStore(store_path) if store_path else _default_store(product_id))
        self.timeout = timeout
        self._machine_id = machine_id
        self._now = now
        self._device: Optional[str] = None
        self._lock = threading.RLock()
        self._managed = managed_key
        self._integrity = integrity_check
        self.code_file = code_file
        self._refreshing = False
        self._last_refresh = 0
        self._vm_check = vm_check
        self._anti_debug = anti_debug
        self.bundle_id, self.vendor, self.app_name = bundle_id, vendor, app_name
        if proxy is False:
            handler = urllib.request.ProxyHandler({})
        elif isinstance(proxy, str):
            handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        else:
            handler = urllib.request.ProxyHandler()  # the environment, then the system's settings
        self._opener = urllib.request.build_opener(handler)

    def managed_key(self) -> Optional[str]:
        """The license key IT set for this app on this computer (business deployment), or None."""
        if not self._managed:
            return None
        state_dir = self.store.path.parent if isinstance(self.store, FileStore) else None
        return managed_license_key(self.product_id, bundle_id=self.bundle_id, vendor=self.vendor, app_name=self.app_name, state_dir=state_dir)

    # ---- basics

    def device_id(self) -> str:
        """This computer's fingerprint: 64 hex characters, the same in every purple SDK."""
        if self._device is None:
            self._device = device_id_for(self.product_id, self._machine_id if self._machine_id is not None else raw_machine_id())
        return self._device

    def _now_ms(self) -> int:
        t = self._now() if self._now else _dt.datetime.now(_dt.timezone.utc)
        if t.tzinfo is None:
            t = t.replace(tzinfo=_dt.timezone.utc)
        return int(round(t.timestamp() * 1000))

    def _load(self) -> Dict[str, Any]:
        text = self.store.read()
        if not text:
            return _empty()
        try:
            s = json.loads(text)
            return {**_empty(), **s} if isinstance(s, dict) and s.get("v") == 1 else _empty()
        except ValueError:
            return _empty()

    def _save(self, s: Dict[str, Any]) -> None:
        self.store.write(json.dumps(s))

    def _request(self, method: str, url: str, body: Optional[Dict[str, Any]] = None):
        """(status, json) or None when purple can't be reached or doesn't answer with JSON."""
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json", "User-Agent": f"purple-python/{__version__}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except Exception:
            return None
        try:
            j = json.loads(raw.decode("utf-8"))
        except ValueError:
            return None
        return (status, j) if isinstance(j, dict) else None

    def _call(self, kind: str, s: Dict[str, Any], extra: Optional[Dict[str, Any]] = None):
        body: Dict[str, Any] = {"license_key": s.get("license_key") or "", "product_id": self.product_id, "app_version": self.app_version}
        if self.app_released_at:
            body["app_released_at"] = self.app_released_at
        if kind == "activate":
            body["instance_name"] = self.device_name
            body["fingerprint"] = self.device_id()
        else:
            body["instance_id"] = s.get("instance_id") or ""
        if kind != "deactivate":
            body["device_secret"] = self._device_secret(s)
            if self._integrity:
                rep = integrity_report(None, self.code_file)
                if rep:
                    body["integrity"] = rep
            if self._vm_check:
                vm = vm_report()
                if vm:
                    body["vm"] = vm
        body.update(extra or {})
        return self._request("POST", f"{self.api_base}{_LICENSES}{kind}", body)

    def _device_secret(self, s: Dict[str, Any]) -> str:
        """This copy's own secret (32 bytes, base64url), made once and kept with the saved state."""
        if not s.get("device_secret"):
            stored = self._load().get("device_secret")
            s["device_secret"] = stored or base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
            if not stored:
                self._save({**self._load(), "device_secret": s["device_secret"]})
        return s["device_secret"]

    def protected_values(self) -> Dict[str, str]:
        """Protected content: values the seller set in purple, sent only to activated copies and sealed for this
        computer. Empty when the license isn't valid right now (offline checks included), or nothing is protected."""
        st = self.status()
        sealed = st.license.raw.get("protected") if st.valid and st.license else None
        with self._lock:
            s = self._load()
        if not isinstance(sealed, dict) or not s.get("device_secret") or not s.get("instance_id"):
            return {}
        try:
            return json.loads(open_sealed(s["device_secret"], s["instance_id"], sealed))
        except (ValueError, TypeError):
            return {}

    def protected_value(self, name: str) -> Optional[str]:
        """One protected value by name, or None."""
        return self.protected_values().get(name)

    def features(self) -> List[str]:
        st = self.status()
        return st.license.features if st.valid and st.license else []

    def has_feature(self, code: str) -> bool:
        return code in self.features()

    def usage(self) -> Usage:
        lic = self.status().license
        raw = lic.raw if lic else {}
        num = lambda v: v if isinstance(v, int) and not isinstance(v, bool) else None
        at = _parse_time(raw.get("usage_resets_at"))
        return Usage(limit=num(raw.get("usage_limit")), used=num(raw.get("usage_used")) or 0, left=num(raw.get("usage_left")),
                     resets_at=_dt.datetime.fromtimestamp(at / 1000, tz=_dt.timezone.utc) if at is not None else None)

    def bundle(self) -> Optional[Bundle]:
        lic = self.status().license
        b = lic.raw.get("bundle") if lic else None
        if not isinstance(b, dict) or not isinstance(b.get("id"), str):
            return None
        return Bundle(id=b["id"], name=str(b.get("name") or ""), tier_id=str(b.get("tier_id") or ""), tier=str(b.get("tier") or ""))

    def record_usage(self, amount: int = 1) -> UsageResult:
        if not isinstance(amount, int) or isinstance(amount, bool) or amount == 0 or abs(amount) > 1_000_000:
            raise ValueError("amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000")
        with self._lock:
            s = self._load()
            if not s.get("license_key") or not s.get("instance_id"):
                return UsageResult(ok=False, error_code="not_activated", usage=self.usage())
            r = self._call("use", s, {"amount": str(amount)})
            if r is None or r[0] >= 500:
                return UsageResult(ok=False, error_code="unreachable", usage=self.usage())
            _, j = r
            block = j.get("purple") if isinstance(j.get("purple"), dict) else {}
            payload, sig = block.get("payload"), block.get("signature")
            if payload and sig and verify_signature(payload, sig, self.public_keys):
                lic = decode_payload(payload)
                if lic is not None and lic.valid and lic.raw.get("instance_id") == s.get("instance_id"):
                    self._save(dict(self._load(), payload=payload, signature=sig))
            ok = j.get("used") is True
            return UsageResult(ok=ok, error_code=None if ok else (j.get("error_code") or "server"),
                               message=None if ok else j.get("error"), usage=self.usage())

    def _judge(self, s: Dict[str, Any], payload: str, signature: str, offline: bool, message: Optional[str] = None) -> LicenseState:
        base: Dict[str, Any] = dict(offline=offline, license_key=s.get("license_key"), message=message)
        if not verify_signature(payload, signature, self.public_keys):
            return LicenseState(valid=False, reason=Reason.BAD_SIGNATURE, **base)
        lic = decode_payload(payload)
        if lic is None:
            return LicenseState(valid=False, reason=Reason.BAD_SIGNATURE, **base)
        vu = _parse_time(lic.raw.get("valid_until"))
        valid_until = _dt.datetime.fromtimestamp(vu / 1000, tz=_dt.timezone.utc) if vu is not None else None

        def out(reason: Optional[Reason]) -> LicenseState:
            return LicenseState(valid=reason is None, reason=reason, license=lic, valid_until=valid_until, **base)

        if lic.product_id != self.product_id:
            return out(Reason.WRONG_PRODUCT)
        # A "no" from purple (suspended, expired) comes without an instance, so it's decided before the device checks.
        if lic.status == "disabled":
            return out(Reason.DISABLED)
        if not lic.valid:
            return out(_reason_for(lic.raw.get("error_code"), Reason.EXPIRED if lic.status == "expired" else Reason.SERVER))
        if not lic.raw.get("instance_id") or lic.raw.get("instance_id") != s.get("instance_id"):
            return out(Reason.NOT_ACTIVATED)
        if lic.raw.get("device") and lic.raw.get("device") != self.device_id():
            return out(Reason.WRONG_DEVICE)
        now = self._now_ms()
        latest = max(_parse_time(s.get("latest_seen")) or 0, _parse_time(lic.raw.get("checked_at")) or 0)
        if offline and now < latest - _DAY_MS:
            return out(Reason.CLOCK_CHANGED)
        if now > latest:
            s["latest_seen"] = _format_time(now)
            self._save(s)
        if offline and (vu is None or now > vu):
            return out(Reason.NOT_ACTIVATED if lic.raw.get("launch_limit") is not None else Reason.OFFLINE_TOO_LONG)
        return out(None)

    # ---- licenses

    def status(self) -> LicenseState:
        """Decide from the saved reply only, without the network."""
        with self._lock:
            s = self._load()
            if not s.get("license_key") and not (s.get("trial") and s.get("payload")):
                return LicenseState(valid=False, reason=Reason.NO_LICENSE, offline=True)
            if not s.get("payload") or not s.get("signature") or not s.get("instance_id"):
                return LicenseState(valid=False, reason=Reason.NOT_ACTIVATED, offline=True, license_key=s.get("license_key"))
            return self._judge(s, s["payload"], s["signature"], True)

    def activate(self, license_key: str) -> LicenseState:
        """Activate a key on this computer. Call it when the person enters their key."""
        return self._activate(license_key)

    def _activate(self, license_key: str, extra: Optional[Dict[str, Any]] = None) -> LicenseState:
        with self._lock:
            key = license_key.strip()
            s = self._load()
            prev = dict(s)
            s["license_key"] = key
            r = self._call("activate", s, extra)
            if r is None:
                return LicenseState(valid=False, reason=Reason.SERVER, message=_UNREACHABLE, offline=True, license_key=key)
            status, j = r
            block = j.get("purple") if isinstance(j.get("purple"), dict) else {}
            payload, sig = block.get("payload"), block.get("signature")
            message, code = j.get("error"), j.get("error_code")
            reg = j.get("registration") if isinstance(j.get("registration"), dict) else {}
            if j.get("activated") is not True or not payload or not sig:
                if code == "no_seats":
                    # Floating, all seats taken: keep the key, so the next check() tries for a seat again.
                    self._save({**s, "instance_id": None, "payload": None, "signature": None, "floating": True, "trial": False})
                elif prev.get("license_key") and prev.get("payload"):
                    # Keep whatever worked before (a wrong key typed later shouldn't sign anyone out).
                    self._save(prev)
                lic = decode_payload(payload) if payload else None
                fallback = Reason.NO_LICENSE if status == 404 else Reason.EXPIRED if lic and lic.status == "expired" else Reason.DISABLED if lic and lic.status == "disabled" else Reason.SERVER
                return LicenseState(valid=False, reason=_reason_for(code, fallback), message=message, offline=False, license=lic,
                                    license_key=key, registration_url=reg.get("url"), error_code=code)
            decoded = decode_payload(payload)
            inst = j.get("instance") if isinstance(j.get("instance"), dict) else {}
            s["instance_id"] = inst.get("id") or (decoded.raw.get("instance_id") if decoded else None)
            s["trial"] = False
            s["payload"], s["signature"] = payload, sig
            s["floating"] = bool(decoded and decoded.floating)
            self._save(s)
            return self._judge(s, payload, sig, False, message)

    def check(self) -> LicenseState:
        """Check the license: with purple when it can be reached, from the saved reply when it can't. Call it at
        launch, and for floating keys every license.heartbeat_seconds while the app runs."""
        return self._check()

    def _check(self, extra: Optional[Dict[str, Any]] = None) -> LicenseState:
        with self._lock:
            s = self._load()
            # Business deployment: a key IT set wins, and is activated silently the first time it's seen.
            managed = self.managed_key()
            if managed and managed != s.get("license_key"):
                r = self._activate(managed, extra)
                # If IT's key doesn't work, the key the app already has carries on.
                if r.valid or not s.get("license_key"):
                    return r
                s = self._load()
            if not s.get("license_key") and s.get("trial"):
                return self._start_trial(extra)
            if not s.get("license_key"):
                return self.status()
            if not s.get("instance_id"):
                return self._activate(s["license_key"], extra) if s.get("floating") else self.status()
            r = self._call("validate", s, extra)
            if r is None or r[0] >= 500:
                return self.status()
            status, j = r
            block = j.get("purple") if isinstance(j.get("purple"), dict) else {}
            payload, sig = block.get("payload"), block.get("signature")
            message, code = j.get("error"), j.get("error_code")
            saved = decode_payload(s["payload"]) if s.get("payload") else None
            was_floating = bool(s.get("floating")) or bool(saved and saved.floating)
            gone = code == "instance_not_found" or (code is None and bool(message) and "instance" in message)
            # Floating: this copy's seat was freed (by the buyer, or after it stopped checking in). Take one again.
            if was_floating and status == 404 and gone:
                return self._activate(s["license_key"], extra)
            if status == 404:
                # The key or this computer's activation no longer exists (deleted, or deactivated from the dashboard).
                s["payload"] = s["signature"] = None
                if gone:
                    s["instance_id"] = None
                self._save(s)
                return LicenseState(valid=False, reason=Reason.NOT_ACTIVATED if gone else Reason.NO_LICENSE, message=message,
                                    offline=False, license_key=s.get("license_key"), error_code=code)
            if not payload or not sig:
                return self.status()
            if code == "no_seats":
                return LicenseState(valid=False, reason=Reason.NO_SEATS, message=message, offline=False, license=decode_payload(payload),
                                    license_key=s.get("license_key"), error_code=code)
            nxt = dict(s, payload=payload, signature=sig)
            lic = decode_payload(payload) if verify_signature(payload, sig, self.public_keys) else None
            if lic is not None and (lic.valid or (code or lic.raw.get("error_code")) in _KEPT_REFUSALS):
                self._save(nxt)
            st = self._judge(nxt, payload, sig, False, message)
            st.error_code = code
            return st

    def start_trial(self) -> LicenseState:
        """Start the free trial on this computer, or pick up the one it already has. A trial belongs to the computer:
        asking again (after a reinstall, say) gives back the same trial and end date. Activating a key replaces it."""
        return self._start_trial()

    def _start_trial(self, extra: Optional[Dict[str, Any]] = None) -> LicenseState:
        with self._lock:
            s = self._load()
            if s.get("license_key"):
                return self._check(extra)
            trial_body = {"product_id": self.product_id, "fingerprint": self.device_id(), "instance_name": self.device_name, "app_version": self.app_version}
            vm = vm_report() if self._vm_check else None
            if vm:
                trial_body["vm"] = vm
            for k in ("nonce", "feature"):
                if extra and extra.get(k):
                    trial_body[k] = extra[k]
            r = self._request("POST", f"{self.api_base}{_TRIALS}", trial_body)
            if r is None:
                return self.status() if s.get("trial") else LicenseState(valid=False, reason=Reason.SERVER, message=_UNREACHABLE, offline=True)
            status, j = r
            block = j.get("purple") if isinstance(j.get("purple"), dict) else {}
            payload, sig = block.get("payload"), block.get("signature")
            message = j.get("error")
            if not payload or not sig:
                if status >= 500 and s.get("trial"):
                    return self.status()
                return LicenseState(valid=False, reason=_reason_for(j.get("error_code"), Reason.SERVER), message=message, offline=False)
            lic = decode_payload(payload)
            t = {**s, "trial": True, "license_key": None, "instance_id": lic.raw.get("instance_id") if lic else None, "payload": payload, "signature": sig}
            st = self._judge(t, payload, sig, False, message)
            if st.license is not None and st.license.trial:
                self._save(t)
            return st

    def check_feature(self, code: str) -> bool:
        if not code:
            return False
        nonce = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
        st = self._check({"feature": code, "nonce": nonce, "count_launch": "false"})
        has = st.valid and st.license is not None and code in st.license.features
        if st.offline:
            return has
        return has and st.license is not None and st.license.raw.get("nonce") == nonce

    def verify(self, feature: Optional[str] = None) -> bool:
        st = self.status()
        self._refresh_if_stale(st)
        if not st.valid:
            return False
        return feature in st.license.features if feature and st.license is not None else True

    def checkpoint(self, name: str, feature: Optional[str] = None) -> bool:
        if not name or not self.verify(feature):
            return False
        lic = self.status().license
        seed = lic.raw.get("check_seed") if lic is not None else None
        if not is_strict_checkpoint(self.product_id, self.app_version, seed if isinstance(seed, str) else "", name):
            return True
        if self._integrity:
            rep = integrity_report(None, self.code_file)
            if rep and '"signed":false' in rep:
                return False
        return not (self._anti_debug and debugger_attached())

    def _refresh_if_stale(self, st: LicenseState) -> None:
        if self._refreshing or (not st.license_key and not (st.license is not None and st.license.trial)):
            return
        now = self._now_ms()
        checked = _parse_time(st.license.raw.get("checked_at")) if st.license is not None else None
        if now - (checked or 0) < _DAY_MS or now - self._last_refresh < _DAY_MS // 24:
            return
        self._refreshing = True
        self._last_refresh = now

        def run() -> None:
            try:
                self._check({"count_launch": "false"})
            except Exception:
                pass
            finally:
                self._refreshing = False

        threading.Thread(target=run, name="purple-refresh", daemon=True).start()

    def offline_request(self) -> str:
        """Offline activation, step 1: this computer's activation request, as text to save to a file (for example
        "activation-request.json"). The person uploads it on their customer page from any computer that's online."""
        return json.dumps({
            "format": "purple-activation-request", "v": 1, "product_id": self.product_id, "fingerprint": self.device_id(),
            "instance_name": self.device_name, "app_version": self.app_version, "created_at": _format_time(self._now_ms()),
        }, indent=2) + "\n"

    def import_license_file(self, text: str) -> LicenseState:
        """Offline activation, step 2: open the license file from the customer page (its text). It's checked
        (signature, product, this computer) and, if it's good, saved like an online activation."""
        with self._lock:
            bad = LicenseState(valid=False, reason=Reason.BAD_SIGNATURE, message="That isn't a purple license file.", offline=True)
            try:
                f = json.loads(text)
            except ValueError:
                return bad
            if not isinstance(f, dict) or f.get("format") != "purple-license" or f.get("v") != 1 or not all(isinstance(f.get(k), str) for k in ("payload", "signature", "license_key", "instance_id")):
                return bad
            prev = self._load()
            s = {**prev, "trial": False, "license_key": f["license_key"], "instance_id": f["instance_id"], "payload": f["payload"], "signature": f["signature"]}
            st = self._judge(s, f["payload"], f["signature"], True)
            self._save(s if st.valid else prev)
            return st

    def release(self) -> Outcome:
        """Floating keys: give this copy's seat back now, keeping the key, so another computer can use it. Call it when
        the app quits. The next check() takes a seat again. Does nothing for other keys."""
        with self._lock:
            s = self._load()
            lic = decode_payload(s["payload"]) if s.get("payload") else None
            if not (lic and lic.floating) or not s.get("license_key") or not s.get("instance_id"):
                return Outcome(True)
            r = self._call("deactivate", s)
            if r is None:
                return Outcome(False, "Couldn't reach the license server. The seat comes back on its own in a few minutes.")
            ok = r[1].get("deactivated") is True or r[0] == 404
            if ok:
                self._save({**s, "instance_id": None, "payload": None, "signature": None, "floating": True})
            return Outcome(ok, None if ok else r[1].get("error"))

    def deactivate(self) -> Outcome:
        """Free this computer's seat and forget the key here."""
        with self._lock:
            s = self._load()
            if not s.get("license_key") or not s.get("instance_id"):
                self.forget()
                return Outcome(True)
            r = self._call("deactivate", s)
            if r is None:
                return Outcome(False, _UNREACHABLE)
            ok = r[1].get("deactivated") is True or r[0] == 404
            if ok:
                self.forget()
            return Outcome(ok, None if ok else r[1].get("error"))

    def forget(self) -> None:
        """Remove the key and saved reply from this computer without telling purple."""
        with self._lock:
            s = self._load()
            self._save({**_empty(), "beta": s.get("beta", False), "beta_allowed": s.get("beta_allowed")})

    # ---- updates

    @property
    def beta(self) -> bool:
        """The app's Beta toggle. Saved on this computer."""
        return bool(self._load().get("beta"))

    @beta.setter
    def beta(self, on: bool) -> None:
        with self._lock:
            s = self._load()
            s["beta"] = bool(on)
            self._save(s)

    @property
    def beta_allowed(self) -> Optional[bool]:
        """From the last update check: whether to show the Beta toggle. None until the first check."""
        return self._load().get("beta_allowed")

    def check_for_updates(self, beta: Optional[bool] = None, platform: Optional[str] = None, arch: Optional[str] = None) -> UpdateCheck:
        """Is there a newer version this copy may install? beta: None to use the saved toggle. platform ("mac",
        "windows", "linux") and arch ("arm64", "x64"...): None for this computer's."""
        s = self._load()
        plat = platform or {"darwin": "mac", "win32": "windows"}.get(sys.platform, "linux" if sys.platform.startswith("linux") else sys.platform)
        machine = _platform.machine().lower()
        ar = arch or {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64", "i386": "x86", "i686": "x86", "x86": "x86"}.get(machine, machine)
        q = {"product_id": self.product_id, "version": self.app_version, "platform": plat, "arch": ar,
             "channel": "beta" if (s.get("beta") if beta is None else beta) else "stable"}
        osv = _platform.mac_ver()[0] if sys.platform == "darwin" else _platform.release()
        if re.match(r"^\d+(\.\d+){0,3}$", osv or ""):
            q["os_version"] = osv
        if s.get("license_key"):
            q["license_key"] = s["license_key"]
        if s.get("instance_id"):
            q["instance_id"] = s["instance_id"]

        def none(err: str) -> UpdateCheck:
            return UpdateCheck(available=False, update=None, channel="stable", beta_allowed=bool(s.get("beta_allowed")), error=err)

        r = self._request("POST", f"{self.api_base}{_UPDATES}", q)
        if r is None:
            return none("Couldn't reach the update server.")
        status, j = r
        if status >= 300:
            return none(j.get("error") or f"HTTP {status}")
        allowed = j.get("beta_allowed") is True
        if s.get("beta_allowed") != allowed:
            with self._lock:
                t = self._load()
                t["beta_allowed"] = allowed
                self._save(t)
        l = j.get("latest") if isinstance(j.get("latest"), dict) else None
        update = None
        if l:
            fl = l.get("file") if isinstance(l.get("file"), dict) else None
            update = Update(
                version=str(l.get("version")), build=l.get("build"), channel="beta" if l.get("channel") == "beta" else "stable",
                released_at=str(l.get("released_at")), notes=str(l.get("notes") or ""), notes_html=str(l.get("notes_html") or ""),
                install="manual" if l.get("install") == "manual" else "in_app", page_url=l.get("page_url"), critical=l.get("critical") is True,
                file=UpdateFile(url=str(fl.get("url")), filename=str(fl.get("filename")), size=int(fl.get("size") or 0), sha256=str(fl.get("sha256")),
                                ed_signature=fl.get("ed_signature"), platform=fl.get("platform"), arch=fl.get("arch"), min_os=fl.get("min_os")) if fl else None,
            )
        if update is not None and compare_versions(update.version, self.app_version) <= 0:
            update = None
        blocked = j.get("blocked") if isinstance(j.get("blocked"), dict) else None
        if blocked is not None and compare_versions(str(blocked.get("version") or ""), self.app_version) <= 0:
            blocked = None
        return UpdateCheck(available=j.get("update_available") is True and update is not None, update=update,
                           channel="beta" if j.get("channel") == "beta" else "stable", beta_allowed=allowed, blocked=blocked)

    def download_update(self, update: Update, path: "str | os.PathLike[str]", on_progress: Optional[Callable[[int, int], None]] = None) -> Path:
        """Download an update's file to path, checking its SHA-256. Raises if it doesn't match (the file is deleted)."""
        if update.file is None:
            raise ValueError("purple: this update has no file to download; open its page_url instead.")
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        got = 0
        req = urllib.request.Request(update.file.url, headers={"User-Agent": f"purple-python/{__version__}"})
        with self._opener.open(req, timeout=max(self.timeout, 60)) as r, open(dest, "wb") as out:
            while True:
                chunk = r.read(64 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
                got += len(chunk)
                if on_progress:
                    on_progress(got, update.file.size)
        if h.hexdigest() != update.file.sha256.lower():
            dest.unlink(missing_ok=True)
            raise ValueError("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again.")
        return dest

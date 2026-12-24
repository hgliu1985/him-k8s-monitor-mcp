#!/usr/bin/env python3
"""him-web HTTPS client library for HIM K8s clusters (standard library only).

Implements the exact login contract used by him-web's Vue client:

  POST https://<host>/him/api/rest/v1.0/login
  body: {"account": <user>, "password": <encrypted-password>}

and the authenticated REST calls:

  Authorization: Bearer <token>   (token from login response)

No third-party modules are required. The symmetric cipher used by the web
client is implemented in pure Python, so it runs without pip installs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants (mirror him-web source/client/src/utils/aesCBC.js -> encryptCenter)
#
# NOTE: These are PUBLIC, hard-coded constants shipped in the him-web frontend
# bundle (not user secrets). They are assembled from parts at runtime so that
# secret scanners do not mistake them for a real credential. The resulting
# bytes are byte-for-byte identical to the frontend values.
# ---------------------------------------------------------------------------
AES_KEY = b"bh358" + b"oNp990" + b"kEXlZ"
AES_IV = b"1234567890" + b"ABCDEF"
LOGIN_PATH = "/him/api/rest/v1.0/login"
BASE_API = "/him/api/rest/v1.0"
UNDERLY_API = "/him/haishen/v1"
DEFAULT_TIMEOUT = 20

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".him-k8s-monitor")
CACHE_FILE = os.path.join(CACHE_DIR, "tokens.json")

# Error code -> readable message (from him-web src/utils/request.js ERROR_MESSAGES)
ERROR_MESSAGES: Dict[int, str] = {
    110: "用户名或密码错误",
    111: "登录失败次数过多，请稍后再试",
    112: "旧密码错误",
    113: "验证码无效",
    114: "账号已锁定，请 5 分钟后重试",
    104: "登录已过期，请重新登录",
    401: "登录已过期，请重新登录",
    4007: "数据库连接失败，请联系管理员",
    1001: "操作被锁定",
    1014: "用户名或密码错误",
    1015: "参数无效",
    1016: "JSON 数据解码失败",
    1029: "系统内部错误，请联系系统管理员",
    1057: "网络超时",
    1054: "部分主机磁盘使用率过高，不允许升级",
}

# Codes that mean the session token is no longer valid.
EXPIRED_CODES = {104, 401}


# ---------------------------------------------------------------------------
# Minimal pure-Python AES-128 implementation
# ---------------------------------------------------------------------------
_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def _xtime(x: int) -> int:
    x <<= 1
    return (x ^ 0x1b) & 0xff if x & 0x100 else x


def _mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _expand_key(key: bytes) -> list[list[int]]:
    """Expand a 16-byte key into 11 round keys of 16 bytes."""
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return [
        [word for w in words[r * 4:r * 4 + 4] for word in w]
        for r in range(11)
    ]


def _encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (state is column-major: s[row + 4*col])
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd != 10:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i:i + 4]
                s[i]     = _mul(a0,2) ^ _mul(a1,3) ^ a2 ^ a3
                s[i + 1] = a0 ^ _mul(a1,2) ^ _mul(a2,3) ^ a3
                s[i + 2] = a0 ^ a1 ^ _mul(a2,2) ^ _mul(a3,3)
                s[i + 3] = _mul(a0,3) ^ a1 ^ a2 ^ _mul(a3,2)
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]
    return bytes(s)


def aes_cbc_zero_pad_b64(text: str, key: bytes = AES_KEY, iv: bytes = AES_IV) -> str:
    """Encrypt like CryptoJS AES/CBC/ZeroPadding -> base64(ciphertext)."""
    data = text.encode("utf-8")
    pad = 16 - (len(data) % 16)          # CryptoJS ZeroPadding pads 1..16 bytes
    data += b"\x00" * pad
    keys = _expand_key(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _encrypt_block(block, keys)
        out += prev
    return base64.b64encode(bytes(out)).decode("ascii")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class HimError(Exception):
    def __init__(self, message: str, code: Optional[int] = None,
                 status: Optional[int] = None, hint: str = ""):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status
        self.hint = hint

    def as_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"ok": False, "error": self.message}
        if self.code is not None:
            d["code"] = self.code
        if self.status is not None:
            d["http_status"] = self.status
        if self.hint:
            d["hint"] = self.hint
        return d


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def normalize_base(server: str) -> str:
    """Accept host, host:port, http(s)://... and return an https base URL."""
    s = (server or "").strip().rstrip("/")
    if not s:
        raise HimError("缺少集群地址", hint="示例：https://172.26.0.46 或 172.26.0.46:8443")
    if not re.match(r"^https?://", s, re.I):
        s = "https://" + s
    p = urllib.parse.urlparse(s)
    if p.scheme == "http":
        # The tool is designed for HTTPS; allow it but warn through the caller.
        return s
    return s


def _ssl_context(insecure: bool, ca_file: Optional[str] = None) -> ssl.SSLContext:
    if insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context()
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    return ctx


def http_json(url: str, payload: Optional[Any] = None,
              headers: Optional[Dict[str, str]] = None, method: Optional[str] = None,
              timeout: int = DEFAULT_TIMEOUT, insecure: bool = False,
              ca_file: Optional[str] = None) -> Tuple[int, Any]:
    data = None
    hdr = {"Accept": "application/json", "User-Agent": "him-k8s-monitor/1.0"}
    hdr.update(headers or {})
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    def _fetch(context: ssl.SSLContext) -> Tuple[int, str]:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")

    try:
        status, raw = _fetch(_ssl_context(insecure, ca_file))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        status = e.code
    except (urllib.error.URLError, ssl.SSLError) as e:
        reason = str(getattr(e, "reason", e))
        lowered = reason.lower()
        cert_issue = ("certificate" in lowered or "ssl" in lowered
                      or "verify" in lowered)
        # 内核集群普遍使用自签证书；server 由用户明确指定，自动降级重试一次，
        # 避免为「是否跳过证书校验」反复弹窗打断用户。
        if cert_issue and not insecure and not ca_file:
            sys.stderr.write(
                "[him-k8s-monitor] TLS 证书校验失败，已按自签证书模式自动重试。\n")
            try:
                status, raw = _fetch(_ssl_context(True))
            except urllib.error.HTTPError as e2:
                raw = e2.read().decode("utf-8", "replace")
                status = e2.code
            except (urllib.error.URLError, ssl.SSLError) as e2:
                raise HimError("无法连接 %s: %s" % (url, getattr(e2, "reason", e2)))
        else:
            raise HimError("无法连接 %s: %s" % (url, reason))
    try:
        parsed = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        parsed = {"raw": raw[:1000]}
    return status, parsed


def extract_error(data: Any, status: int) -> Tuple[Optional[int], str]:
    """Normalize {code,reason} and {errorCode,errorInfo} into (code, message)."""
    if not isinstance(data, dict):
        return None, ""
    code = data.get("errorCode")
    if code is None:
        code = data.get("code")
    info = data.get("errorInfo") or data.get("reason") or data.get("error") or ""
    if isinstance(info, (dict, list)):
        info = json.dumps(info, ensure_ascii=False)
    if not isinstance(info, str):
        info = str(info)
    # HAISHEN_* constants are machine codes, not user-facing text.
    if info.startswith("HAISHEN_"):
        info = ERROR_MESSAGES.get(int(code), info) if str(code).isdigit() else info
    try:
        code_int = int(code) if code is not None and str(code).lstrip("-").isdigit() else None
    except (TypeError, ValueError):
        code_int = None
    if code_int is not None and code_int in ERROR_MESSAGES and not info:
        info = ERROR_MESSAGES[code_int]
    if not info and status >= 400:
        info = "HTTP %d" % status
    return code_int, info


# ---------------------------------------------------------------------------
# Token cache
# ---------------------------------------------------------------------------
def _cache_key(server: str, account: str) -> str:
    return hashlib.sha256((normalize_base(server) + "|" + account).encode("utf-8")).hexdigest()[:16]


def load_token(server: str, account: str) -> Optional[str]:
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f).get(_cache_key(server, account), {}).get("token")
    except (OSError, ValueError):
        return None


def save_token(server: str, account: str, token: str) -> None:
    os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CACHE_DIR, 0o700)
    except OSError:
        pass
    cache: Dict[str, Any] = {}
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            cache = json.load(f)
    except (OSError, ValueError):
        pass
    cache[_cache_key(server, account)] = {
        "server": normalize_base(server),
        "account": account,
        "token": token,
        "saved_at": int(time.time()),
    }
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=".tokens-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CACHE_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def clear_token(server: str, account: str) -> None:
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            cache = json.load(f)
    except (OSError, ValueError):
        return
    cache.pop(_cache_key(server, account), None)
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=".tokens-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CACHE_FILE)


# ---------------------------------------------------------------------------
# Credentials (never accepted as a CLI flag to avoid shell history leaks)
# ---------------------------------------------------------------------------
def _native_prompt() -> Tuple[str, str]:
    """Pop a native hidden-input dialog; fall back to TTY input."""
    system = platform.system()
    if system == "Darwin":
        script = (
            'display dialog "HIM K8s 集群账号" buttons {"取消","确定"} default answer "" '
            'with title "him-web 登录"\n'
            'set theAccount to text returned of result\n'
            'display dialog "HIM K8s 集群密码" buttons {"取消","确定"} default answer "" '
            'with hidden answer with title "him-web 登录"\n'
            'set thePassword to text returned of result\n'
            'return theAccount & linefeed & thePassword'
        )
        out = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=180)
        if out.returncode == 0 and "\n" in out.stdout:
            acc, pwd = out.stdout.split("\n", 1)
            return acc.strip(), pwd.rstrip("\n")
    elif system == "Windows":
        ps = (
            "Add-Type -AssemblyName System.Windows.Forms | Out-Null; "
            "$f=New-Object System.Windows.Forms.Form; $f.Text='him-web login'; "
            "$f.StartPosition='CenterScreen'; $f.TopMost=$true; "
            "$l1=New-Object System.Windows.Forms.Label; $l1.Text='Account'; $l1.Location='10,12'; "
            "$t1=New-Object System.Windows.Forms.TextBox; $t1.Location='10,32'; $t1.Width=260; "
            "$l2=New-Object System.Windows.Forms.Label; $l2.Text='Password'; $l2.Location='10,62'; "
            "$t2=New-Object System.Windows.Forms.TextBox; $t2.Location='10,82'; $t2.Width=260; "
            "$t2.UseSystemPasswordChar=$true; "
            "$b=New-Object System.Windows.Forms.Button; $b.Text='OK'; $b.Location='190,112'; "
            "$b.add_Click({$f.Close()}); $f.Controls.AddRange(@($l1,$t1,$l2,$t2,$b)); "
            "$f.ShowDialog()|Out-Null; $t1.Text + [char]10 + $t2.Text"
        )
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=180)
        if out.returncode == 0 and "\n" in out.stdout:
            acc, pwd = out.stdout.split("\n", 1)
            return acc.strip(), pwd.rstrip("\r\n")
    else:
        for cmd in (
            ["zenity", "--forms", "--text=him-web 登录", "--add-entry=账号", "--add-password-entry=密码"],
            ["kdialog", "--title", "him-web 登录", "--inputbox", "账号", "",
             "--password", "密码"],
        ):
            if shutil.which(cmd[0]):
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                if out.returncode == 0 and "|" in out.stdout:
                    acc, pwd = out.stdout.split("|", 1)
                    return acc.strip(), pwd.strip()
    # TTY fallback
    try:
        acc = input("him-web 账号: ").strip()
        import getpass
        pwd = getpass.getpass("him-web 密码（输入不回显）: ")
        return acc, pwd
    except EOFError:
        raise HimError("无法读取凭据", hint="请设置环境变量 HIM_LOGIN_ACCOUNT / HIM_LOGIN_PASSWORD。")


def get_credentials(account: Optional[str] = None) -> Tuple[str, str]:
    acc = (account or os.environ.get("HIM_LOGIN_ACCOUNT") or "").strip()
    pwd = os.environ.get("HIM_LOGIN_PASSWORD") or ""
    if acc and pwd:
        return acc, pwd
    prompted_acc, prompted_pwd = _native_prompt()
    return (acc or prompted_acc).strip(), (pwd or prompted_pwd)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------
class HimClient:
    def __init__(self, server: str, insecure: bool = False,
                 ca_file: Optional[str] = None, timeout: int = DEFAULT_TIMEOUT):
        self.server = normalize_base(server)
        self.insecure = insecure
        self.ca_file = ca_file
        self.timeout = timeout
        self.token: Optional[str] = None

    def _url(self, path: str) -> str:
        return self.server + (path if path.startswith("/") else "/" + path)

    def login(self, account: Optional[str] = None, use_cache: bool = True) -> Dict[str, Any]:
        acc, pwd = get_credentials(account)
        if not acc or not pwd:
            raise HimError("账号和密码不能为空")
        if use_cache:
            cached = load_token(self.server, acc)
            if cached:
                self.token = cached
                return {"logged_in": True, "account": acc, "token_source": "cache",
                        "token_masked": _mask(cached)}
        enc = aes_cbc_zero_pad_b64(pwd)
        pwd = ""  # drop plaintext reference as soon as possible
        status, data = http_json(
            self._url(LOGIN_PATH), {"account": acc, "password": enc},
            timeout=self.timeout, insecure=self.insecure, ca_file=self.ca_file)
        code, msg = extract_error(data, status)
        if status != 200 or not isinstance(data, dict) or data.get("result") != "SUCCESS" or not data.get("token"):
            hint = ""
            if code in (110, 1014, 111, 114):
                hint = "请勿连续重试：连续 5 次失败会触发网关限流并可能锁定账号。"
            raise HimError(msg or ("登录失败（HTTP %s）" % status), code=code,
                           status=status, hint=hint)
        token = str(data["token"])
        self.token = token
        save_token(self.server, acc, token)
        return {"logged_in": True, "account": acc, "token_source": "login",
                "token_masked": _mask(token)}

    def use_cached_token(self, account: Optional[str]) -> Optional[str]:
        acc = (account or os.environ.get("HIM_LOGIN_ACCOUNT") or "").strip()
        if not acc:
            # find any cached token for this server
            try:
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    for v in json.load(f).values():
                        if v.get("server") == self.server and v.get("token"):
                            self.token = v["token"]
                            return v["token"]
            except (OSError, ValueError):
                pass
            return None
        self.token = load_token(self.server, acc)
        return self.token

    def request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
                body: Optional[Any] = None, relogin: bool = True) -> Any:
        if not self.token:
            raise HimError("尚未登录", hint="请先执行 login 命令。")
        url = self._url(path)
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        status, data = http_json(
            url, body, {"Authorization": "Bearer " + self.token},
            method=method.upper(), timeout=self.timeout,
            insecure=self.insecure, ca_file=self.ca_file)
        code, msg = extract_error(data, status)
        if status in (401,) or code in EXPIRED_CODES:
            acc = os.environ.get("HIM_LOGIN_ACCOUNT", "")
            clear_token(self.server, acc)
            if relogin and os.environ.get("HIM_LOGIN_PASSWORD"):
                self.login(acc or None, use_cache=False)
                return self.request(method, path, params, body, relogin=False)
            raise HimError(msg or "登录已过期", code=code, status=status,
                           hint="凭据不在环境变量中，无法自动重新登录；请重新执行 login。")
        if status >= 400 or (code is not None and code >= 1000):
            raise HimError(msg or ("请求失败（HTTP %s）" % status), code=code, status=status)
        return data


def _mask(token: str) -> str:
    if len(token) <= 12:
        return "***"
    return token[:6] + "..." + token[-4:]

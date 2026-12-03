#!/usr/bin/env python3
"""Generate the normative test vectors in testdata/vectors/ and testdata/bundlec/vectors/.

This file is a *reference implementation* of the deterministic parts of aja: canonical
JSON, digests, signatures, passkey assertion checks, sealing, AWS SigV4, path and glob
matching, durations, policy evaluation, audit chaining and HTTP signing. It exists so that every
implementation can be tested against byte-exact expectations. The Go code is the product; if this file and the Go
code disagree, that is a bug in one of them: raise it and do not guess.

Usage:
    python3 -I tools/vectors/gen.py           # (re)write the vector files
    python3 -I tools/vectors/gen.py --check   # exit 1 if any file would change

Requires: Python 3.10+ and the `cryptography` package. P-256 signing is done here in pure Python
with RFC 6979 deterministic nonces, and the sealing vector uses a fixed ephemeral key, so every
vector is reproducible byte for byte.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "testdata", "vectors")

# ---------------------------------------------------------------------------
# Canonical JSON
# ---------------------------------------------------------------------------

MAX_INPUT = 4 * 1024 * 1024
MAX_DEPTH = 32
MAX_SAFE = 2**53 - 1
KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")


class CJSONError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Parser:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.depth = 0
        self._last_surrogate = False

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\n\r":
            self.i += 1

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def value(self):
        c = self.peek()
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
        if c == '"':
            return self.string()
        if c == "-" or c.isdigit():
            return self.number()
        if self.s.startswith("true", self.i):
            self.i += 4
            return True
        if self.s.startswith("false", self.i):
            self.i += 5
            return False
        if self.s.startswith("null", self.i):
            raise CJSONError("cjson_null")
        raise CJSONError("cjson_syntax")

    def enter(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise CJSONError("cjson_too_deep")

    def obj(self):
        self.enter()
        self.i += 1
        out = {}
        self.ws()
        if self.peek() == "}":
            self.i += 1
            self.depth -= 1
            return out
        while True:
            self.ws()
            if self.peek() != '"':
                raise CJSONError("cjson_syntax")
            k = self.string()
            if not KEY_RE.match(k):
                raise CJSONError("cjson_invalid_key")
            if k in out:
                raise CJSONError("cjson_duplicate_key")
            self.ws()
            if self.peek() != ":":
                raise CJSONError("cjson_syntax")
            self.i += 1
            self.ws()
            out[k] = self.value()
            self.ws()
            c = self.peek()
            if c == ",":
                self.i += 1
                continue
            if c == "}":
                self.i += 1
                self.depth -= 1
                return out
            raise CJSONError("cjson_syntax")

    def arr(self):
        self.enter()
        self.i += 1
        out = []
        self.ws()
        if self.peek() == "]":
            self.i += 1
            self.depth -= 1
            return out
        while True:
            self.ws()
            out.append(self.value())
            self.ws()
            c = self.peek()
            if c == ",":
                self.i += 1
                continue
            if c == "]":
                self.i += 1
                self.depth -= 1
                return out
            raise CJSONError("cjson_syntax")

    def hex4(self):
        h = self.s[self.i:self.i + 4]
        if len(h) != 4 or not re.fullmatch(r"[0-9a-fA-F]{4}", h):
            raise CJSONError("cjson_syntax")
        self.i += 4
        return int(h, 16)

    def string(self):
        self.i += 1
        buf = []
        while True:
            if self.i >= len(self.s):
                raise CJSONError("cjson_syntax")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(buf)
            if ord(c) < 0x20:
                raise CJSONError("cjson_syntax")
            if c != "\\":
                buf.append(c)
                self.i += 1
                continue
            self.i += 1
            e = self.peek()
            simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f",
                      "n": "\n", "r": "\r", "t": "\t"}
            if e in simple:
                buf.append(simple[e])
                self.i += 1
                continue
            if e != "u":
                raise CJSONError("cjson_syntax")
            self.i += 1
            cp = self.hex4()  # malformed \u → cjson_syntax (also after a high surrogate)
            self._last_surrogate = False
            if 0xDC00 <= cp <= 0xDFFF:
                raise CJSONError("cjson_invalid_utf8")
            if 0xD800 <= cp <= 0xDBFF:
                self._last_surrogate = True
                if not self.s.startswith("\\u", self.i):
                    raise CJSONError("cjson_invalid_utf8")
                self.i += 2
                lo = self.hex4()
                if not 0xDC00 <= lo <= 0xDFFF:
                    raise CJSONError("cjson_invalid_utf8")
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
            buf.append(chr(cp))

    def number(self):
        m = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?").match(self.s, self.i)
        if not m or m.end() == self.i:
            raise CJSONError("cjson_syntax")
        text = m.group(0)
        self.i = m.end()
        if m.group(2) or m.group(3):
            raise CJSONError("cjson_float")
        if text == "-0":
            raise CJSONError("cjson_negative_zero")
        n = int(text)
        if abs(n) > MAX_SAFE:
            raise CJSONError("cjson_int_range")
        return n


def cjson_parse(data: bytes):
    if len(data) > MAX_INPUT:
        raise CJSONError("cjson_too_large")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CJSONError("cjson_invalid_utf8")
    if text.startswith("﻿"):
        raise CJSONError("cjson_syntax")
    p = _Parser(text)
    p.ws()
    v = p.value()
    p.ws()
    if p.i != len(text):
        raise CJSONError("cjson_syntax")
    return v


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n",
        "\r": "\\r", "\t": "\\t"}


def _enc_str(s):
    out = ['"']
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def cjson_encode(v) -> bytes:
    return _enc(v, 0).encode("utf-8")


def _enc(v, depth):
    if depth >= MAX_DEPTH:
        raise CJSONError("cjson_too_deep")
    if v is None:
        raise CJSONError("cjson_null")
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise CJSONError("cjson_int_range")
        return str(v)
    if isinstance(v, float):
        raise CJSONError("cjson_float")
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise CJSONError("cjson_invalid_utf8")
        return _enc_str(v)
    if isinstance(v, list):
        return "[" + ",".join(_enc(x, depth + 1) for x in v) + "]"
    if isinstance(v, dict):
        for k in v:
            if not KEY_RE.match(k):
                raise CJSONError("cjson_invalid_key")
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(_enc_str(k) + ":" + _enc(v[k], depth + 1) for k in keys) + "}"
    raise TypeError(type(v))


def canonicalize(data: bytes) -> bytes:
    return cjson_encode(cjson_parse(data))


# ---------------------------------------------------------------------------
# Codec helpers
# ---------------------------------------------------------------------------

DOMAIN = b"aja-v1\x00"


def digest(doc) -> bytes:
    return hashlib.sha256(DOMAIN + cjson_encode(doc)).digest()


def hexd(doc) -> str:
    return digest(doc).hex()


def signin_challenge(nonce: bytes) -> bytes:
    # Sign-in challenge
    return hashlib.sha256(b"aja-v1 signin\x00" + nonce).digest()


SIGNIN_NONCE = hashlib.sha256(b"aja test passkey signin nonce").digest()


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    """Strict b64u decode: rejects '=', characters outside
    [A-Za-z0-9_-], lengths ≡ 1 (mod 4), and non-zero trailing bits (a string
    that does not re-encode to itself)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise ValueError("b64u")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(raw) != s:
        raise ValueError("b64u")
    return raw


def b64u_status(s: str):
    """b64u.json helper: returns the exact vector entry for a candidate string:
    ok (decodes to the given bytes) or the failure reason:
    `bad character` (a character outside [A-Za-z0-9_-]), `padding` (a `=`),
    `length 1 mod 4`, or `non-zero trailing bits` (the string does not re-encode to
    itself)."""
    import string as _string
    _ALPHA = set(_string.ascii_uppercase + _string.ascii_lowercase + _string.digits + "_-")
    if "=" in s:
        return {"input": s, "ok": False, "reason": "padding"}
    if set(s) - _ALPHA:
        return {"input": s, "ok": False, "reason": "bad character"}
    if len(s) % 4 == 1:
        return {"input": s, "ok": False, "reason": "length 1 mod 4"}
    try:
        raw = unb64u(s)
    except ValueError:
        return {"input": s, "ok": False, "reason": "non-zero trailing bits"}
    return {"input": s, "ok": True, "bytes_b64u": s, "length": len(raw)}


def v_b64u():
    cases = []
    for s in [
        "",              # empty: valid, zero bytes
        "QQ",            # valid (1 byte)
        "QQQ",           # valid (2 bytes)
        "QQQQ",          # valid (3 bytes)
        "AAAA",          # valid (3 zero bytes)
        "aB3-_",         # valid, full alphabet (4 bytes)
        "QQQQQQ",        # valid (4 bytes)
        "AAAA=",         # padding
        "Q==",           # padding
        "a+b",           # bad character (+)
        "a/b",           # bad character (/)
        "a b",           # bad character (space)
        "A*",            # bad character (*)
        "Q",             # length 1 mod 4
        "Q=====",        # length 1 mod 4 (the first two characters are fine, the length fails)
        "AB",            # non-zero trailing bits (decodes to 0x00, re-encodes to "AA")
        "AC",            # non-zero trailing bits (decodes to 0x00, re-encodes to "AA")
        "AR",            # non-zero trailing bits
        "QQQQQQQQQQQQQQQQQQQ",  # 21 characters: length 1 mod 4
    ]:
        cases.append(b64u_status(s))
    return {
        "description": "b64u: base64url without padding. Decoders MUST "
                       "reject `=` (padding), characters outside [A-Za-z0-9_-] (bad character), "
                       "lengths congruent to 1 mod 4, and non-zero trailing bits (a string that "
                       "does not re-encode to itself). Each case gives the exact verdict: ok with "
                       "the decoded byte length, or the failure reason.",
        "cases": cases,
    }


def ed_key(seed_label: str):
    seed = hashlib.sha256(seed_label.encode()).digest()
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return seed, sk, "ed25519:" + b64u(pk)


def ed_sign(sk, doc) -> str:
    return b64u(sk.sign(digest(doc)))


# ---------------------------------------------------------------------------
# Format helpers: digests, public key strings, IDs, names
# ---------------------------------------------------------------------------

DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def valid_digest(s: str) -> bool:
    return bool(DIGEST_RE.fullmatch(s))


def valid_pubkey(form: str, s: str) -> bool:
    """Public key string; form is 'ed25519', 'x25519' or 'spki'."""
    prefix = form + ":"
    if not s.startswith(prefix):
        return False
    try:
        raw = unb64u(s[len(prefix):])
    except ValueError:
        return False
    if form in ("ed25519", "x25519"):
        if len(raw) != 32:
            return False
        if form == "x25519" and raw == b"\x00" * 32:
            return False
        return True
    try:
        pub = serialization.load_der_public_key(raw)
    except Exception:
        return False
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return pub.curve.name == "secp256r1"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return True
    return False


ALG_KEY_OK = {
    "ES256": lambda raw: isinstance(
        serialization.load_der_public_key(raw), ec.EllipticCurvePublicKey) and \
    serialization.load_der_public_key(raw).curve.name == "secp256r1",
    "EdDSA": lambda raw: isinstance(
        serialization.load_der_public_key(raw), ed25519.Ed25519PublicKey),
}


def valid_spki_alg(s: str, alg: str) -> bool:
    """`spki:<b64u>` parses and the key matches `alg` (ES256 → P-256, EdDSA → Ed25519)."""
    if not s.startswith("spki:"):
        return False
    try:
        raw = unb64u(s[5:])
    except ValueError:
        return False
    try:
        check = ALG_KEY_OK[alg]
    except KeyError:
        return False
    try:
        return check(raw)
    except Exception:
        return False


# Crockford base32, excluding I, L, O, U.
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def valid_request_id(s: str) -> bool:
    return bool(re.fullmatch(r"req_" + "[0-7]" + "[0-9A-HJKMNP-TV-Z]{25}", s))


def valid_work_item_id(s: str) -> bool:
    return bool(re.fullmatch(r"wi_[0-9A-HJKMNP-TV-Z]{26}", s))


def valid_report_id(s: str) -> bool:
    return bool(re.fullmatch(r"rp_[0-9A-HJKMNP-TV-Z]{26}", s))


NAME_GRAMMAR_RE = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
ACTION_RE = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
PARAM_RE = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
CONN_TYPE_RE = re.compile(r"[a-z][a-z0-9]{0,31}\Z")


def valid_name(s: str) -> bool:
    return bool(NAME_GRAMMAR_RE.fullmatch(s))


def valid_action_name(s: str) -> bool:
    return bool(ACTION_RE.fullmatch(s))


def valid_param_name(s: str) -> bool:
    return bool(PARAM_RE.fullmatch(s))


def valid_connector_type(s: str) -> bool:
    return bool(CONN_TYPE_RE.fullmatch(s))


# ---------------------------------------------------------------------------
# P-256 with RFC 6979 deterministic nonces (test-vector generation only)
# ---------------------------------------------------------------------------

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] + A) * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _der_int(x):
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def p256_sign(d: int, msg: bytes) -> bytes:
    h1 = hashlib.sha256(msg).digest()
    z = int.from_bytes(h1, "big")
    x = d.to_bytes(32, "big")
    h1o = (z % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h1o, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1o, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            r = _mul(k, G)[0] % N
            s = pow(k, N - 2, N) * (z + r * d) % N
            if r and s:
                body = _der_int(r) + _der_int(s)
                return b"\x30" + bytes([len(body)]) + body
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def p256_key(label: str):
    d = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % N
    priv = ec.derive_private_key(d, ec.SECP256R1())
    spki = priv.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return d, priv.public_key(), "spki:" + b64u(spki)


def ed_passkey(label: str):
    seed = hashlib.sha256(label.encode()).digest()
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    spki = sk.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return sk, "spki:" + b64u(spki)


# ---------------------------------------------------------------------------
# Go encoding/json semantics for passkey client data
# ---------------------------------------------------------------------------

def _go_json_object(data: bytes):
    """Parse a JSON object with Go encoding/json semantics.
    Returns the dict, or raises ValueError on any error.
    - Invalid UTF-8 in strings: replaced with U+FFFD
    - Duplicate keys: last wins
    - Unknown fields: ignored
    - Key matching is case-insensitive (exact match preferred, then case-insensitive)
    - NaN, Infinity, -Infinity: errors
    """
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        raise ValueError
    # Reject non-JSON constants that Python accepts
    if re.search(r'\b(NaN|Infinity)\b', text):
        raise ValueError
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        raise ValueError
    if not isinstance(obj, dict):
        # The client data must parse as a JSON *object*.
        # Go's encoding/json also errors when decoding into a struct field
        # from a non-object (array, number, string).
        raise ValueError
    # Go struct decoding: case-insensitive key matching (exact first, then case-insensitive)
    # For our purposes, we just need the top-level fields. Go's json.Unmarshal into a struct
    # with fields Type, Challenge, Origin, CrossOrigin will match keys case-insensitively.
    # We simulate this by normalising: for each expected field, find it case-insensitively.
    result = {}
    for k, v in obj.items():
        # Store with original key but also track lowercase for case-insensitive lookup
        result[k] = v
    return result


def _go_json_get(obj: dict, field: str):
    """Get a field from a parsed Go JSON object using Go's case-insensitive matching."""
    if field in obj:
        return obj[field]
    lf = field.lower()
    for k, v in obj.items():
        if k.lower() == lf:
            return v
    return None


# ---------------------------------------------------------------------------
# Passkey (WebAuthn) assertion verification
# ---------------------------------------------------------------------------

def passkey_verify(v):
    """Returns "ok" or an error code. Check order is normative."""
    ad = unb64u(v["authenticator_data"])
    cdj = unb64u(v["client_data_json"])
    sig = unb64u(v["signature"])
    if len(ad) < 37:
        return "passkey_bad_authdata"
    if ad[:32] != hashlib.sha256(v["rp_id"].encode()).digest():
        return "passkey_rpid_mismatch"
    if not ad[32] & 0x01:
        return "passkey_user_not_present"
    if not ad[32] & 0x04:
        return "passkey_user_not_verified"
    if ad[32] & 0x08 and not v.get("allow_backup_eligible", False):
        return "passkey_backup_eligible"
    try:
        cd = _go_json_object(cdj)
        if cd is None:
            return "passkey_bad_client_data"
        for f in ("type", "challenge", "origin"):
            val = _go_json_get(cd, f)
            if not isinstance(val, str):
                raise ValueError
        if _go_json_get(cd, "crossOrigin") is not None and not isinstance(_go_json_get(cd, "crossOrigin"), bool):
            raise ValueError
    except (ValueError, UnicodeDecodeError):
        return "passkey_bad_client_data"
    if _go_json_get(cd, "type") != "webauthn.get":
        return "passkey_wrong_type"
    if _go_json_get(cd, "challenge") != b64u(bytes.fromhex(v["target"])):
        return "passkey_challenge_mismatch"
    if _go_json_get(cd, "origin") not in v["origins"]:
        return "passkey_origin_not_allowed"
    if _go_json_get(cd, "crossOrigin") is True:
        return "passkey_cross_origin"
    msg = ad + hashlib.sha256(cdj).digest()
    spki = unb64u(v["public_key"][len("spki:"):])
    pub = serialization.load_der_public_key(spki)
    try:
        if v["alg"] == "ES256":
            if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
                return "passkey_bad_signature"
            pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        elif v["alg"] == "EdDSA":
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                return "passkey_bad_signature"
            pub.verify(sig, msg)
        else:
            return "passkey_bad_signature"
    except Exception:
        return "passkey_bad_signature"
    return "ok"


def make_assertion(sign, rp_id, origin, target_hex, flags=0x1D, counter=0,
                   typ="webauthn.get", cross=False, challenge=None):
    ad = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + counter.to_bytes(4, "big")
    ch = challenge if challenge is not None else b64u(bytes.fromhex(target_hex))
    cdj = ('{"type":"%s","challenge":"%s","origin":"%s","crossOrigin":%s}'
           % (typ, ch, origin, "true" if cross else "false")).encode()
    sig = sign(ad + hashlib.sha256(cdj).digest())
    return ad, cdj, sig


# ---------------------------------------------------------------------------
# Sealing credentials to the requester
# ---------------------------------------------------------------------------

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEAL_INFO = b"aja-v1 seal"


def x25519_key(label: str):
    sk = x25519.X25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pk


def seal(plaintext: bytes, recipient_pub: bytes, aad: bytes, eph_sk):
    epk = eph_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = eph_sk.exchange(x25519.X25519PublicKey.from_public_bytes(recipient_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + recipient_pub, info=SEAL_INFO).derive(shared)
    ct = AESGCM(key).encrypt(b"\x00" * 12, plaintext, aad)
    return {"epk": "x25519:" + b64u(epk), "ciphertext": b64u(ct)}


def open_sealed(sealed, recipient_sk, aad: bytes):
    try:
        if not sealed["epk"].startswith("x25519:"):
            return None
        epk = unb64u(sealed["epk"][7:])
        rpk = recipient_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        shared = recipient_sk.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + rpk, info=SEAL_INFO).derive(shared)
        return AESGCM(key).decrypt(b"\x00" * 12, unb64u(sealed["ciphertext"]), aad)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# AWS Signature Version 4
# ---------------------------------------------------------------------------

def aws_uri_encode(s: str) -> str:
    out = []
    for b in s.encode("utf-8"):
        c = chr(b)
        if c.isascii() and (c.isalnum() or c in "-_.~"):
            out.append(c)
        else:
            out.append("%%%02X" % b)
    return "".join(out)


def form_body(params):
    return "&".join(aws_uri_encode(k) + "=" + aws_uri_encode(v)
                    for k, v in sorted(params.items(), key=lambda kv: kv[0].encode()))


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4(method, host, path, query, headers, body: bytes, amz_date, region, service, akid, secret):
    """headers: dict of lowercase name -> value, must include host and x-amz-date."""
    names = sorted(headers)
    canonical = "\n".join([
        method, path, query,
        "".join("%s:%s\n" % (n, re.sub(r" +", " ", headers[n]).strip(" ")) for n in names),
        ";".join(names),
        hashlib.sha256(body).hexdigest(),
    ])
    scope = "%s/%s/%s/aws4_request" % (amz_date[:8], region, service)
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                                hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(("AWS4" + secret).encode(), amz_date[:8])
    k = _hmac(k, region)
    k = _hmac(k, service)
    k = _hmac(k, "aws4_request")
    sig = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    auth = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        akid, scope, ";".join(names), sig)
    return {"canonical_request": canonical, "string_to_sign": string_to_sign,
            "signature": sig, "authorization": auth}


def session_policy(actions, resources, source_ips):
    st = ('{"Effect":"Allow","Action":[%s],"Resource":[%s]' % (
        ",".join('"%s"' % a for a in sorted(set(actions), key=lambda x: x.encode())),
        ",".join('"%s"' % r for r in sorted(set(resources), key=lambda x: x.encode()))))
    if source_ips:
        st += ',"Condition":{"IpAddress":{"aws:SourceIp":[%s]}}' % ",".join(
            '"%s"' % ip for ip in sorted(set(source_ips), key=lambda x: x.encode()))
    st += "}"
    return '{"Version":"2012-10-17","Statement":[%s]}' % st


def amz_date(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def iso_utc(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# SSH helpers
# ---------------------------------------------------------------------------

def ssh_ed25519_pub(label: str, comment: str) -> str:
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())
    raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sstr(b):
        return len(b).to_bytes(4, "big") + b
    blob = sstr(b"ssh-ed25519") + sstr(raw)
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + " " + comment


def ssh_fingerprint(authorized_key: str) -> str:
    blob = base64.b64decode(authorized_key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def ssh_serial(request_id: str) -> int:
    return int.from_bytes(hashlib.sha256(request_id.encode()).digest()[:8], "big") >> 11


# ---------------------------------------------------------------------------
# OpenSSH user certificate
# ---------------------------------------------------------------------------

def ssh_user_certificate(cert_key, ca_sk, principal, serial, key_id, valid_after, valid_before,
                         force_command=None, source_address=None, extensions=()):
    """Builds an OpenSSH user certificate (ssh-cert-v01@openssh.com) in
    authorized_keys format. Ed25519 only. Signing is deterministic (Ed25519 has
    no nonce), so a fixed CA key and inputs give a byte-exact certificate."""
    def sstr(b):
        return len(b).to_bytes(4, "big") + b

    key_raw = cert_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                 serialization.PublicFormat.Raw)
    ca_raw = ca_sk.public_key().public_bytes(serialization.Encoding.Raw,
                                              serialization.PublicFormat.Raw)
    body = sstr(b"ssh-cert-v01@openssh.com") + b"\x01"  # user cert
    body += serial.to_bytes(8, "big")
    body += sstr(b"ssh-ed25519") + sstr(key_raw)
    body += sstr((1).to_bytes(4, "big")) + sstr(principal.encode())
    body += valid_after.to_bytes(8, "big")
    body += valid_before.to_bytes(8, "big")
    crit = {}
    if force_command is not None:
        crit[b"force-command"] = force_command.encode()
    if source_address:
        crit[b"source-address"] = ",".join(source_address).encode()
    cb = b""
    for name in sorted(crit):
        cb += sstr(name) + sstr(crit[name])
    body += sstr(cb)
    eb = b""
    for name in sorted(extensions):
        eb += sstr(name.encode()) + sstr(b"")
    body += sstr(eb)
    body += sstr(b"")  # reserved
    sig = ca_sk.sign(body)
    blob = body + sstr(b"ssh-ed25519") + sstr(ca_raw) + sstr(sig)
    return "ssh-ed25519-cert-v01@openssh.com " + base64.b64encode(blob).decode() + " " + key_id


# ---------------------------------------------------------------------------
# Names, paths, durations, glob
# ---------------------------------------------------------------------------

NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
SEG_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")


def valid_path(p: str) -> bool:
    segs = p.split("/")
    return (len(p) <= 512 and 2 <= len(segs) <= 16 and bool(NAME_RE.match(segs[0]))
            and all(SEG_RE.match(s) for s in segs[1:]))


def valid_pattern(p: str) -> bool:
    segs = p.split("/")
    if len(p) > 512 or not 2 <= len(segs) <= 16 or not NAME_RE.match(segs[0]):
        return False
    for i, s in enumerate(segs[1:], start=1):
        if s == "*":
            if i != len(segs) - 1:
                return False
        elif s != "+" and not SEG_RE.match(s):
            return False
    return True


def path_match(pattern: str, path: str) -> bool:
    ps, xs = pattern.split("/"), path.split("/")
    for i, seg in enumerate(ps):
        if seg == "*":
            return len(xs) > i
        if i >= len(xs):
            return False
        if seg == "+":
            continue
        if seg != xs[i]:
            return False
    return len(xs) == len(ps)


def glob_match(pattern: str, s: str) -> bool:
    # '*' matches any run of characters (possibly empty); everything else is literal.
    pi = si = 0
    star = -1
    mark = 0
    while si < len(s):
        if pi < len(pattern) and pattern[pi] == "*":
            star, mark = pi, si
            pi += 1
        elif pi < len(pattern) and pattern[pi] == s[si]:
            pi += 1
            si += 1
        elif star != -1:
            pi = star + 1
            mark += 1
            si = mark
        else:
            return False
    while pi < len(pattern) and pattern[pi] == "*":
        pi += 1
    return pi == len(pattern)


DUR_RE = re.compile(r"([1-9][0-9]{0,6})(s|m|h|d)\Z")


def parse_duration(s: str):
    m = DUR_RE.fullmatch(s)
    if not m:
        return None
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------

def _find(items, name):
    for it in items:
        if it["name"] == name:
            return it
    return None


def _type_of(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "strings"
    return "?"


def constraint_holds(c, params):
    name = c["name"]
    if c.get("absent"):
        return name not in params
    if name not in params:
        return False
    v = params[name]
    t = _type_of(v)
    if "equals" in c and not (_type_of(c["equals"]) == t and c["equals"] == v):
        return False
    if "one_of" in c and not (t in ("string", "int") and any(_type_of(x) == t and x == v for x in c["one_of"])):
        return False
    if "glob" in c and not (t == "string" and any(glob_match(g, v) for g in c["glob"])):
        return False
    if "min" in c and not (t == "int" and v >= c["min"]):
        return False
    if "max" in c and not (t == "int" and v <= c["max"]):
        return False
    if "each_glob" in c and not (t == "strings" and all(any(glob_match(g, x) for g in c["each_glob"]) for x in v)):
        return False
    if "max_items" in c and not (t == "strings" and len(v) <= c["max_items"]):
        return False
    return True


def rule_matches(rule, path, params):
    return path_match(rule["path"], path) and all(constraint_holds(c, params) for c in rule["params"])


def evaluate(bundle, requester, path, params):
    ent = _find(bundle["entities"], requester)
    if ent is None or ent["kind"] != "agent":
        raise AssertionError("requester %r is not an agent" % requester)
    names = set()
    for g in ent["groups"]:
        names |= set(_find(bundle["groups"], g)["policies"])
    matched = []
    for pname in sorted(names, key=lambda s: s.encode()):
        pol = _find(bundle["policies"], pname)
        for idx, r in enumerate(pol["rules"]):
            if rule_matches(r, path, params):
                matched.append((pname, idx, r))
                break
    out_matched = [{"policy": p, "rule": i, "decision": r["decision"]} for p, i, r in matched]
    decisions = {r["decision"] for _, _, r in matched}
    if "deny" in decisions:
        return {"decision": "deny", "error": "policy_denied", "matched": out_matched, "requirements": []}
    if "approve" in decisions:
        reqs = []
        window = None
        for p, i, r in matched:
            if r["decision"] != "approve":
                continue
            a = r["approval"]
            reqs.append({"policy": p, "rule": i, "count": a["count"], "groups": a["groups"],
                         "allow_owner": a["allow_owner"]})
            window = a["window"] if window is None else min(window, a["window"])
        return {"decision": "approve", "matched": out_matched, "requirements": reqs, "window": window}
    if "allow" in decisions:
        return {"decision": "allow", "matched": out_matched, "requirements": []}
    return {"decision": "deny", "error": "no_matching_rule", "matched": [], "requirements": []}


def eligible(bundle, approver, groups, owner, allow_owner):
    e = _find(bundle["entities"], approver)
    if e is None or e["kind"] != "human":
        return False
    if not any(g in e["groups"] for g in groups):
        return False
    if not allow_owner and approver == owner:
        return False
    return True


def requirement_satisfied(bundle, req, requester, approvers):
    owner = _find(bundle["entities"], requester).get("owner")
    n = sum(1 for a in sorted(set(approvers)) if eligible(bundle, a, req["groups"], owner, req["allow_owner"]))
    return n >= req["count"]


def bundle_approval_satisfied(bundle, approvers):
    ba = bundle["settings"]["bundle_approval"]
    n = sum(1 for a in sorted(set(approvers)) if eligible(bundle, a, ba["groups"], None, True))
    return n >= ba["count"]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

RP_ID = "aja.example.com"
APPROVAL_ORIGIN = "https://approve.aja.example.com"
T0 = 1792000000  # 2026-10-14T17:46:40Z

_, ISSUER_SK, ISSUER_PK = ed_key("aja test issuer infra")
_, AGENT_SK, AGENT_PK = ed_key("aja test agent assistant vm")
_, CI_SK, CI_PK = ed_key("aja test agent ci runner")
ALICE_D, ALICE_PUB, ALICE_SPKI = p256_key("aja test passkey alice phone")
BOB_SK, BOB_SPKI = ed_passkey("aja test passkey bob key")
RECIPIENT_SK, RECIPIENT_PK = x25519_key("aja test recipient assistant aws request")
EPHEMERAL_SK, _ = x25519_key("aja test ephemeral issuer seal")
EPHEMERAL_SK2, _ = x25519_key("aja test ephemeral issuer seal documents")


def alice_sign(msg):
    return p256_sign(ALICE_D, msg)


def bob_sign(msg):
    return BOB_SK.sign(msg)


def approval_block(count, groups, allow_owner=True, window=900):
    return {"count": count, "groups": groups, "allow_owner": allow_owner, "window": window}


def rule(path, decision, params=(), approval=None):
    r = {"path": path, "decision": decision, "params": sorted(params, key=lambda c: c["name"].encode())}
    if approval is not None:
        r["approval"] = approval
    return r


TEST_BUNDLE = {
    "type": "aja.bundle.v1",
    "version": 1,
    "settings": {
        "passkey": {"rp_id": RP_ID, "approval_origins": [APPROVAL_ORIGIN],
                    "allow_backup_eligible": False},
        "bundle_approval": {"count": 2, "groups": ["admins"]},
        "bundle_max_age": 2592000,
    },
    "issuers": [{"name": "infra", "public_key": ISSUER_PK}],
    "auth_mounts": [
        {"name": "agents", "type": "agentkey"},
        {"name": "passkeys", "type": "passkey"},
        {"name": "sso", "type": "oidc"},
    ],
    "target_mounts": [
        {"name": "aws", "type": "aws", "issuer": "infra"},
        {"name": "ssh", "type": "ssh", "issuer": "infra"},
    ],
    "entities": [
        {"name": "alice", "kind": "human", "groups": ["admins"],
         "credentials": [{"name": "phone", "type": "passkey", "alg": "ES256",
                          "public_key": ALICE_SPKI, "webauthn_id": b64u(b"alice-phone-cred")}],
         "aliases": [{"mount": "sso", "subject": "alice-sub"}]},
        {"name": "assistant", "kind": "agent", "owner": "alice",
         "groups": ["agents"],
         "credentials": [{"name": "vm", "type": "ed25519", "public_key": AGENT_PK}],
         "aliases": []},
        {"name": "bob", "kind": "human", "groups": ["admins", "ops"],
         "credentials": [{"name": "key", "type": "passkey", "alg": "EdDSA",
                          "public_key": BOB_SPKI, "webauthn_id": b64u(b"bob-key-cred")}],
         "aliases": [{"mount": "sso", "subject": "bob-sub"}]},
        {"name": "carol", "kind": "human", "groups": ["ops"],
         "credentials": [], "aliases": []},
        {"name": "ci", "kind": "agent", "owner": "bob",
         "groups": ["ci"],
         "credentials": [{"name": "runner", "type": "ed25519", "public_key": CI_PK}],
         "aliases": []},
    ],
    "groups": [
        {"name": "admins", "policies": []},
        {"name": "agents", "policies": ["agent-base", "guard", "prod-review"]},
        {"name": "ci", "policies": ["ci"]},
        {"name": "ops", "policies": []},
    ],
    "policies": [
        {"name": "agent-base", "rules": [
            rule("ssh/hosts/+/certificate", "allow", params=[
                {"name": "login", "equals": "readonly"},
                {"name": "ttl_seconds", "max": 1800},
                {"name": "permit_port_forwarding", "equals": False},
            ]),
            rule("ssh/hosts/+/certificate", "approve", params=[{"name": "ttl_seconds", "max": 14400}],
                 approval=approval_block(1, ["admins"])),
            rule("aws/accounts/+/roles/readonly/assume", "allow", params=[
                {"name": "actions", "each_glob": ["s3:Get*", "s3:List*"]},
                {"name": "ttl_seconds", "max": 900},
            ]),
            rule("aws/accounts/+/roles/+/assume", "approve",
                 approval=approval_block(1, ["admins"], window=600)),
        ]},
        {"name": "ci", "rules": [
            rule("aws/accounts/dev/roles/deploy/assume", "approve",
                 approval=approval_block(1, ["ops"], allow_owner=False)),
        ]},
        {"name": "guard", "rules": [
            rule("ssh/hosts/bastion/*", "deny"),
            rule("aws/accounts/+/roles/admin/*", "deny"),
        ]},
        {"name": "prod-review", "rules": [
            rule("aws/accounts/prod/*", "approve", approval=approval_block(1, ["ops"])),
        ]},
    ],
}
GENESIS = hexd(TEST_BUNDLE)  # digest of the test genesis bundle

# ---------------------------------------------------------------------------
# Vector builders
# ---------------------------------------------------------------------------

def build_aws_grant():
    """The aws_grant worked example. Shared by
    v_documents and v_passkey."""
    aws_req = {
        "type": "aja.request.v1",
        "id": "req_01JABCDEFGHJKMNPQRSTVWXYZ2",
        "key": "cred:assistant/vm",
        "path": "aws/accounts/prod/roles/deploy/assume",
        "params": {"actions": ["s3:PutObject"], "resources": ["arn:aws:s3:::example-bucket/releases/*"],
                   "ttl_seconds": 900},
        "reason": "Upload release 1.2 artefacts",
        "recipient": "x25519:" + b64u(RECIPIENT_PK),
        "created_at": T0 + 200,
        "genesis": GENESIS,
    }
    aws_ev = evaluate(TEST_BUNDLE, "assistant", aws_req["path"], aws_req["params"])
    assert aws_ev["decision"] == "approve" and len(aws_ev["requirements"]) == 2
    policy = session_policy(aws_req["params"]["actions"], aws_req["params"]["resources"], ["203.0.113.4/32"])
    aws_grant = {
        "type": "aja.grant.v1",
        "request_digest": hexd(aws_req),
        "request_id": aws_req["id"],
        "issuer": "infra",
        "requester": "assistant",
        "requester_kind": "agent",
        "owner": "alice",
        "path": aws_req["path"],
        "action": "aws.assume-role",
        "params": aws_req["params"],
        "reason": aws_req["reason"],
        "recipient": aws_req["recipient"],
        "preview": {
            "account": "prod",
            "account_id": "123456789012",
            "role": "deploy",
            "role_arn": "arn:aws:iam::123456789012:role/aja-deploy",
            "region": "eu-west-2",
            "session_name": aws_req["id"],
            "source_identity": "assistant",
            "session_policy": policy,
            "tags": [{"key": "aja-request-id", "value": aws_req["id"]},
                     {"key": "aja-requester", "value": "assistant"}],
        },
        "ttl": 900,
        "decision": aws_ev["decision"],
        "requirements": aws_ev["requirements"],
        "prepared_at": T0 + 201,
        "expires_at": T0 + 201 + aws_ev["window"],
        "bundle": hexd(TEST_BUNDLE),
    }
    return aws_req, aws_grant, policy


# Digest of the aws_grant worked example, for the sign-in-replay passkey vector.
AWS_GRANT_HEX = hexd(build_aws_grant()[1])


def v_b64u():
    cases = []
    for s in [
        "",           # valid: zero bytes
        "QQ",         # valid: 1 byte
        "QQQ",        # valid: 2 bytes
        "QQQQ",       # valid: 3 bytes
        "AAAA",       # valid: 3 zero bytes
        "QaZ9",       # valid: 3 bytes, mixed case/digits from the full alphabet
        "QQQQQQ",     # valid: 4 bytes
        "Q==",        # padding
        "abcd=",      # padding
        "a+b",        # bad character: +
        "a/b",        # bad character: /
        "a b",        # bad character: space
        "a\t",        # bad character: tab
        "Q",          # length 1 mod 4
        "Q====",      # length 1 mod 4 (padding check first: has =)
        "AB",         # non-zero trailing bits (decodes to 0x00, re-encodes to "AA")
        "AC",         # non-zero trailing bits
        "AR",         # non-zero trailing bits
    ]:
        cases.append(b64u_status(s))
    return {
        "description": "b64u: base64url without padding. "
                       "Decoders MUST reject `=` (padding), characters outside "
                       "[A-Za-z0-9_-] (bad character), lengths congruent to 1 mod 4, "
                       "and non-zero trailing bits (a string that does not re-encode to "
                       "itself). Each case gives the exact verdict: ok with the decoded "
                       "byte length, or the failure reason.",
        "cases": cases,
    }


def v_cjson():
    valid = [
        ("empty object", '{}', '{}'),
        ("empty array", '[]', '[]'),
        ("whitespace stripped", ' { "b" : 1 ,\n\t"a" : [ true , false ] } ', '{"a":[true,false],"b":1}'),
        ("keys sorted bytewise", '{"b_2":1,"b":2,"a9":3,"a_":4}', '{"a9":3,"a_":4,"b":2,"b_2":1}'),
        ("nested sort", '{"z":{"y":1,"x":2},"a":[{"d":1,"c":2}]}', '{"a":[{"c":2,"d":1}],"z":{"x":2,"y":1}}'),
        ("integers", '[0,-1,42,9007199254740991,-9007199254740991]', '[0,-1,42,9007199254740991,-9007199254740991]'),
        ("solidus unescaped", '"a\\/b"', '"a/b"'),
        ("short escapes", '"\\b\\f\\n\\r\\t\\"\\\\"', '"\\b\\f\\n\\r\\t\\"\\\\"'),
        ("control escaped lowercase hex", '"\\u001F\\u0000\\u007f"', '"\\u001f\\u0000\x7f"'),
        ("unicode escape decoded", '"\\u00e9\\u65e5"', '"é日"'),
        ("surrogate pair decoded", '"\\ud83d\\ude00"', '"\U0001F600"'),
        ("raw non-ascii kept", '"café  "', '"café  "'),
        ("html chars literal", '"<a href=\'x\'>&amp;</a>"', '"<a href=\'x\'>&amp;</a>"'),
        ("top-level string", '"x"', '"x"'),
        ("top-level int", '7', '7'),
        ("depth 32 ok", "[" * 32 + "]" * 32, "[" * 32 + "]" * 32),
    ]
    invalid = [
        ("null value", '{"a":null}', "cjson_null"),
        ("top-level null", 'null', "cjson_null"),
        ("float fraction", '[1.0]', "cjson_float"),
        ("float exponent", '[1e3]', "cjson_float"),
        ("negative zero", '[-0]', "cjson_negative_zero"),
        ("int above range", '[9007199254740992]', "cjson_int_range"),
        ("int below range", '[-9007199254740992]', "cjson_int_range"),
        ("leading zero", '[01]', "cjson_syntax"),
        ("trailing comma", '[1,]', "cjson_syntax"),
        ("trailing data", '{} {}', "cjson_syntax"),
        ("bom", '﻿{}', "cjson_syntax"),
        ("raw control in string", '"a\x01b"', "cjson_syntax"),
        ("bad escape", '"\\x41"', "cjson_syntax"),
        ("single quotes", "{'a':1}", "cjson_syntax"),
        ("NaN literal", '[NaN]', "cjson_syntax"),
        ("duplicate key", '{"a":1,"a":2}', "cjson_duplicate_key"),
        ("uppercase key", '{"A":1}', "cjson_invalid_key"),
        ("hyphen key", '{"a-b":1}', "cjson_invalid_key"),
        ("key starts with digit", '{"1a":1}', "cjson_invalid_key"),
        ("key too long", '{"' + "a" * 65 + '":1}', "cjson_invalid_key"),
        ("lone high surrogate", '"\\ud800"', "cjson_invalid_utf8"),
        ("lone low surrogate", '"\\udc00"', "cjson_invalid_utf8"),
        ("high surrogate then non-low", '"\\ud800\\u0041"', "cjson_invalid_utf8"),
        ("depth 33", "[" * 33 + "]" * 33, "cjson_too_deep"),
        ("first violation wins: key before value", '{"A":1.5}', "cjson_invalid_key"),
        ("first violation wins: value order", '[1.5,null]', "cjson_float"),
        ("duplicate detected before its value", '{"a":1,"a":null}', "cjson_duplicate_key"),
        ("empty input", '', "cjson_syntax"),
    ]
    cases = []
    for name, inp, out in valid:
        got = canonicalize(inp.encode())
        assert got == out.encode(), (name, got, out)
        cases.append({"name": name, "input_b64u": b64u(inp.encode()), "canonical": out})
    for name, inp, code in invalid:
        try:
            canonicalize(inp.encode())
            raise AssertionError("expected error: " + name)
        except CJSONError as e:
            assert e.code == code, (name, e.code, code)
        cases.append({"name": name, "input_b64u": b64u(inp.encode()), "error": code})
    for name, raw, code in [
        ("invalid utf8 byte", b'"\xff"', "cjson_invalid_utf8"),
        ("overlong encoding", b'"\xc0\xaf"', "cjson_invalid_utf8"),
        ("utf8 encoded surrogate", b'"\xed\xa0\x80"', "cjson_invalid_utf8"),
        # Whole-input UTF-8 is checked before parsing: the
        # trailing invalid byte is reported even though the value that precedes it
        # would already be a cjson_float.
        ("whole input utf8 checked before parsing", b'[1.5, "\xff"]', "cjson_invalid_utf8"),
        # Length limit: 4 MiB + 1 bytes.
        ("input over 4 MiB", b"\x00" * (4 * 1024 * 1024) + b"{}", "cjson_too_large"),
    ]:
        try:
            canonicalize(raw)
            raise AssertionError(name)
        except CJSONError as e:
            assert e.code == code, (name, e.code)
        cases.append({"name": name, "input_b64u": b64u(raw), "error": code})
    # Additional negative cases: -01, nul/tru, escaped keys,
    # surrogate escapes in keys, depth 33 of objects, the 64-char key boundary, non-JSON
    # whitespace and raw U+2029.
    for name, inp, code in [
        ("-01 is negative zero then trailing", "[-01]", "cjson_negative_zero"),
        ("nul literal", "[nul]", "cjson_syntax"),
        ("tru literal", "[tru]", "cjson_syntax"),
        ("escaped key decodes to an invalid key (uppercase)", '{"\\u0041":1}', "cjson_invalid_key"),
        ("escaped key decodes to a valid key (\\u0061)", '{"\\u0061":1}', 'canonical'),
        ("surrogate escape in a key", '{"\\ud83d\\ude00":1}', "cjson_invalid_key"),
        ("depth 33 of objects", ("{\"a\":" * 33) + ("}" * 33), "cjson_too_deep"),
        ("key 64 characters is valid", '{"' + "a" * 64 + '":1}', 'canonical'),
        ("key 65 characters is invalid", '{"' + "a" * 65 + '":1}', "cjson_invalid_key"),
        ("form feed is not whitespace", '{\f"a":1}', "cjson_syntax"),
        ("nbsp is not whitespace", '{\u00a0"a":1}', "cjson_syntax"),
        ("raw U+2029 is not whitespace", '{\u2029"a":1}', "cjson_syntax"),
    ]:
        try:
            got = canonicalize(inp.encode())
            if code == 'canonical':
                cases.append({"name": name, "input_b64u": b64u(inp.encode()), "canonical": got.decode()})
                continue
            raise AssertionError("expected error: " + name)
        except CJSONError as e:
            assert e.code == code, (name, e.code, code)
            cases.append({"name": name, "input_b64u": b64u(inp.encode()), "error": code})
    return {
        "description": "Canonical JSON. input_b64u is the raw input bytes (base64url, no padding). "
                       "Either canonical (exact output text) or error (exact code) is present.",
        "cases": cases,
    }


def v_digest():
    docs = [
        {},
        {"type": "aja.example.v1", "n": 1},
        {"type": "aja.example.v1", "text": "café", "list": ["b", "a"]},
    ]
    return {
        "description": "digest = SHA-256(\"aja-v1\" || 0x00 || canonical). doc is given as canonical text.",
        "domain_prefix_hex": DOMAIN.hex(),
        "cases": [{"canonical": cjson_encode(d).decode(), "digest": hexd(d)} for d in docs],
    }


def v_ed25519():
    cases = []
    for label in ["aja test agent assistant vm"]:
        seed, sk, pk = ed_key(label)
        doc = {"type": "aja.example.v1", "label": label}
        cases.append({"seed_hex": seed.hex(), "public_key": pk, "doc_canonical": cjson_encode(doc).decode(),
                      "digest": hexd(doc), "signature": ed_sign(sk, doc)})
    return {"description": "Ed25519 keys from 32-byte seeds; signature = Ed25519(seed, digest bytes). "
                           "public_key uses the ed25519:<b64u> form.", "cases": cases}


def v_passkey():
    target = hexd({"type": "aja.example.v1", "purpose": "passkey vectors"})
    other = hexd({"type": "aja.example.v1", "purpose": "something else"})

    def case(name, signer, spki, alg, expect, **kw):
        abe = kw.pop("allow_backup_eligible", False)
        ad, cdj, sig = make_assertion(signer, kw.pop("rp_id_signed", RP_ID),
                                      kw.pop("origin", APPROVAL_ORIGIN), target, **kw)
        v = {"name": name, "alg": alg, "public_key": spki, "rp_id": RP_ID,
             "origins": [APPROVAL_ORIGIN], "target": target,
             "allow_backup_eligible": abe,
             "authenticator_data": b64u(ad), "client_data_json": b64u(cdj), "signature": b64u(sig)}
        return v, expect

    raw = [
        case("ES256 valid (BE/BS flags set)", alice_sign, ALICE_SPKI, "ES256", "ok",
             allow_backup_eligible=True),
        case("EdDSA valid", bob_sign, BOB_SPKI, "EdDSA", "ok", flags=0x05),
        case("ES256 valid with non-zero counter", alice_sign, ALICE_SPKI, "ES256", "ok", counter=7,
             flags=0x05),
        case("BE flag set, not allowed", alice_sign, ALICE_SPKI, "ES256",
             "passkey_backup_eligible"),
        case("BE flag set, allowed", alice_sign, ALICE_SPKI, "ES256", "ok",
             allow_backup_eligible=True),
        case("BS flag only (0x40), allowed by default", alice_sign, ALICE_SPKI, "ES256", "ok",
             flags=0x45),
        case("UP and UV only", alice_sign, ALICE_SPKI, "ES256", "ok", flags=0x05),
        case("rp id mismatch", alice_sign, ALICE_SPKI, "ES256", "passkey_rpid_mismatch",
             rp_id_signed="evil.example.com", flags=0x05),
        case("user not present", alice_sign, ALICE_SPKI, "ES256", "passkey_user_not_present", flags=0x04),
        case("user not verified", alice_sign, ALICE_SPKI, "ES256", "passkey_user_not_verified", flags=0x01),
        case("wrong type", alice_sign, ALICE_SPKI, "ES256", "passkey_wrong_type",
             typ="webauthn.create", flags=0x05),
        case("challenge for another target", alice_sign, ALICE_SPKI, "ES256", "passkey_challenge_mismatch",
             challenge=b64u(bytes.fromhex(other)), flags=0x05),
        case("origin not allowed", alice_sign, ALICE_SPKI, "ES256", "passkey_origin_not_allowed",
             origin="https://aja.example.com", flags=0x05),
        case("cross origin", alice_sign, ALICE_SPKI, "ES256", "passkey_cross_origin", cross=True,
             flags=0x05),
        case("signature by another key", bob_sign, ALICE_SPKI, "ES256", "passkey_bad_signature",
             flags=0x05),
    ]
    cases = []
    for v, expect in raw:
        got = passkey_verify(v)
        assert got == expect, (v["name"], got, expect)
        v["expect"] = expect
        cases.append(v)
    base = dict(cases[1])  # EdDSA valid (flags=0x05, no BE)
    t1 = dict(base, name="authenticator data too short",
              authenticator_data=b64u(unb64u(base["authenticator_data"])[:36]), expect="passkey_bad_authdata")
    t2 = dict(base, name="client data not JSON", client_data_json=b64u(b"not json"), expect="passkey_bad_client_data")
    t3 = dict(base, name="client data tampered after signing",
              client_data_json=b64u(unb64u(base["client_data_json"]).replace(
                  b'"crossOrigin":false', b'"crossOrigin":false ')),
              expect="passkey_bad_signature")
    for t in (t1, t2, t3):
        got = passkey_verify(t)
        assert got == t["expect"], (t["name"], got)
        cases.append(t)

    # Sign-in challenge. A sign-in assertion is made over
    # signin_challenge(nonce); a valid one must fail as an approval for the grant
    # digest of an existing vector (passkey_challenge_mismatch).
    ch = signin_challenge(SIGNIN_NONCE)
    s_ad, s_cdj, s_sig = make_assertion(alice_sign, RP_ID, APPROVAL_ORIGIN, ch.hex(), flags=0x05)
    signin_case = {"name": "sign-in assertion over the grant digest",
                   "alg": "ES256", "public_key": ALICE_SPKI, "rp_id": RP_ID,
                   "origins": [APPROVAL_ORIGIN], "target": AWS_GRANT_HEX,
                   "allow_backup_eligible": False,
                   "authenticator_data": b64u(s_ad), "client_data_json": b64u(s_cdj),
                   "signature": b64u(s_sig)}
    got = passkey_verify(signin_case)
    assert got == "passkey_challenge_mismatch", (got,)
    signin_case["expect"] = "passkey_challenge_mismatch"
    cases.append(signin_case)
    return {"description": "Passkey assertion verification. Apply checks in the order listed on passkey.Verify; "
                           "expect is \"ok\" or the first failing check's error code. `target` is the expected "
                           "32-byte challenge in hex. `allow_backup_eligible` (per case) is the value of "
                           "settings.passkey.allow_backup_eligible for that case (default false). "
                           "`signin_challenge` is the fixed vector for "
                           "signin_challenge(nonce) = SHA-256(\"aja-v1 signin\" || 0x00 || nonce).", "cases": cases,
            "signin_challenge": {"nonce": b64u(SIGNIN_NONCE), "challenge": ch.hex()}}


def v_pathmatch():
    pairs = [
        ("ssh/hosts/+/certificate", "ssh/hosts/web1/certificate", True),
        ("ssh/hosts/+/certificate", "ssh/hosts/web1/other", False),
        ("ssh/hosts/+/certificate", "ssh/hosts/certificate", False),
        ("ssh/*", "ssh/hosts/web1/certificate", True),
        ("ssh/*", "ssh", False),
        ("aws/accounts/prod/*", "aws/accounts/prod/roles/deploy/assume", True),
        ("aws/accounts/prod/*", "aws/accounts/dev/roles/deploy/assume", False),
        ("aws/+", "aws/x/y", False),
        ("ssh/hosts/web1/certificate", "ssh/hosts/web1/certificate", True),
        ("ssh/hosts/web1/certificate", "ssh/hosts/web1/certificate/x", False),
        ("aws/accounts/+/roles/admin/*", "aws/accounts/prod/roles/admin/assume", True),
        ("ssh/*", "aws/accounts/prod", False),
    ]
    patterns = ["ssh/*", "aws/accounts/+/roles/+/assume", "+/hosts", "*", "ssh", "ssh/a/*/b",
                "SSH/x", "ssh/a b", "ssh/.hidden", "ssh/a/**", "ssh/a+", "ssh/" + "a/" * 14 + "b",
                "ssh/" + "a/" * 15 + "b", "1ssh/x"]
    paths = ["ssh/hosts/web1/certificate", "aws/accounts/prod/roles/deploy/assume", "ssh/+/x", "ssh/a/*",
             "ssh", "ssh/Web1", "ssh/a..b", "ssh/x/", "ssh//x", "-ssh/x"]
    for p, x, want in pairs:
        assert path_match(p, x) == want, (p, x)
    return {"description": "Policy path pattern matching, and validity of patterns and concrete paths.",
            "match": [{"pattern": p, "path": x, "match": w} for p, x, w in pairs],
            "valid_pattern": [{"pattern": p, "valid": valid_pattern(p)} for p in patterns],
            "valid_path": [{"path": p, "valid": valid_path(p)} for p in paths]}


def v_glob():
    pairs = [
        ("s3:Get*", "s3:GetObject", True),
        ("s3:Get*", "s3:PutObject", False),
        ("arn:aws:s3:::example-bucket/*", "arn:aws:s3:::example-bucket/a/b.txt", True),
        ("arn:aws:s3:::example-bucket/*", "arn:aws:s3:::example-bucket-2/a", False),
        ("*", "", True),
        ("", "", True),
        ("", "a", False),
        ("a*b*c", "abc", True),
        ("a*b*c", "axxbyyc", True),
        ("a*b*c", "axxbyy", False),
        ("*.example.com", "web1.example.com", True),
        ("a?c", "abc", False),
        ("a?c", "a?c", True),
    ]
    for p, s, w in pairs:
        assert glob_match(p, s) == w, (p, s)
    return {"description": "Glob: '*' matches any run of characters (including empty and '/'); "
                           "every other character, including '?', is literal; whole-string match.",
            "cases": [{"pattern": p, "value": s, "match": w} for p, s, w in pairs]}


def v_duration():
    items = ["30s", "15m", "4h", "1s", "9999999h", "1d", "720h", "90d", "0s", "01m", "1h30m", "", "m", "10M", " 5m"]
    return {"description": "Duration strings in HCL sources compile to integer seconds; null means invalid.",
            "cases": [{"input": s, "seconds": parse_duration(s)} for s in items]}


import unicodedata as _ud

# Rejected code point ranges (categories Cf, Zl, Zp), per the normative table in
# the encoding rules (Unicode 15.1.0). (first, last, category).
UNICODE_REJECTED_RANGES = [
    (0x00AD, 0x00AD, "Cf"),
    (0x0600, 0x0605, "Cf"),
    (0x061C, 0x061C, "Cf"),
    (0x06DD, 0x06DD, "Cf"),
    (0x070F, 0x070F, "Cf"),
    (0x0890, 0x0891, "Cf"),
    (0x08E2, 0x08E2, "Cf"),
    (0x180E, 0x180E, "Cf"),
    (0x200B, 0x200F, "Cf"),
    (0x2028, 0x2028, "Zl"),
    (0x2029, 0x2029, "Zp"),
    (0x202A, 0x202E, "Cf"),
    (0x2060, 0x2064, "Cf"),
    (0x2066, 0x206F, "Cf"),
    (0xFEFF, 0xFEFF, "Cf"),
    (0xFFF9, 0xFFFB, "Cf"),
    (0x110BD, 0x110BD, "Cf"),
    (0x110CD, 0x110CD, "Cf"),
    (0x13430, 0x1343F, "Cf"),
    (0x1BCA0, 0x1BCA3, "Cf"),
    (0x1D173, 0x1D17A, "Cf"),
    (0xE0001, 0xE0001, "Cf"),
    (0xE0020, 0xE007F, "Cf"),
]


def _check_unicode_ranges():
    """Consistency check, only when the interpreter's Unicode Data version is 15.1.0:
    collapsing the Cf, Zl and Zp code points must give exactly UNICODE_REJECTED_RANGES."""
    if _ud.unidata_version != "15.1.0":
        return
    ranges = []
    start = prev = None
    prev_cat = None
    for cp in range(0x110000):
        cat = _ud.category(chr(cp))
        if cat not in ("Cf", "Zl", "Zp"):
            continue
        if start is None:
            start = prev = cp
            prev_cat = cat
        elif cp == prev + 1 and cat == prev_cat:
            prev = cp
        else:
            ranges.append((start, prev, prev_cat))
            start = prev = cp
            prev_cat = cat
    if start is not None:
        ranges.append((start, prev, prev_cat))
    assert ranges == UNICODE_REJECTED_RANGES, "UNICODE_REJECTED_RANGES diverges from Unicode 15.1.0"


def v_unicode():
    _check_unicode_ranges()
    out = []
    for a, b, cat in UNICODE_REJECTED_RANGES:
        out.append({"from": "U+%04X" % a, "to": "U+%04X" % b, "category": cat})
    # Sample code points: one inside each range, one before the first, one after the last.
    samples = []
    for a, b, _cat in UNICODE_REJECTED_RANGES:
        samples.append(("U+%04X" % a, True))
        if b != a:
            samples.append(("U+%04X" % ((a + b) // 2), True))
            samples.append(("U+%04X" % b, True))
    # Add a few known non-rejected code points for coverage.
    for cp, cat in [(0x20, "Space"), (0x7E, "~"), (0x2000, "EN QUAD"), (0x2010, "HYPHEN"),
                    (0x2026, "HORIZONTAL ELLIPSIS"), (0x20AC, "EURO SIGN"),
                    (0x3042, "HIRAGANA A"), (0x1F600, "GRIN")]:
        samples.append(("U+%04X" % cp, False))
    # De-dup preserving order.
    seen = set()
    dedup = []
    for s, rej in samples:
        if s in seen:
            continue
        seen.add(s)
        dedup.append({"codepoint": s, "rejected": rej})
    return {
        "description": "Rejected Unicode code point ranges (categories Cf, Zl, Zp) for reason "
                       "and params string values, per Unicode 15.1.0. "
                       "A string is rejected if any of its code points lies in any of the ranges. "
                       "samples lists a few code points and whether they are in the rejected set.",
        "unicode_version": "15.1.0",
        "ranges": out,
        "samples": dedup,
    }


def v_policy():
    b = TEST_BUNDLE
    ssh = "ssh/hosts/web1/certificate"
    sshp = {"login": "readonly", "public_key": "ssh-ed25519 AAAA", "ttl_seconds": 900,
            "permit_pty": False, "permit_port_forwarding": False, "permit_agent_forwarding": False}
    aws_ro = "aws/accounts/dev/roles/readonly/assume"
    awsp = {"actions": ["s3:GetObject", "s3:ListBucket"], "resources": ["arn:aws:s3:::example-bucket/*"],
            "ttl_seconds": 900}
    cases = [
        ("ssh readonly, short, no forwarding -> allow", "assistant", ssh, sshp),
        ("ssh readonly, 1h -> first rule fails max, approve", "assistant", ssh, dict(sshp, ttl_seconds=3600)),
        ("ssh deploy -> approve", "assistant", ssh, dict(sshp, login="deploy")),
        ("ssh readonly with port forwarding -> approve", "assistant", ssh, dict(sshp, permit_port_forwarding=True)),
        ("ssh to bastion -> guard (via group agents) denies", "assistant", "ssh/hosts/bastion/certificate", sshp),
        ("ssh ttl above every rule -> no matching rule", "assistant", ssh, dict(sshp, ttl_seconds=20000)),
        ("ssh ttl as a string -> constraints fail -> approve rule also fails -> deny", "assistant", ssh,
         dict(sshp, ttl_seconds="900")),
        ("aws dev readonly, read actions, 15m -> allow", "assistant", aws_ro, awsp),
        ("aws dev readonly with a write action -> each_glob fails -> approve", "assistant", aws_ro,
         dict(awsp, actions=["s3:GetObject", "s3:PutObject"])),
        ("aws dev readonly, empty actions list -> each_glob holds vacuously -> allow", "assistant", aws_ro,
         dict(awsp, actions=[])),
        ("aws dev readonly, 1h -> approve", "assistant", aws_ro, dict(awsp, ttl_seconds=3600)),
        ("aws prod readonly -> allow in agent-base but prod-review approves; most restrictive wins",
         "assistant", "aws/accounts/prod/roles/readonly/assume", awsp),
        ("aws prod deploy -> two approve policies, window is the minimum", "assistant",
         "aws/accounts/prod/roles/deploy/assume", dict(awsp, actions=["s3:PutObject"])),
        ("aws admin role -> guard denies", "assistant", "aws/accounts/dev/roles/admin/assume", awsp),
        ("ci dev deploy -> approve by ops, owner excluded", "ci", "aws/accounts/dev/roles/deploy/assume", awsp),
        ("ci ssh -> no matching rule", "ci", ssh, sshp),
    ]
    robustness = {"ssh ttl as a string -> constraints fail -> approve rule also fails -> deny",
                  "aws dev readonly, empty actions list -> each_glob holds vacuously -> allow"}
    out = []
    for name, who, path, params in cases:
        entry = {"name": name, "requester": who, "path": path, "params": params,
                 "expect": evaluate(b, who, path, params)}
        if name in robustness:
            entry["note"] = "robustness test: params that would not pass connector validation"
        out.append(entry)
    admin1 = {"policy": "agent-base", "rule": 1, "count": 1, "groups": ["admins"], "allow_owner": True}
    admin_no_owner = {"policy": "agent-base", "rule": 3, "count": 1, "groups": ["ops"], "allow_owner": False}
    two_admins = {"policy": "agent-base", "rule": 1, "count": 2, "groups": ["admins"], "allow_owner": True}
    ops1 = {"policy": "ci", "rule": 0, "count": 1, "groups": ["ops"], "allow_owner": True}
    sat = []
    for name, req, who, approvers in [
        ("owner approves agent request", admin1, "assistant", ["alice"]),
        ("owner excluded", admin_no_owner, "assistant", ["alice"]),
        ("other admin when owner excluded", admin_no_owner, "assistant", ["bob"]),
        ("two admins needed, one given", two_admins, "assistant", ["bob"]),
        ("two admins given", two_admins, "assistant", ["alice", "bob"]),
        ("duplicate approver counts once", two_admins, "assistant", ["alice", "alice"]),
        ("ops member", ops1, "assistant", ["bob"]),
        ("non-member", ops1, "assistant", ["alice"]),
        ("agent cannot approve", admin1, "ci", ["assistant"]),
        ("unknown approver ignored", admin1, "assistant", ["mallory", "bob"]),
    ]:
        sat.append({"name": name, "requirement": req, "requester": who, "approvers": approvers,
                    "satisfied": requirement_satisfied(b, req, who, approvers)})
    ba_names = ["alice alone", "alice and bob", "bob and carol", "duplicate alice"]
    ba_list = (["alice"], ["alice", "bob"], ["bob", "carol"], ["alice", "alice"])
    bsat = [{"name": n, "approvers": a, "satisfied": bundle_approval_satisfied(b, a)}
            for n, a in zip(ba_names, ba_list)]
    return {
        "description": "Policy evaluation against the compiled bundle below. expect is the exact "
                       "evaluation object; error is present only for deny.",
        "bundle": b,
        "bundle_digest": hexd(b),
        "cases": out,
        "requirement_cases": sat,
        "bundle_approval_cases": bsat,
    }


def v_audit():
    entries = []
    prev = "0" * 64
    rid = "req_01JABCDEFGHJKMNPQRSTVWXYZ0"
    events = [
        ("request.prepared", rid, {"grant": "11" * 32, "decision": "allow", "action": "ssh.certificate",
                                   "path": "ssh/hosts/web1/certificate"}),
        ("request.issuing", rid, {"grant": "11" * 32}),
        ("request.issued", rid, {"grant": "11" * 32, "issuance": "22" * 32, "status": "succeeded",
                                 "not_after": T0 + 960}),
    ]
    for i, (ev, r, data) in enumerate(events, start=1):
        e = {"type": "aja.audit.v1", "log": "issuer:infra", "seq": i, "prev": prev,
             "time": T0 + i, "event": ev, "request_id": r, "data": data}
        h = hexd(e)
        entries.append({"line": cjson_encode(e).decode(), "digest": h})
        prev = h
    cp = {"type": "aja.checkpoint.v1", "log": "issuer:infra", "seq": 3, "head": prev, "time": T0 + 10}
    return {"description": "Audit chain: each line is the canonical entry; prev of entry n is the digest of "
                           "entry n-1; seq 1 has prev = 64 zeros. The checkpoint is signed by the issuer key.",
            "entries": entries,
            "checkpoint": {"doc": cp, "digest": hexd(cp), "signature": ed_sign(ISSUER_SK, cp),
                           "public_key": ISSUER_PK}}


def v_http():
    body = b'{"bundle":"' + GENESIS.encode() + b'","wait_seconds":25}'
    doc = {"type": "aja.http.v1", "method": "POST", "path": "/v1/issuer/poll", "query": "",
           "body_sha256": hashlib.sha256(body).hexdigest(), "key": "issuer:infra",
           "timestamp": T0, "nonce": b64u(hashlib.sha256(b"nonce").digest()[:16]),
           "genesis": GENESIS}
    doc2 = {"type": "aja.http.v1", "method": "GET", "path": "/v1/requests/req_01JABCDEFGHJKMNPQRSTVWXYZ0/wait",
            "query": "after=3&timeout=30", "body_sha256": hashlib.sha256(b"").hexdigest(),
            "key": "cred:assistant/vm", "timestamp": T0 + 5, "nonce": b64u(hashlib.sha256(b"nonce2").digest()[:16]),
            "genesis": GENESIS}
    return {"description": "HTTP request signing. The genesis field is the digest of the test genesis "
                       "bundle (TEST_BUNDLE). Headers: AJA-Key, AJA-Timestamp, AJA-Nonce, AJA-Signature.",
            "cases": [
                {"body_b64u": b64u(body), "doc": doc, "digest": hexd(doc), "public_key": ISSUER_PK,
                 "signature": ed_sign(ISSUER_SK, doc)},
                {"body_b64u": "", "doc": doc2, "digest": hexd(doc2), "public_key": AGENT_PK,
                 "signature": ed_sign(AGENT_SK, doc2)},
            ]}


def v_seal():
    aad = hashlib.sha256(b"example grant digest").digest()
    pt = cjson_encode({"secret_access_key": "example-secret", "session_token": "example-token"})
    sealed = seal(pt, RECIPIENT_PK, aad, EPHEMERAL_SK)
    assert open_sealed(sealed, RECIPIENT_SK, aad) == pt
    tampered = dict(sealed, ciphertext=b64u(bytes([unb64u(sealed["ciphertext"])[0] ^ 1]) + unb64u(sealed["ciphertext"])[1:]))
    other_sk, _ = x25519_key("aja test someone else")
    fails = [
        ("wrong aad", sealed, RECIPIENT_SK, hashlib.sha256(b"another grant").digest()),
        ("tampered ciphertext", tampered, RECIPIENT_SK, aad),
        ("wrong recipient", sealed, other_sk, aad),
    ]
    for name, s, sk, a in fails:
        assert open_sealed(s, sk, a) is None, name

    def priv_hex(sk):
        return sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption()).hex()
    return {
        "description": "Sealing: X25519(ephemeral, recipient) -> HKDF-SHA256(salt = epk || recipient, info = "
                       "'aja-v1 seal', 32 bytes) -> AES-256-GCM with a zero nonce and aad = the grant digest bytes.",
        "recipient_private_hex": priv_hex(RECIPIENT_SK),
        "recipient": "x25519:" + b64u(RECIPIENT_PK),
        "ephemeral_private_hex": priv_hex(EPHEMERAL_SK),
        "aad_hex": aad.hex(),
        "plaintext": pt.decode(),
        "sealed": sealed,
        "open_failures": [{"name": n, "sealed": s, "recipient_private_hex": priv_hex(sk), "aad_hex": a.hex()}
                          for n, s, sk, a in fails],
    }


AWS_AKID = "AKIDEXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"


def sts_assume_role(region, role_arn, session_name, source_identity, ttl, policy, tags):
    params = {"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": role_arn,
              "RoleSessionName": session_name, "SourceIdentity": source_identity,
              "DurationSeconds": str(ttl), "Policy": policy}
    for i, (k, v) in enumerate(tags, start=1):
        params["Tags.member.%d.Key" % i] = k
        params["Tags.member.%d.Value" % i] = v
    return form_body(params)


def v_sigv4():
    doc_example = sigv4("GET", "iam.amazonaws.com", "/", "Action=ListUsers&Version=2010-05-08",
                        {"content-type": "application/x-www-form-urlencoded; charset=utf-8",
                         "host": "iam.amazonaws.com", "x-amz-date": "20150830T123600Z"},
                        b"", "20150830T123600Z", "us-east-1", "iam", AWS_AKID, AWS_SECRET)
    assert doc_example["signature"] == "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    policy = session_policy(["s3:PutObject"], ["arn:aws:s3:::example-bucket/releases/*"], ["203.0.113.4/32"])
    body = sts_assume_role("eu-west-2", "arn:aws:iam::123456789012:role/aja-deploy",
                           "req_01JABCDEFGHJKMNPQRSTVWXYZ2", "assistant", 900, policy,
                           [("aja-request-id", "req_01JABCDEFGHJKMNPQRSTVWXYZ2"), ("aja-requester", "assistant")])
    date = amz_date(T0 + 300)
    hdrs = {"content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "host": "sts.eu-west-2.amazonaws.com", "x-amz-date": date}
    sts = sigv4("POST", "sts.eu-west-2.amazonaws.com", "/", "", hdrs, body.encode(), date,
                "eu-west-2", "sts", AWS_AKID, AWS_SECRET)
    hdrs_tok = dict(hdrs, **{"x-amz-security-token": "example-session-token"})
    sts_tok = sigv4("POST", "sts.eu-west-2.amazonaws.com", "/", "", hdrs_tok, body.encode(), date,
                    "eu-west-2", "sts", AWS_AKID, AWS_SECRET)
    enc = [{"input": s, "encoded": aws_uri_encode(s)} for s in
           ["AssumeRole", "a b", "a+b", "arn:aws:iam::1:role/x", "~-_.", "café", '{"Version":"2012-10-17"}']]
    return {
        "description": "AWS Signature Version 4. The first case is AWS's published example "
                       "(signature 5d672d79...); the others sign an STS AssumeRole request as the aws connector does.",
        "uri_encoding": enc,
        "cases": [
            {"name": "AWS documentation example (IAM ListUsers)", "method": "GET", "host": "iam.amazonaws.com",
             "path": "/", "query": "Action=ListUsers&Version=2010-05-08", "headers": {
                 "content-type": "application/x-www-form-urlencoded; charset=utf-8",
                 "host": "iam.amazonaws.com", "x-amz-date": "20150830T123600Z"},
             "body": "", "region": "us-east-1", "service": "iam",
             "access_key_id": AWS_AKID, "secret_access_key": AWS_SECRET, **doc_example},
            {"name": "STS AssumeRole", "method": "POST", "host": "sts.eu-west-2.amazonaws.com", "path": "/",
             "query": "", "headers": hdrs, "body": body, "region": "eu-west-2", "service": "sts",
             "access_key_id": AWS_AKID, "secret_access_key": AWS_SECRET, **sts},
            {"name": "STS AssumeRole with session-token base credentials", "method": "POST",
             "host": "sts.eu-west-2.amazonaws.com", "path": "/", "query": "", "headers": hdrs_tok, "body": body,
             "region": "eu-west-2", "service": "sts", "access_key_id": AWS_AKID,
             "secret_access_key": AWS_SECRET, **sts_tok},
        ],
        "session_policies": [
            {"actions": ["s3:PutObject"], "resources": ["arn:aws:s3:::example-bucket/releases/*"],
             "source_ip": ["203.0.113.4/32"], "policy": policy},
            {"actions": ["s3:ListBucket", "s3:GetObject", "s3:GetObject"],
             "resources": ["arn:aws:s3:::example-bucket/*", "arn:aws:s3:::example-bucket"], "source_ip": [],
             "policy": session_policy(["s3:ListBucket", "s3:GetObject", "s3:GetObject"],
                                      ["arn:aws:s3:::example-bucket/*", "arn:aws:s3:::example-bucket"], [])},
        ],
    }


def changes(cur, new):
    def objs(b):
        out = {"settings": b["settings"]}
        for sec, key in [("issuers", "issuer"), ("auth_mounts", "auth"), ("target_mounts", "target"),
                         ("entities", "entity"), ("groups", "group"), ("policies", "policy")]:
            for o in b[sec]:
                out[key + ":" + o["name"]] = o
        return out
    a, b = objs(cur), objs(new)
    srt = lambda xs: sorted(xs, key=lambda s: s.encode())
    return {"added": srt([k for k in b if k not in a]),
            "removed": srt([k for k in a if k not in b]),
            "changed": srt([k for k in a if k in b and cjson_encode(a[k]) != cjson_encode(b[k])])}


def _doc_parse(doc, fields):
    """Parse a document against a field table.
    `fields` is a list of (name, kind, required, validator).
    `kind` is 'object', 'array', 'string', 'int', 'bool'.
    `validator` is a callable(value) -> bool or None.
    Returns the error code string, or None if valid.
    """
    # 1. doc_not_object
    if not isinstance(doc, dict):
        return "doc_not_object"
    # 2. doc_wrong_type
    if "type" not in doc or not isinstance(doc["type"], str) or doc["type"] != fields[0][1]:
        return "doc_wrong_type"
    # 3. doc_unknown_field (first unknown key in sorted order)
    known = {f[0] for f in fields}
    for k in sorted(doc.keys()):
        if k not in known:
            return "doc_unknown_field"
    # 4. doc_missing_field (in table order)
    for name, kind, required, _v in fields:
        if required and name not in doc:
            return "doc_missing_field"
    # 5. doc_field_type (in table order)
    kind_map = {"object": dict, "array": list, "string": str, "int": int, "bool": bool}
    for name, kind, required, _v in fields:
        if name not in doc:
            continue
        v = doc[name]
        if kind == "int":
            if not isinstance(v, int) or isinstance(v, bool):
                return "doc_field_type"
        elif kind == "bool":
            if not isinstance(v, bool):
                return "doc_field_type"
        elif kind == "string":
            if not isinstance(v, str):
                return "doc_field_type"
        elif kind == "object":
            if not isinstance(v, dict):
                return "doc_field_type"
        elif kind == "array":
            if not isinstance(v, list):
                return "doc_field_type"
    # 6. doc_field_invalid (in table order)
    for name, kind, required, validator in fields:
        if name not in doc or validator is None:
            continue
        if not validator(doc[name]):
            return "doc_field_invalid"
    # 7. cross-field rules are handled by the caller via `cross_checks`
    return None


def _cross_checks(doc, checks):
    """Run cross-field checks in order. Each check is (code, pred) where pred(doc) is True if the
    check PASSES. Returns the first failing code or None."""
    for code, pred in checks:
        if not pred(doc):
            return code
    return None


def v_documents():
    ssh_pub = ssh_ed25519_pub("aja test agent ssh key for req0", "aja-req_01JABCDEFGHJKMNPQRSTVWXYZ0")
    ssh_req = {
        "type": "aja.request.v1",
        "id": "req_01JABCDEFGHJKMNPQRSTVWXYZ0",
        "key": "cred:assistant/vm",
        "path": "ssh/hosts/web1/certificate",
        "params": {"login": "deploy", "public_key": ssh_pub, "ttl_seconds": 1800},
        "reason": "Restart the nginx unit after the config change in PR 42",
        "created_at": T0,
        "genesis": GENESIS,
    }
    ssh_params = dict(ssh_req["params"], permit_pty=False, permit_port_forwarding=False)
    ev = evaluate(TEST_BUNDLE, "assistant", ssh_req["path"], ssh_params)
    assert ev["decision"] == "approve"
    ssh_grant = {
        "type": "aja.grant.v1",
        "request_digest": hexd(ssh_req),
        "request_id": ssh_req["id"],
        "issuer": "infra",
        "requester": "assistant",
        "requester_kind": "agent",
        "owner": "alice",
        "path": ssh_req["path"],
        "action": "ssh.certificate",
        "params": ssh_params,
        "reason": ssh_req["reason"],
        "preview": {
            "host": "web1",
            "address": "192.0.2.10:22",
            "login": "deploy",
            "principal": "deploy@web1",
            "key_type": "ssh-ed25519",
            "key_fingerprint": ssh_fingerprint(ssh_pub),
            "key_id": ssh_req["id"],
            "serial": ssh_serial(ssh_req["id"]),
            "extensions": [],
        },
        "ttl": 1800,
        "decision": ev["decision"],
        "requirements": ev["requirements"],
        "prepared_at": T0 + 1,
        "expires_at": T0 + 1 + ev["window"],
        "bundle": hexd(TEST_BUNDLE),
    }
    a_ad, a_cdj, a_sig = make_assertion(alice_sign, RP_ID, APPROVAL_ORIGIN, hexd(ssh_grant))
    # Byte-exact OpenSSH user certificate for the ssh_grant vector (the certificate
    # fields are in docs/connectors.md). Ed25519 has no nonce, so a fixed CA key and fixed inputs give a
    # deterministic certificate. ValidAfter = issued_at - 60.
    _, SSH_CA_SK, _ = ed_key("aja test ssh user ca")
    _, SSH_KEY_SK, _ = ed_key("aja test agent ssh key for req0")
    ssh_cert = ssh_user_certificate(
        SSH_KEY_SK, SSH_CA_SK, "deploy@web1", ssh_serial(ssh_req["id"]),
        ssh_req["id"], T0 + 120 - 60, T0 + 120 + 1800)
    ssh_issuance = {
        "type": "aja.issuance.v1",
        "request_id": ssh_req["id"],
        "grant_digest": hexd(ssh_grant),
        "issuer": "infra",
        "status": "succeeded",
        "issued_at": T0 + 120,
        "not_after": T0 + 120 + 1800,
        "public": {
            "certificate": ssh_cert,
            "principal": "deploy@web1",
            "valid_before": T0 + 120 + 1800,
            "known_hosts": ["192.0.2.10 ssh-ed25519 AAAAexample-host-key"],
        },
    }

    aws_req, aws_grant, policy = build_aws_grant()
    g_alice = make_assertion(alice_sign, RP_ID, APPROVAL_ORIGIN, hexd(aws_grant))
    g_bob = make_assertion(bob_sign, RP_ID, APPROVAL_ORIGIN, hexd(aws_grant))
    secret = cjson_encode({"secret_access_key": "example-secret", "session_token": "example-session-token"})
    sealed = seal(secret, RECIPIENT_PK, digest(aws_grant), EPHEMERAL_SK2)
    aws_issuance = {
        "type": "aja.issuance.v1",
        "request_id": aws_req["id"],
        "grant_digest": hexd(aws_grant),
        "issuer": "infra",
        "status": "succeeded",
        "issued_at": T0 + 300,
        "not_after": T0 + 300 + 900,
        "public": {
            "access_key_id": "ASIAEXAMPLEEXAMPLE01",
            "assumed_role_arn": "arn:aws:sts::123456789012:assumed-role/aja-deploy/" + aws_req["id"],
            "expiration": iso_utc(T0 + 300 + 900),
            "region": "eu-west-2",
        },
        "sealed": sealed,
    }

    new_bundle = json.loads(json.dumps(TEST_BUNDLE))
    new_bundle["version"] = 2
    new_bundle["parent"] = hexd(TEST_BUNDLE)
    new_bundle["policies"][1]["rules"].append(rule("aws/accounts/dev/roles/readonly/assume", "allow"))
    activation = {
        "type": "aja.activation.v1",
        "bundle": hexd(new_bundle),
        "version": 2,
        "parent": new_bundle["parent"],
        "changes": changes(TEST_BUNDLE, new_bundle),
    }
    act_alice = make_assertion(alice_sign, RP_ID, APPROVAL_ORIGIN, hexd(activation))
    act_bob = make_assertion(bob_sign, RP_ID, APPROVAL_ORIGIN, hexd(activation))

    def appr(t, cred, target):
        ad, cdj, sig = t
        return {"target": target, "credential_id": cred, "authenticator_data": b64u(ad),
                "client_data_json": b64u(cdj), "signature": b64u(sig)}

    alice_cred, bob_cred = b64u(b"alice-phone-cred"), b64u(b"bob-key-cred")

    # parse_failures: at least 20 invalid documents with their exact codes, in the order the checks run.
    # Each entry: {"name", "type", "doc", "error"}.
    def _req_fields():
        """Field table for aja.request.v1."""
        return [
            ("type", "aja.request.v1", True, None),
            ("id", "string", True, valid_request_id),
            ("key", "string", True, lambda s: isinstance(s, str) and (s.startswith("cred:") or s.startswith("issuer:"))),
            ("path", "string", True, valid_path),
            ("params", "object", True, lambda v: isinstance(v, dict)),
            ("reason", "string", True, lambda s: isinstance(s, str) and 1 <= len(s.encode()) <= 1000 and "\n" not in s),
            ("recipient", "string", False, lambda s: isinstance(s, str) and s.startswith("x25519:")),
            ("created_at", "int", True, lambda v: v >= 0),
            ("genesis", "string", True, valid_digest),
        ]

    def _grant_fields():
        return [
            ("type", "aja.grant.v1", True, None),
            ("request_digest", "string", True, valid_digest),
            ("request_id", "string", True, valid_request_id),
            ("issuer", "string", True, valid_name),
            ("requester", "string", True, valid_name),
            ("requester_kind", "string", True, lambda s: s in ("agent",)),
            ("owner", "string", False, valid_name),
            ("path", "string", True, valid_path),
            ("action", "string", True, lambda s: isinstance(s, str) and "." in s),
            ("params", "object", True, lambda v: isinstance(v, dict)),
            ("reason", "string", True, lambda s: isinstance(s, str) and 1 <= len(s.encode()) <= 1000),
            ("recipient", "string", False, lambda s: isinstance(s, str) and s.startswith("x25519:")),
            ("preview", "object", True, lambda v: isinstance(v, dict)),
            ("ttl", "int", True, lambda v: v >= 60),
            ("decision", "string", True, lambda s: s in ("allow", "approve")),
            ("requirements", "array", True, lambda v: isinstance(v, list)),
            ("prepared_at", "int", True, lambda v: v >= 0),
            ("expires_at", "int", True, lambda v: v >= 0),
            ("bundle", "string", True, valid_digest),
        ]

    def _issuance_fields():
        return [
            ("type", "aja.issuance.v1", True, None),
            ("request_id", "string", True, valid_request_id),
            ("grant_digest", "string", True, valid_digest),
            ("issuer", "string", True, valid_name),
            ("status", "string", True, lambda s: s in ("succeeded", "failed")),
            ("error_code", "string", False, None),
            ("issued_at", "int", True, lambda v: v >= 0),
            ("not_after", "int", False, lambda v: v >= 0),
            ("public", "object", False, lambda v: isinstance(v, dict)),
            ("sealed", "object", False, lambda v: isinstance(v, dict)),
        ]

    req_base = {
        "type": "aja.request.v1",
        "id": "req_01JABCDEFGHJKMNPQRSTVWXYZ0",
        "key": "cred:assistant/vm",
        "path": "ssh/hosts/web1/certificate",
        "params": {},
        "reason": "test",
        "created_at": T0,
        "genesis": GENESIS,
    }
    grant_base = {
        "type": "aja.grant.v1",
        "request_digest": "11" * 32,
        "request_id": "req_01JABCDEFGHJKMNPQRSTVWXYZ0",
        "issuer": "infra",
        "requester": "assistant",
        "requester_kind": "agent",
        "path": "ssh/hosts/web1/certificate",
        "action": "ssh.certificate",
        "params": {},
        "reason": "test",
        "preview": {},
        "ttl": 900,
        "decision": "allow",
        "requirements": [],
        "prepared_at": T0,
        "expires_at": T0 + 60,
        "bundle": GENESIS,
    }
    iss_base = {
        "type": "aja.issuance.v1",
        "request_id": "req_01JABCDEFGHJKMNPQRSTVWXYZ0",
        "grant_digest": "22" * 32,
        "issuer": "infra",
        "status": "succeeded",
        "issued_at": T0,
        "not_after": T0 + 900,
        "public": {},
    }

    parse_failures = []
    def _pf(name, doc, expected_code):
        parse_failures.append({"name": name, "doc": doc, "error": expected_code})

    # Check 1: doc_not_object
    _pf("request not an object", "not-an-object", "doc_not_object")
    _pf("grant not an object (array)", [], "doc_not_object")

    # Check 2: doc_wrong_type
    _pf("request wrong type", dict(req_base, type="aja.grant.v1"), "doc_wrong_type")
    _pf("issuance missing type", {k: v for k, v in iss_base.items() if k != "type"}, "doc_wrong_type")

    # Check 3: doc_unknown_field (first unknown key in sorted order)
    _pf("request unknown field zeta", dict(req_base, zeta=1), "doc_unknown_field")
    _pf("grant unknown fields (beta < zeta)", dict(grant_base, beta=1, zeta=2), "doc_unknown_field")

    # Check 4: doc_missing_field (in table order)
    _pf("request missing id", {k: v for k, v in req_base.items() if k != "id"}, "doc_missing_field")
    _pf("request missing genesis (last field)", {k: v for k, v in req_base.items() if k != "genesis"}, "doc_missing_field")
    _pf("grant missing bundle (last field)", {k: v for k, v in grant_base.items() if k != "bundle"}, "doc_missing_field")
    _pf("issuance missing request_id", {k: v for k, v in iss_base.items() if k != "request_id"}, "doc_missing_field")

    # Check 5: doc_field_type (in table order)
    _pf("request id is an int", dict(req_base, id=42), "doc_field_type")
    _pf("request params is an array", dict(req_base, params=[1, 2]), "doc_field_type")
    _pf("grant ttl is a string", dict(grant_base, ttl="900"), "doc_field_type")
    _pf("issuance issued_at is a string", dict(iss_base, issued_at="now"), "doc_field_type")

    # Check 6: doc_field_invalid (in table order)
    _pf("request bad reqid", dict(req_base, id="bad-id"), "doc_field_invalid")
    _pf("request bad path (1 segment)", dict(req_base, path="ssh"), "doc_field_invalid")
    _pf("request bad genesis (uppercase)", dict(req_base, genesis=GENESIS.upper()), "doc_field_invalid")
    _pf("request key with wrong prefix", dict(req_base, key="passkey:assistant/vm"), "doc_field_invalid")
    _pf("request reason with newline", dict(req_base, reason="line1\nline2"), "doc_field_invalid")
    _pf("grant bad requester_kind", dict(grant_base, requester_kind="human"), "doc_field_invalid")
    _pf("grant ttl below 60", dict(grant_base, ttl=30), "doc_field_invalid")
    _pf("grant expires_at more than 3600 after prepared_at",
        dict(grant_base, prepared_at=T0, expires_at=T0 + 7200), "doc_field_invalid")

    # Check 7: cross-field rules
    _pf("grant decision allow with non-empty requirements",
        dict(grant_base, decision="allow", requirements=[{"policy": "p", "rule": 0, "count": 1, "groups": ["g"], "allow_owner": True}]),
        "doc_field_invalid")
    _pf("grant decision approve with empty requirements",
        dict(grant_base, decision="approve", requirements=[]), "doc_field_invalid")
    _pf("issuance status failed with public field",
        dict(iss_base, status="failed", public={"a": 1}), "doc_field_invalid")
    _pf("issuance status succeeded without not_after",
        {k: v for k, v in iss_base.items() if k != "not_after"}, "doc_field_invalid")
    _pf("issuance status failed without error_code",
        dict(iss_base, status="failed"), "doc_field_invalid")

    # Validate each parse_failure against the reference parser.
    # Each pf needs an explicit expected type (which field table to validate against).
    _req_cross = []
    _grant_cross = [
        ("doc_field_invalid", lambda d: (d["decision"] == "allow") == (len(d.get("requirements", [])) == 0)),
        ("doc_field_invalid", lambda d: d["prepared_at"] < d["expires_at"] <= d["prepared_at"] + 3600),
        ("doc_field_invalid", lambda d: d["ttl"] >= 60),
        ("doc_field_invalid", lambda d: d["requester_kind"] == "agent"),
    ]
    _iss_cross = [
        ("doc_field_invalid", lambda d: (d["status"] == "failed") == ("error_code" in d)),
        ("doc_field_invalid", lambda d: (d["status"] == "succeeded") == ("not_after" in d)),
        ("doc_field_invalid", lambda d: (d["status"] == "succeeded") == ("public" in d)),
    ]
    _cross_by_type = {"aja.request.v1": _req_cross, "aja.grant.v1": _grant_cross, "aja.issuance.v1": _iss_cross}
    _fields_by_type = {"aja.request.v1": _req_fields(), "aja.grant.v1": _grant_fields(),
                       "aja.issuance.v1": _issuance_fields()}
    # Map each test case name to the expected type (which field table to use)
    _expected_type = {
        "request not an object": "aja.request.v1",
        "grant not an object (array)": "aja.grant.v1",
        "request wrong type": "aja.request.v1",
        "issuance missing type": "aja.issuance.v1",
        "request unknown field zeta": "aja.request.v1",
        "grant unknown fields (beta < zeta)": "aja.grant.v1",
        "request missing id": "aja.request.v1",
        "request missing genesis (last field)": "aja.request.v1",
        "grant missing bundle (last field)": "aja.grant.v1",
        "issuance missing request_id": "aja.issuance.v1",
        "request id is an int": "aja.request.v1",
        "request params is an array": "aja.request.v1",
        "grant ttl is a string": "aja.grant.v1",
        "issuance issued_at is a string": "aja.issuance.v1",
        "request bad reqid": "aja.request.v1",
        "request bad path (1 segment)": "aja.request.v1",
        "request bad genesis (uppercase)": "aja.request.v1",
        "request key with wrong prefix": "aja.request.v1",
        "request reason with newline": "aja.request.v1",
        "grant bad requester_kind": "aja.grant.v1",
        "grant ttl below 60": "aja.grant.v1",
        "grant expires_at more than 3600 after prepared_at": "aja.grant.v1",
        "grant decision allow with non-empty requirements": "aja.grant.v1",
        "grant decision approve with empty requirements": "aja.grant.v1",
        "issuance status failed with public field": "aja.issuance.v1",
        "issuance status succeeded without not_after": "aja.issuance.v1",
        "issuance status failed without error_code": "aja.issuance.v1",
    }
    for pf in parse_failures:
        doc = pf["doc"]
        t = _expected_type[pf["name"]]
        if not isinstance(doc, dict):
            code = "doc_not_object"
        else:
            code = _doc_parse(doc, _fields_by_type[t])
            if code is None:
                code = _cross_checks(doc, _cross_by_type[t])
        assert code == pf["error"], (pf["name"], code, pf["error"])

    return {
        "description": "Worked example documents with their digests and signatures, using the policy vector "
                       "bundle. Implementations must reproduce every digest and verify every signature. The "
                       "genesis field of the requests is the digest of the test genesis bundle (TEST_BUNDLE). "
                       "The SSH certificate is byte-exact: a fixed CA key and fixed inputs, signed with "
                       "Ed25519 (no nonce), so it is deterministic.",
        "ssh_request": {"doc": ssh_req, "digest": hexd(ssh_req), "signature": ed_sign(AGENT_SK, ssh_req),
                        "public_key": AGENT_PK},
        "ssh_grant": {"doc": ssh_grant, "digest": hexd(ssh_grant), "issuer_signature": ed_sign(ISSUER_SK, ssh_grant),
                      "public_key": ISSUER_PK,
                      "approvals": [appr((a_ad, a_cdj, a_sig), alice_cred, hexd(ssh_grant))]},
        "ssh_issuance": {"doc": ssh_issuance, "digest": hexd(ssh_issuance),
                         "issuer_signature": ed_sign(ISSUER_SK, ssh_issuance),
                         "public_key": ISSUER_PK},
        "aws_request": {"doc": aws_req, "digest": hexd(aws_req), "signature": ed_sign(AGENT_SK, aws_req),
                        "public_key": AGENT_PK},
        "aws_grant": {"doc": aws_grant, "digest": hexd(aws_grant), "issuer_signature": ed_sign(ISSUER_SK, aws_grant),
                      "public_key": ISSUER_PK,
                      "approvals": [appr(g_alice, alice_cred, hexd(aws_grant)), appr(g_bob, bob_cred, hexd(aws_grant))]},
        "aws_issuance": {"doc": aws_issuance, "digest": hexd(aws_issuance),
                         "issuer_signature": ed_sign(ISSUER_SK, aws_issuance),
                         "public_key": ISSUER_PK,
                         "recipient_private_hex": RECIPIENT_SK.private_bytes(
                             serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption()).hex(),
                         "secret_plaintext": secret.decode()},
        "new_bundle": {"doc": new_bundle, "digest": hexd(new_bundle)},
        "activation": {"doc": activation, "digest": hexd(activation),
                       "approvals": [appr(act_alice, alice_cred, hexd(activation)),
                                     appr(act_bob, bob_cred, hexd(activation))]},
        "parse_failures": parse_failures,
    }


# ---------------------------------------------------------------------------
# HCL source of TEST_BUNDLE, for the bundle compiler test.
# Defaults are omitted on purpose, and blocks are spread over files out of
# order, so a compiler must apply defaults and sort to reproduce the bundle.
# ---------------------------------------------------------------------------

def _dur(sec):
    for unit, n in (("h", 3600), ("m", 60)):
        if sec % n == 0:
            return "%d%s" % (sec // n, unit)
    return "%ds" % sec


def _hstr(v):
    return json.dumps(v)


def _hval(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _hstr(v)
    if isinstance(v, list):
        return "[" + ", ".join(_hval(x) for x in v) + "]"
    raise TypeError(v)


def hcl_files(b):
    st = b["settings"]
    ba = st["bundle_approval"]
    pk = st["passkey"]
    passkey_attrs = [
        "    rp_id                   = %s" % _hstr(pk["rp_id"]),
        "    approval_origins        = %s" % _hval(pk["approval_origins"]),
        "    allow_backup_eligible   = %s" % ("true" if pk.get("allow_backup_eligible") else "false"),
    ]
    settings_text = (
        "settings {\n"
        "  passkey {\n%s\n  }\n\n"
        "  bundle_approval {\n    count  = %d\n    groups = %s\n  }\n\n"
        "  bundle_max_age = %s\n}\n"
    ) % (
        "\n".join(passkey_attrs),
        ba["count"], _hval(ba["groups"]),
        _hstr(_dur(st.get("bundle_max_age", 2592000))),
    )
    head = [settings_text]
    head += ["issuer %s {\n  public_key = %s\n}\n" % (_hstr(e["name"]), _hstr(e["public_key"]))
             for e in reversed(b["issuers"])]
    head.append("".join("auth %s { type = %s }\n" % (_hstr(a["name"]), _hstr(a["type"]))
                        for a in reversed(b["auth_mounts"])))
    head += ["target %s {\n  type   = %s\n  issuer = %s\n}\n" % (_hstr(t["name"]), _hstr(t["type"]), _hstr(t["issuer"]))
             for t in reversed(b["target_mounts"])]
    ent = []
    for e in reversed(b["entities"]):
        lines = ["entity %s {" % _hstr(e["name"]), "  kind = %s" % _hstr(e["kind"])]
        if e.get("owner"):
            lines.append("  owner = %s" % _hstr(e["owner"]))
        if e["groups"]:
            lines.append("  groups = %s" % _hval(list(reversed(e["groups"]))))
        for c in e["credentials"]:
            lines += ["", "  credential %s {" % _hstr(c["name"]), "    type        = %s" % _hstr(c["type"])]
            if c["type"] == "passkey":
                lines.append("    alg         = %s" % _hstr(c["alg"]))
            lines.append("    public_key  = %s" % _hstr(c["public_key"]))
            if c["type"] == "passkey":
                lines.append("    webauthn_id = %s" % _hstr(c["webauthn_id"]))
            lines.append("  }")
        for a in e["aliases"]:
            lines += ["", "  alias %s {" % _hstr(a["mount"]), "    subject = %s" % _hstr(a["subject"]), "  }"]
        lines.append("}")
        ent.append("\n".join(lines))
    for g in reversed(b["groups"]):
        if g["policies"]:
            ent.append("group %s {\n  policies = %s\n}" % (_hstr(g["name"]), _hval(g["policies"])))
        else:
            ent.append("group %s {}" % _hstr(g["name"]))
    pol = []
    for pobj in reversed(b["policies"]):
        lines = ["policy %s {" % _hstr(pobj["name"])]
        for i, r in enumerate(pobj["rules"]):
            if i:
                lines.append("")
            lines.append("  path %s {" % _hstr(r["path"]))
            lines.append("    decision = %s" % _hstr(r["decision"]))
            for c in r["params"]:
                lines.append("    param %s {" % _hstr(c["name"]))
                for k in ("equals", "one_of", "glob", "min", "max", "each_glob", "max_items", "absent"):
                    if k in c:
                        lines.append("      %s = %s" % (k, _hval(c[k])))
                lines.append("    }")
            if "approval" in r:
                a = r["approval"]
                lines.append("    approval {")
                if a["count"] != 1:
                    lines.append("      count       = %d" % a["count"])
                lines.append("      groups      = %s" % _hval(a["groups"]))
                if not a["allow_owner"]:
                    lines.append("      allow_owner = false")
                if a["window"] != 900:
                    lines.append("      window      = %s" % _hstr(_dur(a["window"])))
                lines.append("    }")
            lines.append("  }")
        lines.append("}")
        pol.append("\n".join(lines))
    return {
        "00-settings.hcl": "\n".join(head),
        "05-policies.hcl": "\n\n".join(pol) + "\n",
        "10-identities.hcl": "\n\n".join(ent) + "\n",
    }


BUILDERS = {
    "cjson.json": v_cjson,
    "b64u.json": v_b64u,
    "digest.json": v_digest,
    "ed25519.json": v_ed25519,
    "passkey.json": v_passkey,
    "glob.json": v_glob,
    "duration.json": v_duration,
    "unicode.json": v_unicode,
    "pathmatch.json": v_pathmatch,
    "policy.json": v_policy,
    "audit.json": v_audit,
    "http.json": v_http,
    "seal.json": v_seal,
    "sigv4.json": v_sigv4,
    "documents.json": v_documents,
}


def _write(path, text, label, check, changed):
    old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
    if old != text:
        changed.append(label)
        if not check:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)


def main():
    check = "--check" in sys.argv[1:]
    os.makedirs(OUT, exist_ok=True)
    changed = []
    hcl_dir = os.path.join(ROOT, "testdata", "bundlec", "vectors")
    os.makedirs(hcl_dir, exist_ok=True)
    for fname, text in hcl_files(TEST_BUNDLE).items():
        _write(os.path.join(hcl_dir, fname), text, "bundlec/" + fname, check, changed)
    expected = set(BUILDERS)
    for fname in sorted(os.listdir(OUT)):
        if fname.endswith(".json") and fname not in expected:
            changed.append("stale file " + fname)
    for fname, fn in BUILDERS.items():
        text = json.dumps(fn(), indent=2, ensure_ascii=False) + "\n"
        _write(os.path.join(OUT, fname), text, fname, check, changed)
    if check and changed:
        print("vectors out of date: " + ", ".join(changed))
        sys.exit(1)
    print(("would change: " if check else "wrote: ") + (", ".join(changed) or "nothing"))


if __name__ == "__main__":
    main()

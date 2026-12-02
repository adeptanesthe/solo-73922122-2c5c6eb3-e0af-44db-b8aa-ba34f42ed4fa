"""Pure-stdlib Ed25519 implementation (RFC 8032), used by the offline drill.

The real deployment installs the well maintained ``cryptography`` package, but
the drill must also run on a bare interpreter with no third-party packages, so
this module provides the same small surface area:

* ``public_key_from_seed(seed)`` -> 32-byte public key
* ``sign(seed, message)``        -> 64-byte signature
* ``verify(public_key, message, signature)`` -> bool (never raises)

The implementation follows RFC 8032 section 5.1 / 5.1.7, including the
cofactored verification equation ``[8][S]B = [8]R + [8][k]A`` which is what
libsodium / RFC 8032 test vectors expect for identity / small-order points.
"""

from __future__ import annotations

import hashlib
import hmac

p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)

# Base point B, as affine (x, y).
By = 4 * pow(5, p - 2, p) % p
Bx = pow((By * By - 1) * pow((d * By * By + 1) % p, p - 2, p) % p,
         (p + 3) // 8, p)
if (Bx * Bx - (By * By - 1) * pow(d * By * By + 1, p - 2, p)) % p != 0:
    Bx = (Bx * I) % p
if Bx % 2 != 0:
    Bx = p - Bx
B = (Bx, By)


def _inv(x: int) -> int:
    return pow(x, p - 2, p)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(d * y * y + 1) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    dxy = d * x1 * x2 * y1 * y2 % p
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + dxy) % p
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - dxy) % p
    return x3, y3


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _point_equal(P, Q) -> bool:
    return P[0] % p == Q[0] % p and P[1] % p == Q[1] % p


def _decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("point encoding must be 32 bytes")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = p - x
    P = (x, y)
    if _point_equal(_scalarmult(P, L), (0, 1)) is False:
        # Not in the prime-order subgroup / not on curve.
        raise ValueError("point not in prime order subgroup")
    return P


def _encodepoint(P) -> bytes:
    x, y = P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _secret_scalar_and_prefix(seed: bytes):
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    # RFC 8032 scalar clamping: drop the low three bits and all bits at or
    # above 254, then set bit 254.  (2**254 - 8) == (2**254 - 1) - 7.
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key_from_seed(seed: bytes) -> bytes:
    a, _ = _secret_scalar_and_prefix(seed)
    A = _scalarmult(B, a)
    return _encodepoint(A)


def sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _secret_scalar_and_prefix(seed)
    A = _encodepoint(_scalarmult(B, a))
    r = _hint(prefix + message) % L
    R = _encodepoint(_scalarmult(B, r))
    k = _hint(R + A + message) % L
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        R = _decodepoint(signature[:32])
        A = _decodepoint(public_key)
        S = int.from_bytes(signature[32:], "little")
        if S >= L:
            return False
        k = _hint(signature[:32] + public_key + message) % L
        # Cofactored check: [8]S B = [8]R + [8]k A
        left = _scalarmult(B, S * 8)
        right = _edwards(_scalarmult(R, 8), _scalarmult(A, k * 8))
        return _point_equal(left, right)
    except Exception:
        return False


def constant_time_compare(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)

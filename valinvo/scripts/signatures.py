"""Signature verification for Valinvo proofs: Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204). Verification only.

Standard library only, so the plugin needs nothing installed. Both functions take the public key as DER
(X.509 SubjectPublicKeyInfo, as the server publishes it) and return True or False; they never raise on bad input.
Nothing here handles a secret, so running time does not matter.
"""
import hashlib

# ---------------------------------------------------------------- Ed25519

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_ED_DER = bytes.fromhex("302a300506032b6570032100")


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e = (y1 - x1) * (y2 - x2) % _P
    f = (y1 + x1) * (y2 + x2) % _P
    g = 2 * t1 * t2 * _D % _P
    h = 2 * z1 * z2 % _P
    i, j, k, m = f - e, h - g, h + g, f + e
    return (i * j % _P, k * m % _P, j * k % _P, i * m % _P)


def _mul(scalar, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _decode_point(data):
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def _base_point():
    y = 4 * pow(5, _P - 2, _P) % _P
    return _decode_point(y.to_bytes(32, "little"))


def verify_ed25519(public_der: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_der) != 44 or not public_der.startswith(_ED_DER) or len(signature) != 64:
        return False
    key = public_der[len(_ED_DER):]
    a = _decode_point(key)
    r = _decode_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % _L
    left = _mul(s, _base_point())
    right = _add(r, _mul(k, a))
    return (left[0] * right[2] - right[0] * left[2]) % _P == 0 and (left[1] * right[2] - right[1] * left[2]) % _P == 0


# ---------------------------------------------------------------- ML-DSA-65

_Q = 8380417
_K, _LL = 6, 5
_D13 = 13
_TAU = 49
_GAMMA1 = 1 << 19
_GAMMA2 = (_Q - 1) // 32
_BETA = 196
_OMEGA = 55
_CTILDE = 48
_PK_LEN = 32 + _K * 320
_SIG_LEN = _CTILDE + _LL * 640 + _OMEGA + _K
_MLDSA_DER = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
_ZETAS = [pow(1753, int(format(i, "08b")[::-1], 2), _Q) for i in range(256)]


def _ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % _Q
                w[j + length] = (w[j] - t) % _Q
                w[j] = (w[j] + t) % _Q
        length //= 2
    return w


def _inverse_ntt(w):
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = -_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % _Q
                w[j + length] = z * (t - w[j + length]) % _Q
        length *= 2
    return [8347681 * c % _Q for c in w]  # 8347681 = 256^-1 mod q


def _shake(function, data, needed):
    """A byte stream of any length from a SHAKE: hashlib only gives a digest of a length chosen up front."""
    size, done = needed, 0
    while True:
        stream = function(data).digest(size)
        yield from stream[done:]
        done, size = size, size * 2


def _uniform_poly(seed):
    stream = _shake(hashlib.shake_128, seed, 1008)
    coefficients = []
    while len(coefficients) < 256:
        value = next(stream) | next(stream) << 8 | (next(stream) & 0x7F) << 16
        if value < _Q:
            coefficients.append(value)
    return coefficients


def _challenge(seed):
    stream = _shake(hashlib.shake_256, seed, 272)
    signs = int.from_bytes(bytes(next(stream) for _ in range(8)), "little")
    c = [0] * 256
    for i in range(256 - _TAU, 256):
        j = next(stream)
        while j > i:
            j = next(stream)
        c[i] = c[j]
        c[j] = _Q - 1 if signs >> (i + _TAU - 256) & 1 else 1
    return c


def _unpack(data, bits):
    number = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [number >> (bits * i) & mask for i in range(256)]


def _hints(data):
    hints, index = [], 0
    for i in range(_K):
        end = data[_OMEGA + i]
        if end < index or end > _OMEGA:
            return None
        positions = data[index:end]
        if any(a >= b for a, b in zip(positions, positions[1:])):
            return None
        hints.append(set(positions))
        index = end
    return None if any(data[index:_OMEGA]) else hints


def _use_hint(hint, r):
    r0 = r % (2 * _GAMMA2)
    if r0 > _GAMMA2:
        r0 -= 2 * _GAMMA2
    if r - r0 == _Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * _GAMMA2)
    if not hint:
        return r1
    return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16


def verify_mldsa65(public_der: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 204 Algorithm 3 with an empty context string (pure ML-DSA, which is what the JDK signs)."""
    if len(public_der) != len(_MLDSA_DER) + _PK_LEN or not public_der.startswith(_MLDSA_DER) or len(signature) != _SIG_LEN:
        return False
    key = public_der[len(_MLDSA_DER):]
    rho = key[:32]
    t1 = [_unpack(key[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(_K)]
    c_tilde = signature[:_CTILDE]
    z = [[_GAMMA1 - v for v in _unpack(signature[_CTILDE + 640 * i:_CTILDE + 640 * (i + 1)], 20)] for i in range(_LL)]
    hints = _hints(signature[_CTILDE + 640 * _LL:])
    if hints is None or any(abs(v) >= _GAMMA1 - _BETA for poly in z for v in poly):
        return False
    tr = hashlib.shake_256(key).digest(64)
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    c_hat = _ntt(_challenge(c_tilde))
    z_hat = [_ntt([v % _Q for v in poly]) for poly in z]
    w1 = bytearray()
    for r in range(_K):
        row = [0] * 256
        for s in range(_LL):
            a = _uniform_poly(rho + bytes((s, r)))
            row = [(acc + x * y) % _Q for acc, x, y in zip(row, a, z_hat[s])]
        t_hat = _ntt([v << _D13 for v in t1[r]])
        row = _inverse_ntt([(acc - x * y) % _Q for acc, x, y in zip(row, c_hat, t_hat)])
        high = [_use_hint(i in hints[r], v) for i, v in enumerate(row)]
        w1 += bytes(high[i] | high[i + 1] << 4 for i in range(0, 256, 2))
    return hashlib.shake_256(mu + bytes(w1)).digest(_CTILDE) == c_tilde

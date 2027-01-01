"""Signature verification for Valinvo proofs: ML-DSA-65 (FIPS 204). Verification only.

Standard library only, so the plugin needs nothing installed. `verify_mldsa65` takes the public key as DER
(X.509 SubjectPublicKeyInfo, as the server publishes it) and returns True or False; it never raises on bad input.
Nothing here handles a secret, so running time does not matter.
"""
import hashlib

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

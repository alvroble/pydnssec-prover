"""
Simple verification of ECDSA signatures over SECP Random curves

A port of src/crypto/ec.rs in dnssec-prover 0.6.11. It must accept exactly the signatures that
does, so it follows that code step for step, including where it rejects inputs a textbook
verifier would accept: a point at infinity in an intermediate result, or an x coordinate of the
result that is at least the group order. Either happens at random with probability around
2^-128, so only someone holding the private key can produce such a signature; rejecting it as
upstream does keeps the two implementations' verdicts identical.

All inputs are public, so nothing here needs to be constant time.
"""

from typing import Optional, Protocol


class CurveParams(Protocol):
    """Protocol defining the interface for elliptic curve parameters"""

    # Curve field prime (p)
    P: int

    # Scalar field prime (n)
    N: int

    # Curve parameters for y^2 = x^3 + ax + b
    A: int
    B: int

    # Generator point coordinates
    G_X: int
    G_Y: int

    # Coordinate byte length
    COORD_BYTES: int


def _mod_inverse(a: int, m: int) -> Optional[int]:
    """The inverse of a mod m, or None if there is none (a is 0 mod m)"""
    try:
        return pow(a, -1, m)
    except ValueError:
        return None


class _Point:
    """
    A curve point in Jacobian coordinates, never the point at infinity

    Like upstream's Point, it has no representation for infinity: an operation whose result would
    be infinity returns None instead, and the verification fails.
    """

    __slots__ = ("x", "y", "z", "curve")

    def __init__(self, x: int, y: int, z: int, curve: CurveParams):
        self.x = x
        self.y = y
        self.z = z
        self.curve = curve

    @classmethod
    def from_xy(cls, x: int, y: int, curve: CurveParams) -> Optional["_Point"]:
        """The affine point (x, y), each reduced mod p as upstream does, if it is on the curve"""
        p = curve.P
        x %= p
        y %= p
        if (y * y - (x * x * x + curve.A * x + curve.B)) % p != 0:
            return None
        return cls(x, y, 1, curve)

    def eq_x(self, expected_x: int) -> bool:
        """Whether the affine x coordinate equals expected_x, which is not reduced mod n"""
        p = self.curve.P
        if self.z % p == 0:
            return False
        return self.x % p == (expected_x * self.z * self.z) % p

    def double(self) -> Optional["_Point"]:
        """Point doubling, https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#doubling-dbl-2001-b"""
        p = self.curve.P
        if self.y % p == 0 or self.z % p == 0:
            return None
        delta = self.z * self.z % p
        gamma = self.y * self.y % p
        beta = self.x * gamma % p
        alpha = 3 * (self.x - delta) * (self.x + delta) % p
        x3 = (alpha * alpha - 8 * beta) % p
        y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % p
        z3 = ((self.y + self.z) * (self.y + self.z) - gamma - delta) % p
        return _Point(x3, y3, z3, self.curve)

    def add(self, o: "_Point") -> Optional["_Point"]:
        """Point addition, https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#addition-add-2007-bl"""
        p = self.curve.P
        o_z_2 = o.z * o.z % p
        self_z_2 = self.z * self.z % p
        u1 = self.x * o_z_2 % p
        u2 = o.x * self_z_2 % p
        s1 = self.y * o.z * o_z_2 % p
        s2 = o.y * self.z * self_z_2 % p
        if u1 == u2:
            if s1 != s2:
                return None  # The point at infinity
            return self.double()
        h = (u2 - u1) % p
        i = (2 * h) * (2 * h) % p
        j = h * i % p
        r = 2 * (s2 - s1) % p
        v = u1 * i % p
        x3 = (r * r - j - 2 * v) % p
        y3 = (r * (v - x3) - 2 * s1 * j) % p
        z3 = ((self.z + o.z) * (self.z + o.z) - self_z_2 - o_z_2) * h % p
        return _Point(x3, y3, z3, self.curve)


def _add_two_mul(i: int, point_i: _Point, j: int, point_j: _Point) -> Optional[_Point]:
    """
    i * point_i + j * point_j, by Shamir's trick, or None

    The same double-and-add ladder as upstream's add_two_mul, from the highest bit set in either
    scalar down: it fails if either scalar is zero, and if any step lands on the point at infinity.
    """
    if i == 0 or j == 0:
        return None
    res: Optional[_Point] = None
    for bit in range(max(i.bit_length(), j.bit_length()) - 1, -1, -1):
        if res is not None:
            res = res.double()
            if res is None:
                return None
        for scalar, point in ((i, point_i), (j, point_j)):
            if (scalar >> bit) & 1:
                if res is None:
                    res = point
                else:
                    res = res.add(point)
                    if res is None:
                        return None
    return res


def validate_ecdsa(curve: CurveParams, pk: bytes, sig: bytes, hash_input: bytes) -> bool:
    """
    Validates the given signature against the given public key and message digest.

    Args:
        curve: Curve parameters
        pk: Public key bytes (uncompressed format: x || y)
        sig: Signature bytes (r || s)
        hash_input: Hash of the message that was signed, no longer than a coordinate

    Returns:
        True if signature is valid, False otherwise
    """
    coord_bytes = curve.COORD_BYTES

    if len(pk) != coord_bytes * 2:
        return False
    if len(sig) != coord_bytes * 2:
        return False
    # Upstream reads the hash as an integer of the curve's size and rejects a longer one rather
    # than truncating it. Every DNSSEC algorithm here pairs a curve with a hash of its size.
    if len(hash_input) > coord_bytes:
        return False

    pk_x = int.from_bytes(pk[:coord_bytes], byteorder='big')
    pk_y = int.from_bytes(pk[coord_bytes:], byteorder='big')
    point_pk = _Point.from_xy(pk_x, pk_y, curve)
    if point_pk is None:
        return False

    # Reducing r and s mod n would be safe, but out-of-range values are rejected, as upstream does
    r = int.from_bytes(sig[:coord_bytes], byteorder='big')
    if r > curve.N:
        return False
    s = int.from_bytes(sig[coord_bytes:], byteorder='big')
    if s > curve.N:
        return False

    r_mod_n = r % curve.N
    s_inv = _mod_inverse(s, curve.N)
    if s_inv is None:
        return False

    z = int.from_bytes(hash_input, byteorder='big') % curve.N

    u_a = z * s_inv % curve.N
    u_b = r_mod_n * s_inv % curve.N

    point_g = _Point(curve.G_X, curve.G_Y, 1, curve)
    v = _add_two_mul(u_a, point_g, u_b, point_pk)
    if v is None:
        return False
    return v.eq_x(r_mod_n)

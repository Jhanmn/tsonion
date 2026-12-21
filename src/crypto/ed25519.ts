/**
 * Ed25519 (RFC 8032, section 5.1): key generation, signing and verification.
 *
 * Field and scalar arithmetic use BigInt. Points are kept in extended twisted
 * Edwards coordinates (X : Y : Z : T) with x = X/Z, y = Y/Z, x*y = T/Z, which
 * gives complete, branch-free addition formulas for the curve
 *
 *     -x^2 + y^2 = 1 + d * x^2 * y^2   over GF(2^255 - 19).
 *
 * Fixed-base multiplication (key generation, signing) uses a lazily built
 * table of precomputed multiples of the base point and always performs the
 * same sequence of point operations, independent of the secret scalar.
 * Note that JavaScript BigInt arithmetic itself is not constant time; this is
 * the same trade-off every pure JS implementation makes.
 */

import { assertBytes, concatBytes, randomBytes } from './bytes'
import { sha512 } from './sha512'

const _0 = BigInt(0)
const _1 = BigInt(1)
const _2 = BigInt(2)
const _8 = BigInt(8)

// ---------------------------------------------------------------------------
// Curve parameters (RFC 8032, section 5.1)
// ---------------------------------------------------------------------------

/** Field prime p = 2^255 - 19 */
export const P = (_1 << BigInt(255)) - BigInt(19)
/** Order of the prime-order subgroup: L = 2^252 + 27742317777372353535851937790883648493 */
export const L =
    (_1 << BigInt(252)) + BigInt('27742317777372353535851937790883648493')

export const SECRET_KEY_LENGTH = 32
export const PUBLIC_KEY_LENGTH = 32
export const SIGNATURE_LENGTH = 64

// ---------------------------------------------------------------------------
// Field arithmetic mod p
// ---------------------------------------------------------------------------

/** a mod p, always in [0, p) */
export function mod(a: bigint, m: bigint = P): bigint {
    const r = a % m
    return r >= _0 ? r : r + m
}

/** base^exponent mod m (square and multiply) */
export function pow(base: bigint, exponent: bigint, m: bigint = P): bigint {
    if (exponent < _0) throw new RangeError('negative exponent')
    let result = _1
    base = mod(base, m)
    while (exponent > _0) {
        if (exponent & _1) result = (result * base) % m
        base = (base * base) % m
        exponent >>= _1
    }
    return result
}

/** Multiplicative inverse mod m via the extended Euclidean algorithm. */
export function invert(a: bigint, m: bigint = P): bigint {
    a = mod(a, m)
    if (a === _0) throw new RangeError('invert: zero has no inverse')
    let [oldR, r] = [a, m]
    let [oldS, s] = [_1, _0]
    while (r !== _0) {
        const q = oldR / r
        ;[oldR, r] = [r, oldR - q * r]
        ;[oldS, s] = [s, oldS - q * s]
    }
    if (oldR !== _1) throw new RangeError('invert: no inverse exists')
    return mod(oldS, m)
}

/** Curve constant d = -121665 / 121666 */
export const D = mod(-BigInt(121665) * invert(BigInt(121666)))
const D2 = mod(_2 * D)
/** sqrt(-1) = 2^((p - 1) / 4) */
export const SQRT_M1 = pow(_2, (P - _1) / BigInt(4))

/**
 * Square root of u/v (RFC 8032, section 5.1.3, step 2), exploiting
 * p = 5 (mod 8). Returns undefined when u/v is not a square.
 */
export function sqrtRatio(u: bigint, v: bigint): bigint | undefined {
    const v3 = mod(v * v * v)
    const v7 = mod(v3 * v3 * v)
    // x = u * v^3 * (u * v^7)^((p - 5) / 8)
    let x = mod(u * v3 * pow(u * v7, (P - BigInt(5)) / _8))
    const vx2 = mod(v * x * x)
    if (vx2 === mod(u)) return x
    if (vx2 === mod(-u)) {
        x = mod(x * SQRT_M1)
        return x
    }
    return undefined
}

// ---------------------------------------------------------------------------
// Points
// ---------------------------------------------------------------------------

/** A curve point in extended coordinates. Instances are immutable. */
export class Point {
    constructor(
        readonly X: bigint,
        readonly Y: bigint,
        readonly Z: bigint,
        readonly T: bigint
    ) {}

    static readonly ZERO = new Point(_0, _1, _1, _0)
    // BASE is assigned below, once Point.fromAffine is available.
    static BASE: Point

    static fromAffine(x: bigint, y: bigint): Point {
        x = mod(x)
        y = mod(y)
        return new Point(x, y, _1, mod(x * y))
    }

    /** Affine (x, y). Costs one field inversion. */
    toAffine(): { x: bigint; y: bigint } {
        if (this.Z === _1) return { x: this.X, y: this.Y }
        const zInv = invert(this.Z)
        return { x: mod(this.X * zInv), y: mod(this.Y * zInv) }
    }

    /** True if the point satisfies the curve equation (and T is consistent). */
    isOnCurve(): boolean {
        const { X, Y, Z, T } = this
        if (Z === _0) return false
        const X2 = mod(X * X)
        const Y2 = mod(Y * Y)
        const Z2 = mod(Z * Z)
        // Projective curve equation: (-X^2 + Y^2) * Z^2 = Z^4 + d * X^2 * Y^2
        const lhs = mod((Y2 - X2) * Z2)
        const rhs = mod(Z2 * Z2 + D * X2 * Y2)
        // Extended coordinate invariant: X * Y = Z * T
        return lhs === rhs && mod(X * Y) === mod(Z * T)
    }

    equals(other: Point): boolean {
        return (
            mod(this.X * other.Z) === mod(other.X * this.Z) &&
            mod(this.Y * other.Z) === mod(other.Y * this.Z)
        )
    }

    isZero(): boolean {
        return this.equals(Point.ZERO)
    }

    negate(): Point {
        return new Point(mod(-this.X), this.Y, this.Z, mod(-this.T))
    }

    /**
     * Unified addition, "add-2008-hwcd-3" (Hisil, Wong, Carter, Dawson) for
     * a = -1. Complete on edwards25519: valid for doubling and the identity.
     */
    add(other: Point): Point {
        const { X: X1, Y: Y1, Z: Z1, T: T1 } = this
        const { X: X2, Y: Y2, Z: Z2, T: T2 } = other
        const A = mod((Y1 - X1) * (Y2 - X2))
        const B = mod((Y1 + X1) * (Y2 + X2))
        const C = mod(T1 * D2 * T2)
        const Dd = mod(_2 * Z1 * Z2)
        const E = B - A
        const F = Dd - C
        const G = Dd + C
        const H = B + A
        return new Point(mod(E * F), mod(G * H), mod(F * G), mod(E * H))
    }

    subtract(other: Point): Point {
        return this.add(other.negate())
    }

    /** Dedicated doubling, "dbl-2008-hwcd" for a = -1. */
    double(): Point {
        const { X, Y, Z } = this
        const A = mod(X * X)
        const B = mod(Y * Y)
        const C = mod(_2 * Z * Z)
        const Dd = -A // a * A with a = -1
        const E = mod((X + Y) * (X + Y)) - A - B
        const G = Dd + B
        const F = G - C
        const H = Dd - B
        return new Point(mod(E * F), mod(G * H), mod(F * G), mod(E * H))
    }

    /**
     * Variable-time scalar multiplication by double-and-add. Only for public
     * scalars (signature verification, tests); never feed it a secret.
     */
    multiplyUnsafe(scalar: bigint): Point {
        if (scalar < _0) throw new RangeError('scalar must be non-negative')
        let result = Point.ZERO
        let addend: Point = this
        while (scalar > _0) {
            if (scalar & _1) result = result.add(addend)
            addend = addend.double()
            scalar >>= _1
        }
        return result
    }

    /** Multiply by the cofactor 8. */
    clearCofactor(): Point {
        return this.double().double().double()
    }

    /** True for the 8 points of small order (including the identity). */
    hasSmallOrder(): boolean {
        return this.clearCofactor().isZero()
    }

    /** True if the point lies in the prime-order subgroup generated by BASE. */
    isTorsionFree(): boolean {
        return this.multiplyUnsafe(L).isZero()
    }

    /** RFC 8032, section 5.1.2: y little-endian, sign of x in the top bit. */
    toBytes(): Uint8Array {
        const { x, y } = this.toAffine()
        const out = numberToBytesLE(y, 32)
        if (x & _1) out[31] |= 0x80
        return out
    }

    /**
     * RFC 8032, section 5.1.3. Rejects non-canonical y (y >= p) and the
     * non-canonical encoding of x = 0 with the sign bit set.
     */
    static fromBytes(bytes: Uint8Array): Point {
        assertBytes(bytes, 'point encoding', 32)
        const normed = new Uint8Array(bytes) // copy (Buffer#slice would alias)
        const sign = (normed[31]! & 0x80) !== 0
        normed[31] &= 0x7f
        const y = bytesToNumberLE(normed)
        if (y >= P) throw new RangeError('invalid point: y is not canonical')
        const y2 = mod(y * y)
        // x^2 = (y^2 - 1) / (d y^2 + 1)
        let x = sqrtRatio(mod(y2 - _1), mod(D * y2 + _1))
        if (x === undefined) throw new RangeError('invalid point: not on curve')
        if (x === _0 && sign) {
            throw new RangeError('invalid point: x = 0 with sign bit set')
        }
        if (((x & _1) === _1) !== sign) x = mod(-x)
        return Point.fromAffine(x, y)
    }
}

/** Recover x from y and the sign bit; used to build the base point. */
function recoverX(y: bigint, odd: boolean): bigint {
    const y2 = mod(y * y)
    const x = sqrtRatio(mod(y2 - _1), mod(D * y2 + _1))
    if (x === undefined) throw new Error('recoverX: not on curve')
    return ((x & _1) === _1) === odd ? x : mod(-x)
}

// The base point B is the unique point with y = 4/5 and positive (even) x.
{
    const by = mod(BigInt(4) * invert(BigInt(5)))
    Point.BASE = Point.fromAffine(recoverX(by, false), by)
}

// ---------------------------------------------------------------------------
// Fixed-base scalar multiplication
// ---------------------------------------------------------------------------

/** Window width in bits for the precomputed base point table. */
const WINDOW = 8
const WINDOW_SIZE = 1 << WINDOW // 256
const WINDOWS = Math.ceil(256 / WINDOW) // 32
const WINDOW_MASK = BigInt(WINDOW_SIZE - 1)
const WINDOW_SHIFT = BigInt(WINDOW)

/**
 * table[w][j] = j * 2^(WINDOW*w) * B for j in [0, 256). Built on first use
 * (~8k point additions, a few tens of milliseconds) and cached.
 */
let baseTable: Point[][] | undefined

function getBaseTable(): Point[][] {
    if (baseTable) return baseTable
    const table: Point[][] = []
    let windowBase = Point.BASE
    for (let w = 0; w < WINDOWS; w++) {
        const row: Point[] = [Point.ZERO, windowBase]
        for (let j = 2; j < WINDOW_SIZE; j++) {
            row.push(row[j - 1]!.add(windowBase))
        }
        table.push(row)
        // 2^WINDOW * windowBase = (2^WINDOW - 1) * windowBase + windowBase
        windowBase = row[WINDOW_SIZE - 1]!.add(windowBase)
    }
    baseTable = table
    return table
}

/**
 * scalar * B for 0 <= scalar < 2^256. Every window performs exactly one point
 * addition; for zero digits it is spent on a throw-away accumulator, so the
 * operation sequence does not depend on the scalar's digits.
 */
export function multiplyBase(scalar: bigint): Point {
    if (scalar < _0 || scalar >> BigInt(256) !== _0) {
        throw new RangeError('scalar must be in [0, 2^256)')
    }
    const table = getBaseTable()
    let acc = Point.ZERO
    let dummy = Point.BASE
    for (let w = 0; w < WINDOWS; w++) {
        const digit = Number(scalar & WINDOW_MASK)
        scalar >>= WINDOW_SHIFT
        const row = table[w]!
        if (digit !== 0) acc = acc.add(row[digit]!)
        else dummy = dummy.add(row[1]!)
    }
    return acc
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

export function bytesToNumberLE(bytes: Uint8Array): bigint {
    let n = _0
    for (let i = bytes.length - 1; i >= 0; i--) {
        n = (n << _8) | BigInt(bytes[i]!)
    }
    return n
}

export function numberToBytesLE(n: bigint, length: number): Uint8Array {
    if (n < _0) throw new RangeError('number must be non-negative')
    const out = new Uint8Array(length)
    for (let i = 0; i < length; i++) {
        out[i] = Number(n & BigInt(0xff))
        n >>= _8
    }
    if (n !== _0)
        throw new RangeError(`number does not fit into ${length} bytes`)
    return out
}

// ---------------------------------------------------------------------------
// Ed25519 (RFC 8032, section 5.1.5 - 5.1.7)
// ---------------------------------------------------------------------------

/** Expanded form of a 32-byte secret key (seed). */
export interface ExpandedSecretKey {
    /** clamped scalar `s` as 32 little-endian bytes */
    scalarBytes: Uint8Array
    /** clamped scalar `s` */
    scalar: bigint
    /** second half of SHA-512(seed), used to derive signing nonces */
    prefix: Uint8Array
    /** the full 64-byte SHA-512(seed) with the first half clamped */
    expanded: Uint8Array
}

/** Clamp a 32-byte little-endian scalar in place, per RFC 8032 / RFC 7748. */
export function clampScalar(bytes: Uint8Array): Uint8Array {
    bytes[0] &= 248 // clear the low 3 bits: multiple of the cofactor 8
    bytes[31] &= 127 // clear bit 255
    bytes[31] |= 64 // set bit 254
    return bytes
}

/** RFC 8032, section 5.1.5, steps 1-3. */
export function expandSecretKey(secretKey: Uint8Array): ExpandedSecretKey {
    assertBytes(secretKey, 'secretKey', SECRET_KEY_LENGTH)
    const expanded = sha512(secretKey)
    clampScalar(expanded.subarray(0, 32))
    const scalarBytes = expanded.slice(0, 32)
    return {
        scalarBytes,
        scalar: bytesToNumberLE(scalarBytes),
        prefix: expanded.slice(32, 64),
        expanded,
    }
}

/** Derive the 32-byte public key from a 32-byte secret key (seed). */
export function getPublicKey(secretKey: Uint8Array): Uint8Array {
    return multiplyBase(expandSecretKey(secretKey).scalar).toBytes()
}

/** Create a fresh key pair from the platform CSPRNG. */
export function generateKeyPair(): {
    secretKey: Uint8Array
    publicKey: Uint8Array
} {
    const secretKey = randomBytes(SECRET_KEY_LENGTH)
    return { secretKey, publicKey: getPublicKey(secretKey) }
}

/** SHA-512(...) interpreted as a little-endian integer, reduced mod L. */
function hashToScalar(...chunks: Uint8Array[]): bigint {
    return mod(bytesToNumberLE(sha512(...chunks)), L)
}

/** RFC 8032, section 5.1.6. Deterministic: same key and message, same signature. */
export function sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    assertBytes(message, 'message')
    const { scalar, prefix } = expandSecretKey(secretKey)
    const publicKey = multiplyBase(scalar).toBytes()
    const r = hashToScalar(prefix, message)
    const R = multiplyBase(r).toBytes()
    const k = hashToScalar(R, publicKey, message)
    const S = mod(r + k * scalar, L)
    return concatBytes(R, numberToBytesLE(S, 32))
}

/**
 * RFC 8032, section 5.1.7, using the cofactored equation
 * [8][S]B = [8]R + [8][k]A. Returns false for any malformed input instead of
 * throwing (except for arguments that are not Uint8Arrays at all).
 *
 * Like libsodium, it additionally rejects public keys and R values of small
 * order: with a small-order key, signatures can be forged trivially (e.g.
 * A = R = identity, S = 0 verifies for every message).
 */
export function verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
): boolean {
    assertBytes(signature, 'signature')
    assertBytes(message, 'message')
    assertBytes(publicKey, 'publicKey')
    if (signature.length !== SIGNATURE_LENGTH) return false
    if (publicKey.length !== PUBLIC_KEY_LENGTH) return false

    let A: Point
    let R: Point
    try {
        A = Point.fromBytes(publicKey)
        R = Point.fromBytes(signature.subarray(0, 32))
    } catch {
        return false
    }
    if (A.hasSmallOrder() || R.hasSmallOrder()) return false
    const S = bytesToNumberLE(signature.subarray(32, 64))
    if (S >= L) return false // malleability check required by RFC 8032

    const k = hashToScalar(signature.subarray(0, 32), publicKey, message)
    const lhs = multiplyBase(S)
    const rhs = R.add(A.multiplyUnsafe(k))
    return lhs.subtract(rhs).clearCofactor().isZero()
}

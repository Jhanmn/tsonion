/* eslint-disable no-bitwise */
/**
 * SHA-3 and SHAKE (FIPS 202) built on the Keccak-f[1600] permutation.
 *
 * The 1600-bit state is 25 lanes of 64 bits. Each lane is stored as two
 * 32-bit halves in a Uint32Array: index 2*i holds the low half, 2*i+1 the high
 * half of lane i, where lane i = x + 5*y.
 */

import { assertBytes } from './bytes'

// ---------------------------------------------------------------------------
// Constants, derived from their definitions in FIPS 202 rather than copied.
// ---------------------------------------------------------------------------

/** rc(t) from FIPS 202, Algorithm 5: output bit of an 8-bit LFSR. */
function rcBit(t: number): number {
    t %= 255
    let r = 1
    for (let i = 0; i < t; i++) {
        r <<= 1
        if (r & 0x100) r ^= 0x171 // x^8 + x^6 + x^5 + x^4 + 1
    }
    return r & 1
}

const ROUNDS = 24
/** ι round constants, as [lo, hi] pairs. */
const RC_LO = new Uint32Array(ROUNDS)
const RC_HI = new Uint32Array(ROUNDS)
for (let round = 0; round < ROUNDS; round++) {
    for (let j = 0; j <= 6; j++) {
        if (rcBit(j + 7 * round)) {
            const bit = (1 << j) - 1 // bit positions 0, 1, 3, 7, 15, 31, 63
            if (bit < 32) RC_LO[round] |= 1 << bit
            else RC_HI[round] |= 1 << (bit - 32)
        }
    }
}

/**
 * ρ and π combined, walked as one cycle over the 24 non-origin lanes starting
 * at (x, y) = (1, 0): step t moves the lane to (y, 2x + 3y) and rotates it by
 * (t + 1)(t + 2) / 2 bits (FIPS 202, Algorithms 2 and 3).
 */
const PI_LANE = new Uint8Array(24)
const RHO_OFFSET = new Uint8Array(24)
{
    let x = 1
    let y = 0
    for (let t = 0; t < 24; t++) {
        RHO_OFFSET[t] = (((t + 1) * (t + 2)) / 2) % 64
        ;[x, y] = [y, (2 * x + 3 * y) % 5]
        PI_LANE[t] = x + 5 * y
    }
}

/** @internal exported for tests: round constants as 64-bit BigInts. */
export const KECCAK_ROUND_CONSTANTS: bigint[] = Array.from(
    { length: ROUNDS },
    (_, i) => (BigInt(RC_HI[i]!) << BigInt(32)) | BigInt(RC_LO[i]!)
)
/** @internal exported for tests */
export const KECCAK_PI_LANES = Array.from(PI_LANE)
/** @internal exported for tests */
export const KECCAK_RHO_OFFSETS = Array.from(RHO_OFFSET)

// 64-bit rotate left of (hi, lo) by 0 < n < 64. Returns via two functions so
// nothing gets allocated in the hot loop.
function rotlHi(hi: number, lo: number, n: number): number {
    if (n < 32) return (hi << n) | (lo >>> (32 - n))
    if (n === 32) return lo
    return (lo << (n - 32)) | (hi >>> (64 - n))
}
function rotlLo(hi: number, lo: number, n: number): number {
    if (n < 32) return (lo << n) | (hi >>> (32 - n))
    if (n === 32) return hi
    return (hi << (n - 32)) | (lo >>> (64 - n))
}

const C = new Uint32Array(10)

/** Keccak-f[1600], in place. */
export function keccakF1600(s: Uint32Array): void {
    if (s.length !== 50) {
        throw new RangeError('Keccak state must be 50 32-bit words')
    }
    for (let round = 0; round < ROUNDS; round++) {
        // θ: column parities C[x], then A[x, y] ^= C[x-1] ^ rotl(C[x+1], 1)
        for (let x = 0; x < 5; x++) {
            C[2 * x] =
                s[2 * x]! ^
                s[2 * x + 10]! ^
                s[2 * x + 20]! ^
                s[2 * x + 30]! ^
                s[2 * x + 40]!
            C[2 * x + 1] =
                s[2 * x + 1]! ^
                s[2 * x + 11]! ^
                s[2 * x + 21]! ^
                s[2 * x + 31]! ^
                s[2 * x + 41]!
        }
        for (let x = 0; x < 5; x++) {
            const prev = ((x + 4) % 5) * 2
            const next = ((x + 1) % 5) * 2
            const nl = C[next]!
            const nh = C[next + 1]!
            const dl = C[prev]! ^ ((nl << 1) | (nh >>> 31))
            const dh = C[prev + 1]! ^ ((nh << 1) | (nl >>> 31))
            for (let y = 0; y < 50; y += 10) {
                s[2 * x + y] ^= dl
                s[2 * x + y + 1] ^= dh
            }
        }

        // ρ and π
        let curLo = s[2]!
        let curHi = s[3]!
        for (let t = 0; t < 24; t++) {
            const n = RHO_OFFSET[t]!
            const lane = PI_LANE[t]! * 2
            const nextLo = s[lane]!
            const nextHi = s[lane + 1]!
            s[lane] = rotlLo(curHi, curLo, n)
            s[lane + 1] = rotlHi(curHi, curLo, n)
            curLo = nextLo
            curHi = nextHi
        }

        // χ: A[x, y] ^= ~A[x+1, y] & A[x+2, y], row by row
        for (let y = 0; y < 50; y += 10) {
            for (let x = 0; x < 10; x++) C[x] = s[y + x]!
            for (let x = 0; x < 10; x++) {
                s[y + x] ^= ~C[(x + 2) % 10]! & C[(x + 4) % 10]!
            }
        }

        // ι
        s[0] ^= RC_LO[round]!
        s[1] ^= RC_HI[round]!
    }
}

/**
 * Keccak sponge with byte-oriented absorb / squeeze.
 *
 * @param rate number of bytes absorbed per permutation: 200 - 2 * capacity
 * @param suffix domain separation bits plus the first padding bit
 *               (0x06 for SHA-3, 0x1f for SHAKE, 0x01 for original Keccak)
 */
export class Keccak {
    private readonly state = new Uint32Array(50)
    private pos = 0
    private squeezing = false
    private finished = false

    constructor(
        readonly rate: number,
        private readonly suffix: number,
        private readonly outputLength: number
    ) {
        if (
            !Number.isInteger(rate) ||
            rate <= 0 ||
            rate >= 200 ||
            rate % 8 !== 0
        ) {
            throw new RangeError(
                'Keccak rate must be a multiple of 8 below 200'
            )
        }
    }

    private xorByte(index: number, value: number): void {
        // byte `index` of the state, little-endian within each lane
        this.state[index >> 2] ^= value << ((index & 3) << 3)
    }

    private getByte(index: number): number {
        return (this.state[index >> 2]! >>> ((index & 3) << 3)) & 0xff
    }

    update(data: Uint8Array): this {
        assertBytes(data, 'data')
        if (this.squeezing || this.finished) {
            throw new Error('Keccak: update() called after output was produced')
        }
        const rate = this.rate
        for (let i = 0; i < data.length; i++) {
            this.xorByte(this.pos++, data[i]!)
            if (this.pos === rate) {
                keccakF1600(this.state)
                this.pos = 0
            }
        }
        return this
    }

    private pad(): void {
        // pad10*1, combined with the domain suffix. When the suffix and the
        // final bit land in the same byte they simply XOR together.
        this.xorByte(this.pos, this.suffix)
        this.xorByte(this.rate - 1, 0x80)
        keccakF1600(this.state)
        this.pos = 0
        this.squeezing = true
    }

    /** Extendable output: may be called repeatedly to stream more output. */
    xof(length: number): Uint8Array {
        if (!Number.isSafeInteger(length) || length < 0) {
            throw new RangeError('output length must be a non-negative integer')
        }
        if (this.finished) {
            throw new Error('Keccak: xof() called after digest()')
        }
        if (!this.squeezing) this.pad()
        const out = new Uint8Array(length)
        for (let i = 0; i < length; i++) {
            if (this.pos === this.rate) {
                keccakF1600(this.state)
                this.pos = 0
            }
            out[i] = this.getByte(this.pos++)
        }
        return out
    }

    digest(): Uint8Array {
        if (this.finished || this.squeezing) {
            throw new Error('Keccak: digest() called twice')
        }
        const out = this.xof(this.outputLength)
        this.finished = true
        this.state.fill(0)
        return out
    }
}

type Hasher = (...chunks: Uint8Array[]) => Uint8Array

function sha3(bits: 224 | 256 | 384 | 512): Hasher {
    return (...chunks) => {
        const k = new Keccak(200 - (2 * bits) / 8, 0x06, bits / 8)
        for (const c of chunks) k.update(c)
        return k.digest()
    }
}

/** SHA3-224 one-shot hash; chunks are hashed as if concatenated. */
export const sha3_224 = sha3(224)
/** SHA3-256 one-shot hash; chunks are hashed as if concatenated. */
export const sha3_256 = sha3(256)
/** SHA3-384 one-shot hash; chunks are hashed as if concatenated. */
export const sha3_384 = sha3(384)
/** SHA3-512 one-shot hash; chunks are hashed as if concatenated. */
export const sha3_512 = sha3(512)

/** SHAKE128 extendable output function. */
export function shake128(data: Uint8Array, outputLength: number): Uint8Array {
    return new Keccak(168, 0x1f, outputLength).update(data).xof(outputLength)
}

/** SHAKE256 extendable output function. */
export function shake256(data: Uint8Array, outputLength: number): Uint8Array {
    return new Keccak(136, 0x1f, outputLength).update(data).xof(outputLength)
}

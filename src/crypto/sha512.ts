/* eslint-disable no-bitwise */
/**
 * SHA-512 (FIPS 180-4, section 6.4).
 *
 * JavaScript has no native 64-bit integers (BigInt is far too slow for a hash
 * compression function), so every 64-bit word is carried as a pair of signed
 * 32-bit halves: `hi` (bits 63..32) and `lo` (bits 31..0).
 */

import { assertBytes } from './bytes'

/** Size of one compression block in bytes. */
export const SHA512_BLOCK_LENGTH = 128
/** Size of the digest in bytes. */
export const SHA512_OUTPUT_LENGTH = 64

// ---------------------------------------------------------------------------
// Constants
//
// Instead of hard coding 88 64-bit hex literals (easy to mistype, impossible to
// review), the constants are derived exactly as FIPS 180-4 defines them:
//   - initial hash value: first 64 bits of the fractional parts of the square
//     roots of the first 8 primes   (section 5.3.5)
//   - round constants:    first 64 bits of the fractional parts of the cube
//     roots of the first 80 primes  (section 4.2.3)
// The unit tests pin a handful of them against the published values.
// ---------------------------------------------------------------------------

function firstPrimes(count: number): number[] {
    const primes: number[] = []
    for (let candidate = 2; primes.length < count; candidate++) {
        if (primes.every((p) => candidate % p !== 0)) {
            primes.push(candidate)
        }
    }
    return primes
}

/** floor(n^(1/k)) for a non-negative BigInt, via Newton's method. */
function integerRoot(n: bigint, k: bigint): bigint {
    if (n < BigInt(2)) return n
    const one = BigInt(1)
    // Start above the root: 2^(ceil(bitLength / k)).
    let x = one << BigInt(Math.ceil(n.toString(2).length / Number(k)))
    for (;;) {
        // y = ((k - 1) * x + n / x^(k - 1)) / k
        const y = ((k - one) * x + n / x ** (k - one)) / k
        if (y >= x) return x
        x = y
    }
}

/** First 64 bits of the fractional part of p^(1/k). */
function fractionalBits64(p: number, k: number): bigint {
    // floor(p^(1/k) * 2^64) = floor((p * 2^(64k))^(1/k))
    const scaled = BigInt(p) << BigInt(64 * k)
    return (
        integerRoot(scaled, BigInt(k)) & ((BigInt(1) << BigInt(64)) - BigInt(1))
    )
}

function splitWords(words: bigint[]): { hi: Int32Array; lo: Int32Array } {
    const hi = new Int32Array(words.length)
    const lo = new Int32Array(words.length)
    const mask = BigInt(0xffffffff)
    words.forEach((w, i) => {
        hi[i] = Number((w >> BigInt(32)) & mask) | 0
        lo[i] = Number(w & mask) | 0
    })
    return { hi, lo }
}

const PRIMES = firstPrimes(80)
/** @internal exported for tests */
export const SHA512_IV = PRIMES.slice(0, 8).map((p) => fractionalBits64(p, 2))
/** @internal exported for tests */
export const SHA512_K = PRIMES.map((p) => fractionalBits64(p, 3))

const IV = splitWords(SHA512_IV)
const K = splitWords(SHA512_K)
const K_HI = K.hi
const K_LO = K.lo

// ---------------------------------------------------------------------------
// 64-bit helpers on (hi, lo) pairs. Small, monomorphic functions get inlined
// by every modern JIT.
// ---------------------------------------------------------------------------

// rotate right by s, 0 < s < 32
const rotrSH = (h: number, l: number, s: number) => (h >>> s) | (l << (32 - s))
const rotrSL = (h: number, l: number, s: number) => (l >>> s) | (h << (32 - s))
// rotate right by s, 32 < s < 64
const rotrBH = (h: number, l: number, s: number) =>
    (l >>> (s - 32)) | (h << (64 - s))
const rotrBL = (h: number, l: number, s: number) =>
    (h >>> (s - 32)) | (l << (64 - s))

/** 2^32, used to extract the carry out of a sum of unsigned low halves. */
const TWO_32 = 0x100000000

// Message schedule scratch space, reused across calls.
const W_HI = new Int32Array(80)
const W_LO = new Int32Array(80)

/**
 * Process one 128-byte block of `data` starting at `offset`, updating `state`
 * (16 words: hi0, lo0, hi1, lo1, ... hi7, lo7).
 */
function compress(state: Int32Array, data: Uint8Array, offset: number): void {
    for (let i = 0; i < 16; i++, offset += 8) {
        W_HI[i] =
            (data[offset]! << 24) |
            (data[offset + 1]! << 16) |
            (data[offset + 2]! << 8) |
            data[offset + 3]!
        W_LO[i] =
            (data[offset + 4]! << 24) |
            (data[offset + 5]! << 16) |
            (data[offset + 6]! << 8) |
            data[offset + 7]!
    }

    for (let i = 16; i < 80; i++) {
        // sigma0(W[i-15]) = ROTR1 ^ ROTR8 ^ SHR7
        let xh = W_HI[i - 15]!
        let xl = W_LO[i - 15]!
        const s0h = rotrSH(xh, xl, 1) ^ rotrSH(xh, xl, 8) ^ (xh >>> 7)
        const s0l =
            rotrSL(xh, xl, 1) ^ rotrSL(xh, xl, 8) ^ ((xl >>> 7) | (xh << 25))
        // sigma1(W[i-2]) = ROTR19 ^ ROTR61 ^ SHR6
        xh = W_HI[i - 2]!
        xl = W_LO[i - 2]!
        const s1h = rotrSH(xh, xl, 19) ^ rotrBH(xh, xl, 61) ^ (xh >>> 6)
        const s1l =
            rotrSL(xh, xl, 19) ^ rotrBL(xh, xl, 61) ^ ((xl >>> 6) | (xh << 26))

        const lo =
            (s1l >>> 0) +
            (W_LO[i - 7]! >>> 0) +
            (s0l >>> 0) +
            (W_LO[i - 16]! >>> 0)
        W_HI[i] =
            (s1h + W_HI[i - 7]! + s0h + W_HI[i - 16]! + ((lo / TWO_32) | 0)) | 0
        W_LO[i] = lo | 0
    }

    let ah = state[0]!,
        al = state[1]!
    let bh = state[2]!,
        bl = state[3]!
    let ch = state[4]!,
        cl = state[5]!
    let dh = state[6]!,
        dl = state[7]!
    let eh = state[8]!,
        el = state[9]!
    let fh = state[10]!,
        fl = state[11]!
    let gh = state[12]!,
        gl = state[13]!
    let hh = state[14]!,
        hl = state[15]!

    for (let i = 0; i < 80; i++) {
        // Sigma1(e) = ROTR14 ^ ROTR18 ^ ROTR41
        const S1h = rotrSH(eh, el, 14) ^ rotrSH(eh, el, 18) ^ rotrBH(eh, el, 41)
        const S1l = rotrSL(eh, el, 14) ^ rotrSL(eh, el, 18) ^ rotrBL(eh, el, 41)
        // Ch(e, f, g) = (e & f) ^ (~e & g)
        const CHh = (eh & fh) ^ (~eh & gh)
        const CHl = (el & fl) ^ (~el & gl)
        // T1 = h + Sigma1(e) + Ch(e, f, g) + K[i] + W[i]
        const T1l =
            (hl >>> 0) +
            (S1l >>> 0) +
            (CHl >>> 0) +
            (K_LO[i]! >>> 0) +
            (W_LO[i]! >>> 0)
        const T1h =
            (hh + S1h + CHh + K_HI[i]! + W_HI[i]! + ((T1l / TWO_32) | 0)) | 0

        // Sigma0(a) = ROTR28 ^ ROTR34 ^ ROTR39
        const S0h = rotrSH(ah, al, 28) ^ rotrBH(ah, al, 34) ^ rotrBH(ah, al, 39)
        const S0l = rotrSL(ah, al, 28) ^ rotrBL(ah, al, 34) ^ rotrBL(ah, al, 39)
        // Maj(a, b, c) = (a & b) ^ (a & c) ^ (b & c)
        const MAJh = (ah & bh) ^ (ah & ch) ^ (bh & ch)
        const MAJl = (al & bl) ^ (al & cl) ^ (bl & cl)
        // T2 = Sigma0(a) + Maj(a, b, c)
        const T2l = (S0l >>> 0) + (MAJl >>> 0)
        const T2h = (S0h + MAJh + ((T2l / TWO_32) | 0)) | 0

        hh = gh
        hl = gl
        gh = fh
        gl = fl
        fh = eh
        fl = el
        // e = d + T1
        const El = (dl >>> 0) + (T1l >>> 0)
        eh = (dh + T1h + ((El / TWO_32) | 0)) | 0
        el = El | 0
        dh = ch
        dl = cl
        ch = bh
        cl = bl
        bh = ah
        bl = al
        // a = T1 + T2
        const Al = (T1l >>> 0) + (T2l >>> 0)
        ah = (T1h + T2h + ((Al / TWO_32) | 0)) | 0
        al = Al | 0
    }

    addInto(state, 0, ah, al)
    addInto(state, 2, bh, bl)
    addInto(state, 4, ch, cl)
    addInto(state, 6, dh, dl)
    addInto(state, 8, eh, el)
    addInto(state, 10, fh, fl)
    addInto(state, 12, gh, gl)
    addInto(state, 14, hh, hl)
}

/** state[i..i+1] += (h, l) modulo 2^64 */
function addInto(state: Int32Array, i: number, h: number, l: number): void {
    const lo = (state[i + 1]! >>> 0) + (l >>> 0)
    state[i] = (state[i]! + h + ((lo / TWO_32) | 0)) | 0
    state[i + 1] = lo | 0
}

/**
 * Incremental SHA-512 hasher.
 *
 * ```ts
 * const h = new Sha512()
 * h.update(part1).update(part2)
 * const digest = h.digest()
 * ```
 */
export class Sha512 {
    private readonly state = new Int32Array(16)
    private readonly buffer = new Uint8Array(SHA512_BLOCK_LENGTH)
    private bufferLength = 0
    /** total number of bytes absorbed so far */
    private length = 0
    private finished = false

    constructor() {
        for (let i = 0; i < 8; i++) {
            this.state[2 * i] = IV.hi[i]!
            this.state[2 * i + 1] = IV.lo[i]!
        }
    }

    update(data: Uint8Array): this {
        assertBytes(data, 'data')
        if (this.finished) {
            throw new Error('Sha512: update() called after digest()')
        }
        let pos = 0
        const len = data.length
        this.length += len

        // Top up a partially filled buffer first.
        if (this.bufferLength > 0) {
            const take = Math.min(SHA512_BLOCK_LENGTH - this.bufferLength, len)
            this.buffer.set(data.subarray(0, take), this.bufferLength)
            this.bufferLength += take
            pos = take
            if (this.bufferLength < SHA512_BLOCK_LENGTH) return this
            compress(this.state, this.buffer, 0)
            this.bufferLength = 0
        }

        // Compress full blocks straight from the input, without copying.
        for (; pos + SHA512_BLOCK_LENGTH <= len; pos += SHA512_BLOCK_LENGTH) {
            compress(this.state, data, pos)
        }

        // Keep the tail for later.
        if (pos < len) {
            this.buffer.set(data.subarray(pos), 0)
            this.bufferLength = len - pos
        }
        return this
    }

    digest(): Uint8Array {
        if (this.finished) {
            throw new Error('Sha512: digest() called twice')
        }
        this.finished = true

        const buffer = this.buffer
        let n = this.bufferLength
        buffer[n++] = 0x80
        // Not enough room for the 16-byte length field: pad out this block.
        if (n > SHA512_BLOCK_LENGTH - 16) {
            buffer.fill(0, n)
            compress(this.state, buffer, 0)
            n = 0
        }
        buffer.fill(0, n)

        // Message length in *bits* as a 128-bit big-endian integer. this.length
        // is a safe integer (< 2^53), so the bit length fits into 56 bits.
        const bitsHi = Math.floor(this.length / 0x20000000) // length * 8 / 2^32
        const bitsLo = (this.length * 8) >>> 0
        writeU32BE(buffer, SHA512_BLOCK_LENGTH - 8, bitsHi)
        writeU32BE(buffer, SHA512_BLOCK_LENGTH - 4, bitsLo)
        compress(this.state, buffer, 0)

        const out = new Uint8Array(SHA512_OUTPUT_LENGTH)
        for (let i = 0; i < 16; i++) {
            writeU32BE(out, 4 * i, this.state[i]!)
        }
        // Do not leave message material lying around in memory.
        this.buffer.fill(0)
        this.state.fill(0)
        return out
    }
}

function writeU32BE(out: Uint8Array, offset: number, value: number): void {
    out[offset] = value >>> 24
    out[offset + 1] = value >>> 16
    out[offset + 2] = value >>> 8
    out[offset + 3] = value
}

/** One-shot SHA-512. Accepts any number of chunks, hashed as if concatenated. */
export function sha512(...chunks: Uint8Array[]): Uint8Array {
    const h = new Sha512()
    for (const chunk of chunks) h.update(chunk)
    return h.digest()
}

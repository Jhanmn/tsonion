/* eslint-disable no-bitwise */
/** Small byte-array helpers shared by the crypto primitives. */

export function assertBytes(
    value: unknown,
    name: string,
    length?: number
): asserts value is Uint8Array {
    if (!(value instanceof Uint8Array)) {
        throw new TypeError(`${name} must be a Uint8Array`)
    }
    if (length !== undefined && value.length !== length) {
        throw new RangeError(
            `${name} must be ${length} bytes long, got ${value.length}`
        )
    }
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
    let total = 0
    for (const a of arrays) total += a.length
    const out = new Uint8Array(total)
    let offset = 0
    for (const a of arrays) {
        out.set(a, offset)
        offset += a.length
    }
    return out
}

/** Comparison whose running time does not depend on where the inputs differ. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false
    let diff = 0
    for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
    return diff === 0
}

export function bytesToHex(bytes: Uint8Array): string {
    let out = ''
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i]!.toString(16).padStart(2, '0')
    }
    return out
}

export function hexToBytes(hex: string): Uint8Array {
    if (typeof hex !== 'string') {
        throw new TypeError('hex must be a string')
    }
    if (hex.length % 2 !== 0) {
        throw new RangeError('hex string must have an even length')
    }
    const out = new Uint8Array(hex.length / 2)
    for (let i = 0; i < out.length; i++) {
        const pair = hex.slice(2 * i, 2 * i + 2)
        if (!/^[0-9a-fA-F]{2}$/.test(pair)) {
            throw new RangeError(`invalid hex characters "${pair}"`)
        }
        out[i] = parseInt(pair, 16)
    }
    return out
}

/** Cryptographically secure random bytes from the platform CSPRNG (Web Crypto). */
export function randomBytes(length: number): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0) {
        throw new RangeError('length must be a non-negative integer')
    }
    const webCrypto = (
        globalThis as {
            crypto?: { getRandomValues?<T extends ArrayBufferView>(a: T): T }
        }
    ).crypto
    if (!webCrypto || typeof webCrypto.getRandomValues !== 'function') {
        throw new Error(
            'No secure random number generator available: globalThis.crypto.getRandomValues is missing'
        )
    }
    const out = new Uint8Array(length)
    // getRandomValues is limited to 65536 bytes per call.
    for (let i = 0; i < length; i += 65536) {
        webCrypto.getRandomValues(out.subarray(i, Math.min(length, i + 65536)))
    }
    return out
}

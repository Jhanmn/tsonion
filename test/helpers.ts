import * as nodeCrypto from 'node:crypto'

export const hex = (bytes: Uint8Array): string =>
    Buffer.from(bytes).toString('hex')

export const unhex = (s: string): Uint8Array =>
    new Uint8Array(Buffer.from(s, 'hex'))

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s)

/** Deterministic, seedable byte generator so failures are reproducible. */
export function seededBytes(seed: number, length: number): Uint8Array {
    const out = new Uint8Array(length)
    let state = seed >>> 0 || 1
    for (let i = 0; i < length; i++) {
        // xorshift32
        state ^= state << 13
        state >>>= 0
        state ^= state >>> 17
        state ^= state << 5
        state >>>= 0
        out[i] = state & 0xff
    }
    return out
}

/** Reference digest computed with Node's OpenSSL-backed implementation. */
export function nodeHash(
    algorithm: string,
    data: Uint8Array,
    outputLength?: number
): string {
    const h =
        outputLength === undefined
            ? nodeCrypto.createHash(algorithm)
            : nodeCrypto.createHash(algorithm, { outputLength })
    return h.update(data).digest('hex')
}

// PKCS#8 wrapper for a raw 32-byte Ed25519 seed (RFC 8410).
const PKCS8_ED25519_PREFIX = unhex('302e020100300506032b657004220420')

export function nodeEd25519PrivateKey(seed: Uint8Array): nodeCrypto.KeyObject {
    return nodeCrypto.createPrivateKey({
        key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
        format: 'der',
        type: 'pkcs8',
    })
}

export function nodeEd25519PublicKey(seed: Uint8Array): Uint8Array {
    const jwk = nodeCrypto
        .createPublicKey(nodeEd25519PrivateKey(seed))
        .export({ format: 'jwk' })
    return new Uint8Array(Buffer.from(jwk.x as string, 'base64url'))
}

export function nodePublicKeyObject(
    publicKey: Uint8Array
): nodeCrypto.KeyObject {
    return nodeCrypto.createPublicKey({
        key: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: Buffer.from(publicKey).toString('base64url'),
        },
        format: 'jwk',
    })
}

export function nodeSign(message: Uint8Array, seed: Uint8Array): Uint8Array {
    return new Uint8Array(
        nodeCrypto.sign(null, message, nodeEd25519PrivateKey(seed))
    )
}

export function nodeVerify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
): boolean {
    return nodeCrypto.verify(
        null,
        message,
        nodePublicKeyObject(publicKey),
        signature
    )
}

/** Split `data` into chunks at the given cut points. */
export function splitAt(data: Uint8Array, cuts: number[]): Uint8Array[] {
    const sorted = [...cuts].sort((a, b) => a - b)
    const parts: Uint8Array[] = []
    let prev = 0
    for (const c of sorted) {
        parts.push(data.subarray(prev, c))
        prev = c
    }
    parts.push(data.subarray(prev))
    return parts
}

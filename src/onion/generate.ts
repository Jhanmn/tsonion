import { generateKeyPair, getPublicKey } from '../crypto/ed25519'
import { assertBytes, concatBytes } from '../crypto/bytes'
import { sha3_256 } from '../crypto/sha3'
import { base32Encode } from '../Utils/base32'
import { Result } from '../Utils/Result'

/** Version byte of v3 onion addresses. */
export const ONION_VERSION = 0x03
const CHECKSUM_PREFIX = new TextEncoder().encode('.onion checksum')

/**
 * Generate a random key pair and its onion address.
 * @param secretKey optional 32-byte Ed25519 seed; random when omitted
 */
export function generate(secretKey?: Uint8Array): Result {
    //https://github.com/torproject/torspec/blob/12271f0e6db00dee9600425b2de063e02f19c1ee/rend-spec-v3.txt#L2136-L2158
    const keyPair =
        secretKey === undefined
            ? generateKeyPair()
            : { secretKey, publicKey: getPublicKey(secretKey) }
    const address = publicKeyToOnionAddress(keyPair.publicKey)

    return new Result(
        keyPair.secretKey.toString(),
        keyPair.publicKey.toString(),
        address
    )
}

/**
 * onion_address = base32(pubkey || checksum[:2] || version), lowercase, without ".onion"
 */
export function publicKeyToOnionAddress(publicKey: Uint8Array): string {
    assertBytes(publicKey, 'publicKey', 32)
    const checkSum = onionChecksum(publicKey)
    const onionAddressBytes = concatBytes(
        publicKey,
        checkSum.subarray(0, 2),
        new Uint8Array([ONION_VERSION])
    )

    return base32Encode(onionAddressBytes, 'RFC4648', {
        padding: false,
    }).toLowerCase()
}

/** checksum = SHA3-256(".onion checksum" || pubkey || version) */
export function onionChecksum(
    publicKey: Uint8Array,
    version: number = ONION_VERSION
): Uint8Array {
    return sha3_256(CHECKSUM_PREFIX, publicKey, new Uint8Array([version]))
}

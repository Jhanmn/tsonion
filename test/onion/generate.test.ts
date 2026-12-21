import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    generate,
    onionChecksum,
    publicKeyToOnionAddress,
    ONION_VERSION,
} from '../../src/onion/generate'
import { getPublicKey } from '../../src/crypto/ed25519'
import { base32Decode } from '../../src/Utils/base32'
import {
    hex,
    nodeEd25519PublicKey,
    nodeHash,
    seededBytes,
    utf8,
} from '../helpers'

const ADDRESS_PATTERN = /^[a-z2-7]{55}d$/

/** Parse the comma separated byte list that Result stores keys as. */
const parseKey = (s: string) => new Uint8Array(s.split(',').map(Number))

// Real, published v3 onion services. Their addresses carry a checksum computed
// by Tor, which makes them independent test vectors for our SHA3-256 + layout.
const REAL_ADDRESSES = [
    'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad', // DuckDuckGo
    '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid', // The Tor Project
]

describe('onion address encoding', () => {
    for (const address of REAL_ADDRESSES) {
        it(`reproduces the checksum of ${address.slice(0, 16)}...`, () => {
            const raw = base32Decode(address)
            assert.equal(raw.length, 35)
            const publicKey = raw.subarray(0, 32)
            assert.equal(raw[34], ONION_VERSION)
            assert.deepEqual(
                onionChecksum(publicKey).subarray(0, 2),
                raw.subarray(32, 34)
            )
            assert.equal(publicKeyToOnionAddress(publicKey), address)
        })
    }

    it('computes checksum = SHA3-256(".onion checksum" || pubkey || 0x03)', () => {
        const pub = seededBytes(1, 32)
        const input = new Uint8Array([...utf8('.onion checksum'), ...pub, 3])
        assert.equal(hex(onionChecksum(pub)), nodeHash('sha3-256', input))
        // and the version byte is part of the hash
        assert.notDeepEqual(onionChecksum(pub, 2), onionChecksum(pub, 3))
    })

    it('lays out base32(pubkey || checksum[0..2] || version)', () => {
        for (let i = 0; i < 50; i++) {
            const pub = seededBytes(i + 10, 32)
            const address = publicKeyToOnionAddress(pub)
            assert.match(address, ADDRESS_PATTERN)
            const raw = base32Decode(address)
            assert.deepEqual(raw.subarray(0, 32), pub)
            assert.deepEqual(
                raw.subarray(32, 34),
                onionChecksum(pub).subarray(0, 2)
            )
            assert.equal(raw[34], 3)
        }
    })

    it('rejects public keys of the wrong size', () => {
        assert.throws(
            () => publicKeyToOnionAddress(new Uint8Array(31)),
            RangeError
        )
        assert.throws(
            () => publicKeyToOnionAddress(new Uint8Array(33)),
            RangeError
        )
    })
})

describe('generate()', () => {
    it('is deterministic for a given secret key', () => {
        const seed = seededBytes(5, 32)
        const a = generate(seed)
        const b = generate(seed)
        assert.equal(a.address, b.address)
        assert.equal(a.publicKey, b.publicKey)
        assert.equal(a.privateKey, b.privateKey)
    })

    it('stores the secret key in privateKey and the public key in publicKey', () => {
        const seed = seededBytes(6, 32)
        const r = generate(seed)
        assert.deepEqual(parseKey(r.privateKey), seed)
        assert.deepEqual(parseKey(r.publicKey), getPublicKey(seed))
    })

    it('derives the same address as a node:crypto generated key', () => {
        for (let i = 0; i < 20; i++) {
            const seed = seededBytes(100 + i, 32)
            assert.equal(
                generate(seed).address,
                publicKeyToOnionAddress(nodeEd25519PublicKey(seed))
            )
        }
    })

    it('generates random, well formed, consistent results', () => {
        const addresses = new Set<string>()
        for (let i = 0; i < 25; i++) {
            const r = generate()
            assert.match(r.address, ADDRESS_PATTERN)
            assert.equal(r.getFullAddress(), `${r.address}.onion`)
            const seed = parseKey(r.privateKey)
            assert.equal(seed.length, 32)
            assert.deepEqual(parseKey(r.publicKey), getPublicKey(seed))
            assert.deepEqual(parseKey(r.publicKey), nodeEd25519PublicKey(seed))
            assert.equal(
                r.address,
                publicKeyToOnionAddress(parseKey(r.publicKey))
            )
            addresses.add(r.address)
        }
        assert.equal(addresses.size, 25)
    })
})

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    sha512,
    Sha512,
    SHA512_IV,
    SHA512_K,
    SHA512_BLOCK_LENGTH,
    SHA512_OUTPUT_LENGTH,
} from '../../src/crypto/sha512'
import { hex, nodeHash, seededBytes, splitAt, utf8 } from '../helpers'

describe('SHA-512 constants', () => {
    it('derives the FIPS 180-4 initial hash value', () => {
        assert.deepEqual(
            SHA512_IV.map((v) => v.toString(16).padStart(16, '0')),
            [
                '6a09e667f3bcc908',
                'bb67ae8584caa73b',
                '3c6ef372fe94f82b',
                'a54ff53a5f1d36f1',
                '510e527fade682d1',
                '9b05688c2b3e6c1f',
                '1f83d9abfb41bd6b',
                '5be0cd19137e2179',
            ]
        )
    })

    it('derives the 80 FIPS 180-4 round constants', () => {
        assert.equal(SHA512_K.length, 80)
        const k = SHA512_K.map((v) => v.toString(16).padStart(16, '0'))
        assert.equal(k[0], '428a2f98d728ae22')
        assert.equal(k[1], '7137449123ef65cd')
        assert.equal(k[2], 'b5c0fbcfec4d3b2f')
        assert.equal(k[3], 'e9b5dba58189dbbc')
        assert.equal(k[40], 'a2bfe8a14cf10364')
        assert.equal(k[78], '5fcb6fab3ad6faec')
        assert.equal(k[79], '6c44198c4a475817')
        for (const v of SHA512_K) {
            assert.ok(v >= BigInt(0) && v < BigInt(1) << BigInt(64))
        }
    })

    it('exposes block and output sizes', () => {
        assert.equal(SHA512_BLOCK_LENGTH, 128)
        assert.equal(SHA512_OUTPUT_LENGTH, 64)
    })
})

describe('SHA-512 known answer tests', () => {
    const vectors: Array<[string, string]> = [
        [
            '',
            'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
        ],
        [
            'abc',
            'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
        ],
        [
            'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
            '204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445',
        ],
        [
            'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
            '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909',
        ],
        [
            'The quick brown fox jumps over the lazy dog',
            '07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6',
        ],
    ]

    for (const [input, expected] of vectors) {
        it(`hashes ${JSON.stringify(input.slice(0, 20))}${input.length > 20 ? '...' : ''}`, () => {
            assert.equal(hex(sha512(utf8(input))), expected)
        })
    }

    it('hashes one million "a" characters', () => {
        const data = new Uint8Array(1_000_000).fill(0x61)
        assert.equal(
            hex(sha512(data)),
            'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b'
        )
    })

    it('hashes one million "a" characters fed in odd-sized pieces', () => {
        const h = new Sha512()
        const piece = new Uint8Array(997).fill(0x61)
        let fed = 0
        while (fed + piece.length <= 1_000_000) {
            h.update(piece)
            fed += piece.length
        }
        h.update(piece.subarray(0, 1_000_000 - fed))
        assert.equal(
            hex(h.digest()),
            'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b'
        )
    })
})

describe('SHA-512 against node:crypto', () => {
    it('matches for every message length from 0 to 520 bytes', () => {
        for (let len = 0; len <= 520; len++) {
            const data = seededBytes(len + 1, len)
            assert.equal(
                hex(sha512(data)),
                nodeHash('sha512', data),
                `length ${len}`
            )
        }
    })

    it('matches around every padding boundary', () => {
        // 111 is the last length whose padding fits in a single block,
        // 112 the first that needs an extra block.
        for (const base of [0, 128, 256, 1024]) {
            for (const len of [
                base + 110,
                base + 111,
                base + 112,
                base + 113,
                base + 127,
                base + 128,
                base + 129,
            ]) {
                const data = seededBytes(len * 7 + 3, len)
                assert.equal(
                    hex(sha512(data)),
                    nodeHash('sha512', data),
                    `length ${len}`
                )
            }
        }
    })

    it('matches for all-zero and all-0xff inputs (carry propagation)', () => {
        for (const len of [1, 64, 127, 128, 129, 1000]) {
            const zeros = new Uint8Array(len)
            const ones = new Uint8Array(len).fill(0xff)
            assert.equal(hex(sha512(zeros)), nodeHash('sha512', zeros))
            assert.equal(hex(sha512(ones)), nodeHash('sha512', ones))
        }
    })

    it('matches for a large (256 KiB) random input', () => {
        const data = seededBytes(424242, 256 * 1024)
        assert.equal(hex(sha512(data)), nodeHash('sha512', data))
    })
})

describe('SHA-512 incremental API', () => {
    it('gives the same digest regardless of how the input is split', () => {
        const data = seededBytes(99, 777)
        const expected = hex(sha512(data))
        const splits = [
            [],
            [0],
            [1],
            [127],
            [128],
            [129],
            [1, 2, 3],
            [100, 228, 356],
            [128, 256, 384, 512, 640],
            [5, 300, 301, 776],
            [777],
        ]
        for (const cuts of splits) {
            const h = new Sha512()
            for (const part of splitAt(data, cuts)) h.update(part)
            assert.equal(hex(h.digest()), expected, `cuts ${cuts.join(',')}`)
        }
    })

    it('handles byte-at-a-time updates', () => {
        const data = seededBytes(5, 300)
        const h = new Sha512()
        for (let i = 0; i < data.length; i++) h.update(data.subarray(i, i + 1))
        assert.equal(hex(h.digest()), nodeHash('sha512', data))
    })

    it('treats multiple arguments as one concatenated message', () => {
        const a = utf8('ab')
        const b = utf8('c')
        assert.equal(hex(sha512(a, b)), hex(sha512(utf8('abc'))))
        assert.equal(hex(sha512()), hex(sha512(new Uint8Array(0))))
    })

    it('supports chaining update calls', () => {
        const digest = new Sha512()
            .update(utf8('a'))
            .update(utf8('bc'))
            .digest()
        assert.equal(hex(digest), hex(sha512(utf8('abc'))))
    })

    it('ignores empty updates', () => {
        const h = new Sha512()
        h.update(new Uint8Array(0))
            .update(utf8('abc'))
            .update(new Uint8Array(0))
        assert.equal(hex(h.digest()), hex(sha512(utf8('abc'))))
    })

    it('accepts subarray views with a non-zero byteOffset', () => {
        const backing = seededBytes(1, 400)
        const view = backing.subarray(13, 13 + 250)
        assert.equal(hex(sha512(view)), nodeHash('sha512', view))
    })

    it('accepts Node Buffers', () => {
        const buf = Buffer.from('hello world')
        assert.equal(hex(sha512(buf)), nodeHash('sha512', buf))
    })

    it('does not modify its input', () => {
        const data = seededBytes(3, 200)
        const copy = data.slice()
        sha512(data)
        assert.deepEqual(data, copy)
    })

    it('returns a fresh 64-byte array each time', () => {
        const a = sha512(utf8('x'))
        const b = sha512(utf8('x'))
        assert.equal(a.length, 64)
        assert.notEqual(a, b)
        assert.deepEqual(a, b)
    })

    it('refuses update() after digest()', () => {
        const h = new Sha512()
        h.digest()
        assert.throws(() => h.update(utf8('a')), /after digest/)
    })

    it('refuses a second digest()', () => {
        const h = new Sha512()
        h.digest()
        assert.throws(() => h.digest(), /twice/)
    })

    it('rejects non-byte input', () => {
        assert.throws(() => sha512('abc' as unknown as Uint8Array), TypeError)
        assert.throws(
            () => new Sha512().update([1, 2, 3] as unknown as Uint8Array),
            TypeError
        )
    })
})

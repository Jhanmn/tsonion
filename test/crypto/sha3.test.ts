import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    Keccak,
    keccakF1600,
    KECCAK_PI_LANES,
    KECCAK_RHO_OFFSETS,
    KECCAK_ROUND_CONSTANTS,
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,
    shake128,
    shake256,
} from '../../src/crypto/sha3'
import { hex, nodeHash, seededBytes, splitAt, utf8 } from '../helpers'

describe('Keccak constants', () => {
    it('derives the 24 iota round constants', () => {
        const rc = KECCAK_ROUND_CONSTANTS.map((v) =>
            v.toString(16).padStart(16, '0')
        )
        assert.deepEqual(rc, [
            '0000000000000001',
            '0000000000008082',
            '800000000000808a',
            '8000000080008000',
            '000000000000808b',
            '0000000080000001',
            '8000000080008081',
            '8000000000008009',
            '000000000000008a',
            '0000000000000088',
            '0000000080008009',
            '000000008000000a',
            '000000008000808b',
            '800000000000008b',
            '8000000000008089',
            '8000000000008003',
            '8000000000008002',
            '8000000000000080',
            '000000000000800a',
            '800000008000000a',
            '8000000080008081',
            '8000000000008080',
            '0000000080000001',
            '8000000080008008',
        ])
    })

    it('derives the rho rotation offsets', () => {
        assert.deepEqual(
            KECCAK_RHO_OFFSETS,
            [
                1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25,
                43, 62, 18, 39, 61, 20, 44,
            ]
        )
    })

    it('derives the pi lane permutation', () => {
        assert.deepEqual(
            KECCAK_PI_LANES,
            [
                10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12,
                2, 20, 14, 22, 9, 6, 1,
            ]
        )
        // a single cycle through all lanes except (0, 0)
        assert.deepEqual(
            [...KECCAK_PI_LANES].sort((a, b) => a - b),
            Array.from({ length: 24 }, (_, i) => i + 1)
        )
    })
})

describe('Keccak-f[1600]', () => {
    function lane(state: Uint32Array, i: number): string {
        return (
            state[2 * i + 1]!.toString(16).padStart(8, '0') +
            state[2 * i]!.toString(16).padStart(8, '0')
        )
    }

    it('permutes the all-zero state to the reference output', () => {
        // Keccak team reference: KeccakF-1600-IntermediateValues.txt
        const s = new Uint32Array(50)
        keccakF1600(s)
        assert.equal(lane(s, 0), 'f1258f7940e1dde7')
        assert.equal(lane(s, 1), '84d5ccf933c0478a')
        assert.equal(lane(s, 2), 'd598261ea65aa9ee')
        assert.equal(lane(s, 24), 'eaf1ff7b5ceca249')
    })

    it('permutes the reference output once more to the second reference state', () => {
        const s = new Uint32Array(50)
        keccakF1600(s)
        keccakF1600(s)
        assert.equal(lane(s, 0), '2d5c954df96ecb3c')
        assert.equal(lane(s, 1), '6a332cd07057b56d')
    })

    it('is a bijection on a sample (distinct inputs give distinct outputs)', () => {
        const seen = new Set<string>()
        for (let i = 0; i < 50; i++) {
            const s = new Uint32Array(50)
            s[i] = 1
            keccakF1600(s)
            seen.add(Array.from(s).join(','))
        }
        assert.equal(seen.size, 50)
    })

    it('rejects a state of the wrong size', () => {
        assert.throws(() => keccakF1600(new Uint32Array(25)), RangeError)
    })
})

const MILLION_A = new Uint8Array(1_000_000).fill(0x61)

describe('SHA-3 known answer tests', () => {
    const vectors: Array<
        [(...c: Uint8Array[]) => Uint8Array, string, Uint8Array, string]
    > = [
        [
            sha3_224,
            'SHA3-224',
            utf8(''),
            '6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7',
        ],
        [
            sha3_224,
            'SHA3-224',
            utf8('abc'),
            'e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf',
        ],
        [
            sha3_256,
            'SHA3-256',
            utf8(''),
            'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
        ],
        [
            sha3_256,
            'SHA3-256',
            utf8('abc'),
            '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
        ],
        [
            sha3_256,
            'SHA3-256',
            utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
            '41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376',
        ],
        [
            sha3_256,
            'SHA3-256',
            utf8(
                'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'
            ),
            '916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18',
        ],
        [
            sha3_256,
            'SHA3-256',
            MILLION_A,
            '5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1',
        ],
        [
            sha3_384,
            'SHA3-384',
            utf8(''),
            '0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004',
        ],
        [
            sha3_384,
            'SHA3-384',
            utf8('abc'),
            'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25',
        ],
        [
            sha3_512,
            'SHA3-512',
            utf8(''),
            'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
        ],
        [
            sha3_512,
            'SHA3-512',
            utf8('abc'),
            'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
        ],
    ]

    for (const [fn, name, input, expected] of vectors) {
        const label =
            input.length > 40
                ? `${input.length} bytes`
                : JSON.stringify(new TextDecoder().decode(input))
        it(`${name}(${label})`, () => {
            assert.equal(hex(fn(input)), expected)
        })
    }

    it('SHAKE128("") with 256 output bits', () => {
        assert.equal(
            hex(shake128(new Uint8Array(0), 32)),
            '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26'
        )
    })

    it('SHAKE256("") with 512 output bits', () => {
        assert.equal(
            hex(shake256(new Uint8Array(0), 64)),
            '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be'
        )
    })

    it('SHAKE128("The quick brown fox jumps over the lazy dog")', () => {
        assert.equal(
            hex(
                shake128(
                    utf8('The quick brown fox jumps over the lazy dog'),
                    32
                )
            ),
            'f4202e3c5852f9182a0430fd8144f0a74b95e7417ecae17db0f8cfeed0e3e66e'
        )
    })
})

describe('SHA-3 / SHAKE against node:crypto', () => {
    const fixed: Array<[string, (...c: Uint8Array[]) => Uint8Array, number]> = [
        ['sha3-224', sha3_224, 144],
        ['sha3-256', sha3_256, 136],
        ['sha3-384', sha3_384, 104],
        ['sha3-512', sha3_512, 72],
    ]

    for (const [name, fn, rate] of fixed) {
        it(`${name} matches for every length from 0 to 3 * rate + 1 (${3 * rate + 1})`, () => {
            for (let len = 0; len <= 3 * rate + 1; len++) {
                const data = seededBytes(len + 17, len)
                assert.equal(
                    hex(fn(data)),
                    nodeHash(name, data),
                    `length ${len}`
                )
            }
        })

        it(`${name} matches for a 100 KiB input`, () => {
            const data = seededBytes(rate, 100 * 1024)
            assert.equal(hex(fn(data)), nodeHash(name, data))
        })
    }

    it('sha3-256 matches for all-0xff inputs around the rate boundary', () => {
        for (const len of [134, 135, 136, 137, 271, 272, 273]) {
            const data = new Uint8Array(len).fill(0xff)
            assert.equal(
                hex(sha3_256(data)),
                nodeHash('sha3-256', data),
                `length ${len}`
            )
        }
    })

    for (const [name, fn, rate] of [
        ['shake128', shake128, 168],
        ['shake256', shake256, 136],
    ] as const) {
        it(`${name} matches for many input and output lengths`, () => {
            for (const inLen of [
                0,
                1,
                rate - 1,
                rate,
                rate + 1,
                2 * rate,
                1000,
            ]) {
                for (const outLen of [
                    0,
                    1,
                    16,
                    32,
                    64,
                    rate - 1,
                    rate,
                    rate + 1,
                    3 * rate + 7,
                ]) {
                    const data = seededBytes(inLen * 31 + outLen, inLen)
                    assert.equal(
                        hex(fn(data, outLen)),
                        nodeHash(name, data, outLen),
                        `in ${inLen} out ${outLen}`
                    )
                }
            }
        })
    }
})

describe('Keccak sponge API', () => {
    it('gives the same digest regardless of how the input is split', () => {
        const data = seededBytes(1234, 600)
        const expected = hex(sha3_256(data))
        for (const cuts of [
            [],
            [0],
            [1],
            [135],
            [136],
            [137],
            [136, 272, 408],
            [1, 2, 3, 599],
            [600],
        ]) {
            const k = new Keccak(136, 0x06, 32)
            for (const part of splitAt(data, cuts)) k.update(part)
            assert.equal(hex(k.digest()), expected, `cuts ${cuts.join(',')}`)
        }
    })

    it('treats multiple arguments as one concatenated message', () => {
        assert.deepEqual(
            sha3_256(utf8('a'), utf8(''), utf8('bc')),
            sha3_256(utf8('abc'))
        )
        assert.deepEqual(sha3_512(), sha3_512(new Uint8Array(0)))
    })

    it('streams XOF output consistently across calls', () => {
        const data = utf8('streaming')
        const oneShot = shake256(data, 500)
        const k = new Keccak(136, 0x1f, 0).update(data)
        const pieces = [
            k.xof(1),
            k.xof(0),
            k.xof(135),
            k.xof(1),
            k.xof(200),
            k.xof(163),
        ]
        const joined = new Uint8Array(500)
        let o = 0
        for (const p of pieces) {
            joined.set(p, o)
            o += p.length
        }
        assert.deepEqual(joined, oneShot)
    })

    it('produces SHAKE output where a shorter output is a prefix of a longer one', () => {
        const data = utf8('prefix')
        const long = shake128(data, 400)
        for (const n of [1, 32, 168, 169, 399]) {
            assert.deepEqual(shake128(data, n), long.subarray(0, n))
        }
    })

    it('separates the SHA-3 and SHAKE domains', () => {
        // same rate (136), different suffix
        assert.notDeepEqual(sha3_256(utf8('x')), shake256(utf8('x'), 32))
    })

    it('implements original Keccak-256 with suffix 0x01 (Ethereum style)', () => {
        const keccak256 = (d: Uint8Array) =>
            new Keccak(136, 0x01, 32).update(d).digest()
        assert.equal(
            hex(keccak256(new Uint8Array(0))),
            'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
        )
        assert.equal(
            hex(keccak256(utf8('abc'))),
            '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
        )
    })

    it('accepts subarray views and Buffers and does not modify them', () => {
        const backing = seededBytes(77, 300)
        const view = backing.subarray(7, 207)
        const before = backing.slice()
        assert.equal(hex(sha3_256(view)), nodeHash('sha3-256', view))
        assert.deepEqual(backing, before)
        const buf = Buffer.from('buffer input')
        assert.equal(hex(sha3_256(buf)), nodeHash('sha3-256', buf))
    })

    it('refuses update() after output was produced', () => {
        const k = new Keccak(136, 0x06, 32)
        k.digest()
        assert.throws(() => k.update(utf8('a')), /after output/)
        const x = new Keccak(168, 0x1f, 0)
        x.xof(10)
        assert.throws(() => x.update(utf8('a')), /after output/)
    })

    it('refuses a second digest() and xof() after digest()', () => {
        const k = new Keccak(136, 0x06, 32)
        k.digest()
        assert.throws(() => k.digest(), /twice/)
        assert.throws(() => k.xof(1), /after digest/)
    })

    it('validates the rate', () => {
        for (const bad of [0, -8, 7, 100.5, 200, 208]) {
            assert.throws(
                () => new Keccak(bad, 0x06, 32),
                RangeError,
                `rate ${bad}`
            )
        }
        assert.doesNotThrow(() => new Keccak(8, 0x06, 32))
        assert.doesNotThrow(() => new Keccak(192, 0x06, 32))
    })

    it('validates the XOF output length', () => {
        assert.throws(() => shake128(utf8(''), -1), RangeError)
        assert.throws(() => shake128(utf8(''), 1.5), RangeError)
    })

    it('rejects non-byte input', () => {
        assert.throws(() => sha3_256('abc' as unknown as Uint8Array), TypeError)
    })
})

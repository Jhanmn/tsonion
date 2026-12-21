import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    P,
    L,
    D,
    SQRT_M1,
    mod,
    pow,
    invert,
    sqrtRatio,
    Point,
    multiplyBase,
    bytesToNumberLE,
    numberToBytesLE,
    clampScalar,
    expandSecretKey,
    getPublicKey,
    generateKeyPair,
    sign,
    verify,
    SECRET_KEY_LENGTH,
    PUBLIC_KEY_LENGTH,
    SIGNATURE_LENGTH,
} from '../../src/crypto/ed25519'
import { sha512 } from '../../src/crypto/sha512'
import {
    hex,
    unhex,
    utf8,
    seededBytes,
    nodeEd25519PublicKey,
    nodeSign,
    nodeVerify,
} from '../helpers'

const n = (v: number | string) => BigInt(v)

/** deterministic pseudo random field element */
function fieldElement(seed: number): bigint {
    return mod(bytesToNumberLE(seededBytes(seed, 40)))
}

describe('field arithmetic', () => {
    it('has the right prime and group order', () => {
        assert.equal(P, (n(1) << n(255)) - n(19))
        assert.equal(
            P.toString(),
            '57896044618658097711785492504343953926634992332820282019728792003956564819949'
        )
        assert.equal(
            L.toString(),
            '7237005577332262213973186563042994240857116359379907606001950938285454250989'
        )
    })

    it('derives d = -121665/121666', () => {
        assert.equal(
            D.toString(),
            '37095705934669439343138083508754565189542113879843219016388785533085940283555'
        )
        assert.equal(mod(D * n(121666)), mod(n(-121665)))
    })

    it('derives sqrt(-1)', () => {
        assert.equal(
            SQRT_M1.toString(),
            '19681161376707505956807079304988542015446066515923890162744021073123829784752'
        )
        assert.equal(mod(SQRT_M1 * SQRT_M1), P - n(1))
    })

    it('reduces negative and oversized values into [0, p)', () => {
        assert.equal(mod(n(-1)), P - n(1))
        assert.equal(mod(P), n(0))
        assert.equal(mod(P + n(5)), n(5))
        assert.equal(mod(-P * n(3) - n(2)), P - n(2))
        assert.equal(mod(n(-7), n(5)), n(3))
    })

    it('computes modular powers', () => {
        assert.equal(pow(n(2), n(10)), n(1024))
        assert.equal(pow(n(3), n(0)), n(1))
        assert.equal(pow(n(0), n(0)), n(1))
        assert.equal(pow(n(5), n(3), n(13)), n(125 % 13))
        // Fermat: a^(p-1) = 1
        for (let i = 1; i <= 10; i++)
            assert.equal(pow(fieldElement(i), P - n(1)), n(1))
        assert.throws(() => pow(n(2), n(-1)), RangeError)
    })

    it('inverts elements and agrees with Fermat inversion', () => {
        for (let i = 1; i <= 50; i++) {
            const a = fieldElement(i)
            const inv = invert(a)
            assert.equal(mod(a * inv), n(1))
            assert.equal(inv, pow(a, P - n(2)))
        }
        assert.equal(invert(n(1)), n(1))
        assert.equal(invert(P - n(1)), P - n(1))
        assert.equal(invert(n(-2)), invert(P - n(2)))
    })

    it('inverts modulo the group order', () => {
        for (let i = 1; i <= 10; i++) {
            const a = mod(fieldElement(i), L) || n(1)
            assert.equal(mod(a * invert(a, L), L), n(1))
        }
    })

    it('refuses to invert zero or non-units', () => {
        assert.throws(() => invert(n(0)), RangeError)
        assert.throws(() => invert(P), RangeError)
        assert.throws(() => invert(n(4), n(8)), RangeError)
    })

    it('computes square roots of ratios', () => {
        for (let i = 1; i <= 40; i++) {
            const x = fieldElement(i)
            const v = fieldElement(i + 1000)
            const u = mod(x * x * v) // u/v = x^2 is a square
            const r = sqrtRatio(u, v)
            assert.ok(r !== undefined)
            assert.ok(r === x || r === mod(-x))
        }
        assert.equal(sqrtRatio(n(0), n(1)), n(0))
        assert.equal(sqrtRatio(n(4), n(1)) !== undefined, true)
    })

    it('detects non-squares', () => {
        // 2 is a non-residue mod p since p = 5 (mod 8)
        assert.equal(sqrtRatio(n(2), n(1)), undefined)
        let nonSquares = 0
        for (let i = 1; i <= 40; i++) {
            const u = fieldElement(i)
            const isSquare = pow(u, (P - n(1)) / n(2)) === n(1)
            assert.equal(sqrtRatio(u, n(1)) !== undefined, isSquare)
            if (!isSquare) nonSquares++
        }
        assert.ok(nonSquares > 0)
    })
})

describe('little-endian number encoding', () => {
    it('round-trips', () => {
        for (const v of [
            n(0),
            n(1),
            n(255),
            n(256),
            P - n(1),
            L,
            (n(1) << n(256)) - n(1),
        ]) {
            assert.equal(bytesToNumberLE(numberToBytesLE(v, 32)), v)
        }
    })

    it('is little-endian', () => {
        assert.equal(hex(numberToBytesLE(n(0x0102), 4)), '02010000')
        assert.equal(bytesToNumberLE(unhex('0100000000')), n(1))
        assert.equal(bytesToNumberLE(unhex('00000001')), n(1) << n(24))
        assert.equal(bytesToNumberLE(new Uint8Array(0)), n(0))
    })

    it('rejects values that do not fit or are negative', () => {
        assert.throws(() => numberToBytesLE(n(1) << n(256), 32), RangeError)
        assert.throws(() => numberToBytesLE(n(256), 1), RangeError)
        assert.throws(() => numberToBytesLE(n(-1), 32), RangeError)
    })
})

describe('curve points', () => {
    const B = Point.BASE

    it('has the standard base point', () => {
        const { x, y } = B.toAffine()
        assert.equal(
            x.toString(),
            '15112221349535400772501151409588531511454012693041857206046113283949847762202'
        )
        assert.equal(
            y.toString(),
            '46316835694926478169428394003475163141307993866256225615783033603165251855960'
        )
        assert.equal(hex(B.toBytes()), '58' + '66'.repeat(31))
        assert.ok(B.isOnCurve())
    })

    it('has a base point of order L', () => {
        assert.ok(B.multiplyUnsafe(L).isZero())
        assert.ok(!B.multiplyUnsafe(L - n(1)).isZero())
        assert.ok(B.multiplyUnsafe(L - n(1)).equals(B.negate()))
        assert.ok(B.isTorsionFree())
        assert.ok(!B.hasSmallOrder())
    })

    it('treats ZERO as the identity', () => {
        assert.ok(Point.ZERO.isOnCurve())
        assert.ok(Point.ZERO.isZero())
        assert.ok(B.add(Point.ZERO).equals(B))
        assert.ok(Point.ZERO.add(B).equals(B))
        assert.ok(Point.ZERO.double().isZero())
        assert.ok(Point.ZERO.negate().isZero())
        assert.equal(hex(Point.ZERO.toBytes()), '01' + '00'.repeat(31))
    })

    it('satisfies the group laws', () => {
        const P1 = B.multiplyUnsafe(n(7))
        const P2 = B.multiplyUnsafe(n(1234567))
        const P3 = B.multiplyUnsafe(L - n(99))
        // commutativity
        assert.ok(P1.add(P2).equals(P2.add(P1)))
        // associativity
        assert.ok(
            P1.add(P2)
                .add(P3)
                .equals(P1.add(P2.add(P3)))
        )
        // inverse
        assert.ok(P1.add(P1.negate()).isZero())
        assert.ok(P2.subtract(P2).isZero())
        // doubling agrees with unified addition
        assert.ok(P3.double().equals(P3.add(P3)))
        // all results stay on the curve
        for (const p of [
            P1.add(P2),
            P1.double(),
            P3.negate(),
            P1.subtract(P3),
        ]) {
            assert.ok(p.isOnCurve())
        }
    })

    it('multiplies consistently with repeated addition', () => {
        let acc = Point.ZERO
        for (let k = 0; k <= 40; k++) {
            assert.ok(B.multiplyUnsafe(n(k)).equals(acc), `k=${k}`)
            assert.ok(multiplyBase(n(k)).equals(acc), `k=${k}`)
            acc = acc.add(B)
        }
    })

    it('distributes scalar multiplication over scalar addition', () => {
        for (let i = 0; i < 10; i++) {
            const a = mod(fieldElement(i + 1), L)
            const b = mod(fieldElement(i + 500), L)
            assert.ok(
                multiplyBase(mod(a + b, L)).equals(
                    multiplyBase(a).add(multiplyBase(b))
                )
            )
            // (a*b)B = a(bB)
            assert.ok(
                multiplyBase(mod(a * b, L)).equals(
                    multiplyBase(b).multiplyUnsafe(a)
                )
            )
        }
    })

    it('agrees between fixed-base and variable-base multiplication for large scalars', () => {
        const scalars = [
            L - n(1),
            L,
            L + n(1),
            (n(1) << n(255)) - n(1),
            (n(1) << n(256)) - n(1),
            n(1) << n(254),
            BigInt('0x' + '80'.repeat(32)),
            BigInt('0x' + '0f'.repeat(32)),
        ]
        for (const s of scalars) {
            assert.ok(
                multiplyBase(s).equals(B.multiplyUnsafe(s)),
                s.toString(16)
            )
        }
        assert.ok(multiplyBase(L).isZero())
        assert.ok(multiplyBase(L + n(1)).equals(B))
    })

    it('rejects out-of-range scalars', () => {
        assert.throws(() => multiplyBase(n(-1)), RangeError)
        assert.throws(() => multiplyBase(n(1) << n(256)), RangeError)
        assert.throws(() => B.multiplyUnsafe(n(-1)), RangeError)
    })

    it('round-trips encodings', () => {
        for (let i = 0; i < 30; i++) {
            const p = multiplyBase(mod(fieldElement(i + 7), L))
            const enc = p.toBytes()
            const dec = Point.fromBytes(enc)
            assert.ok(dec.equals(p))
            assert.ok(dec.isOnCurve())
            assert.deepEqual(dec.toBytes(), enc)
        }
    })

    it('encodes both signs of x', () => {
        let seen = 0
        for (let k = 1; k < 20; k++) {
            const enc = multiplyBase(n(k)).toBytes()
            seen |= enc[31]! & 0x80 ? 1 : 2
            const negEnc = multiplyBase(n(k)).negate().toBytes()
            // negation flips exactly the sign bit
            assert.equal(enc[31]! ^ negEnc[31]!, 0x80)
            assert.deepEqual(enc.subarray(0, 31), negEnc.subarray(0, 31))
        }
        assert.equal(seen, 3)
    })

    it('rejects a non-canonical y coordinate (y >= p)', () => {
        // p itself, and p + 1, which would alias y = 0 and y = 1
        assert.throws(
            () => Point.fromBytes(numberToBytesLE(P, 32)),
            /canonical/
        )
        assert.throws(
            () => Point.fromBytes(numberToBytesLE(P + n(1), 32)),
            /canonical/
        )
        assert.throws(
            () => Point.fromBytes(unhex('ff'.repeat(31) + '7f')),
            /canonical/
        )
    })

    it('rejects x = 0 with the sign bit set', () => {
        const identityNeg = unhex('01' + '00'.repeat(30) + '80')
        assert.throws(() => Point.fromBytes(identityNeg), /sign bit/)
        const minusOneNeg = numberToBytesLE(P - n(1), 32)
        minusOneNeg[31] |= 0x80
        assert.throws(() => Point.fromBytes(minusOneNeg), /sign bit/)
    })

    it('rejects y values that are not on the curve', () => {
        let rejected = 0
        for (let y = 2; y < 40; y++) {
            const u = mod(n(y * y) - n(1))
            const v = mod(D * n(y * y) + n(1))
            const onCurve = sqrtRatio(u, v) !== undefined
            const enc = numberToBytesLE(n(y), 32)
            if (onCurve) {
                assert.ok(Point.fromBytes(enc).isOnCurve())
            } else {
                assert.throws(() => Point.fromBytes(enc), /not on curve/)
                rejected++
            }
        }
        assert.ok(rejected > 5)
    })

    it('rejects encodings of the wrong length', () => {
        assert.throws(() => Point.fromBytes(new Uint8Array(31)), RangeError)
        assert.throws(() => Point.fromBytes(new Uint8Array(33)), RangeError)
    })

    it('does not modify the encoding it decodes (also for Buffers)', () => {
        const enc = Buffer.from(multiplyBase(n(3)).negate().toBytes())
        assert.ok(
            enc[31]! & 0x80,
            'test needs an encoding with the sign bit set'
        )
        const copy = Buffer.from(enc)
        Point.fromBytes(enc)
        assert.deepEqual(enc, copy)
    })

    it('recognises small-order points', () => {
        const smallOrder = [
            '0100000000000000000000000000000000000000000000000000000000000000', // order 1
            'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // order 2
            '0000000000000000000000000000000000000000000000000000000000000000', // order 4
            '0000000000000000000000000000000000000000000000000000000000000080', // order 4
            '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', // order 8
            'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
            '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85', // order 8
            'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa', // order 8
        ]
        const seen = new Set<string>()
        for (const h of smallOrder) {
            const p = Point.fromBytes(unhex(h))
            assert.ok(p.isOnCurve(), h)
            assert.ok(p.hasSmallOrder(), h)
            assert.ok(p.clearCofactor().isZero(), h)
            seen.add(hex(p.toBytes()))
        }
        // the 8 encodings above are exactly the 8 distinct torsion points
        assert.equal(seen.size, 8)
        assert.ok(!B.hasSmallOrder())
    })

    it('distinguishes torsion-free points from mixed-order points', () => {
        const T8 = Point.fromBytes(
            unhex(
                '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'
            )
        )
        const mixed = B.add(T8)
        assert.ok(!mixed.isTorsionFree())
        assert.ok(!mixed.hasSmallOrder())
        assert.ok(mixed.clearCofactor().equals(B.multiplyUnsafe(n(8))))
    })
})

// RFC 8032, section 7.1
const RFC8032_VECTORS = [
    {
        name: 'TEST 1 (empty message)',
        secretKey:
            '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
        publicKey:
            'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
        message: '',
        signature:
            'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
    },
    {
        name: 'TEST 2 (1-byte message)',
        secretKey:
            '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
        publicKey:
            '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
        message: '72',
        signature:
            '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
    },
    {
        name: 'TEST 3 (2-byte message)',
        secretKey:
            'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
        publicKey:
            'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
        message: 'af82',
        signature:
            '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
    },
    {
        name: 'TEST SHA(abc)',
        secretKey:
            '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42',
        publicKey:
            'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
        message:
            'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
        signature:
            'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704',
    },
]

describe('Ed25519 RFC 8032 test vectors', () => {
    for (const v of RFC8032_VECTORS) {
        describe(v.name, () => {
            const sk = unhex(v.secretKey)
            const msg = unhex(v.message)

            it('derives the public key', () => {
                assert.equal(hex(getPublicKey(sk)), v.publicKey)
            })

            it('produces the signature', () => {
                assert.equal(hex(sign(msg, sk)), v.signature)
            })

            it('verifies the signature', () => {
                assert.equal(
                    verify(unhex(v.signature), msg, unhex(v.publicKey)),
                    true
                )
            })
        })
    }
})

describe('Ed25519 against node:crypto', () => {
    it('derives the same public keys for 300 seeds', () => {
        for (let i = 0; i < 300; i++) {
            const seed = seededBytes(i + 1, 32)
            assert.equal(
                hex(getPublicKey(seed)),
                hex(nodeEd25519PublicKey(seed)),
                `seed ${hex(seed)}`
            )
        }
    })

    it('produces byte-identical signatures for many message lengths', () => {
        for (let i = 0; i < 60; i++) {
            const seed = seededBytes(1000 + i, 32)
            const msg = seededBytes(2000 + i, i * 13)
            assert.equal(
                hex(sign(msg, seed)),
                hex(nodeSign(msg, seed)),
                `case ${i}`
            )
        }
    })

    it('verifies signatures made by node, and node verifies ours', () => {
        for (let i = 0; i < 30; i++) {
            const seed = seededBytes(3000 + i, 32)
            const pub = getPublicKey(seed)
            const msg = seededBytes(4000 + i, 50 + i)
            assert.ok(verify(nodeSign(msg, seed), msg, pub))
            assert.ok(nodeVerify(sign(msg, seed), msg, pub))
        }
    })

    it('agrees with node on rejecting corrupted signatures', () => {
        const seed = seededBytes(5000, 32)
        const pub = getPublicKey(seed)
        const msg = utf8('agreement')
        const sig = sign(msg, seed)
        for (let byte = 0; byte < 64; byte += 3) {
            const bad = sig.slice()
            bad[byte] ^= 0x10
            assert.equal(
                verify(bad, msg, pub),
                nodeVerify(bad, msg, pub),
                `byte ${byte}`
            )
            assert.equal(verify(bad, msg, pub), false)
        }
    })

    it('handles a large (64 KiB) message', () => {
        const seed = seededBytes(6000, 32)
        const msg = seededBytes(6001, 64 * 1024)
        const sig = sign(msg, seed)
        assert.equal(hex(sig), hex(nodeSign(msg, seed)))
        assert.ok(verify(sig, msg, getPublicKey(seed)))
    })
})

describe('Ed25519 key handling', () => {
    it('clamps scalars per RFC 8032', () => {
        const b = new Uint8Array(32).fill(0xff)
        clampScalar(b)
        assert.equal(b[0], 0xf8)
        assert.equal(b[31], 0x7f)
        const z = new Uint8Array(32)
        clampScalar(z)
        assert.equal(z[0], 0)
        assert.equal(z[31], 0x40)
    })

    it('expands a secret key into SHA-512(seed) with a clamped first half', () => {
        const seed = seededBytes(42, 32)
        const h = sha512(seed)
        const e = expandSecretKey(seed)
        assert.deepEqual(e.prefix, h.subarray(32))
        assert.equal(e.expanded.length, 64)
        assert.deepEqual(e.expanded.subarray(32), h.subarray(32))
        assert.equal(e.scalarBytes[0]! & 7, 0)
        assert.equal(e.scalarBytes[31]! & 0x80, 0)
        assert.equal(e.scalarBytes[31]! & 0x40, 0x40)
        assert.equal(e.scalar, bytesToNumberLE(e.scalarBytes))
        assert.deepEqual(e.scalarBytes, clampScalar(h.slice(0, 32)))
        // the scalar is a multiple of 8 in [2^254, 2^255)
        assert.equal(e.scalar % n(8), n(0))
        assert.ok(e.scalar >= n(1) << n(254) && e.scalar < n(1) << n(255))
    })

    it('derives the public key as the clamped scalar times B', () => {
        const seed = seededBytes(43, 32)
        const { scalar } = expandSecretKey(seed)
        assert.deepEqual(
            getPublicKey(seed),
            Point.BASE.multiplyUnsafe(scalar).toBytes()
        )
    })

    it('generates fresh, valid, distinct key pairs', () => {
        const seen = new Set<string>()
        for (let i = 0; i < 20; i++) {
            const { secretKey, publicKey } = generateKeyPair()
            assert.equal(secretKey.length, SECRET_KEY_LENGTH)
            assert.equal(publicKey.length, PUBLIC_KEY_LENGTH)
            assert.deepEqual(publicKey, getPublicKey(secretKey))
            assert.deepEqual(publicKey, nodeEd25519PublicKey(secretKey))
            const p = Point.fromBytes(publicKey)
            assert.ok(p.isOnCurve() && p.isTorsionFree())
            seen.add(hex(secretKey))
            seen.add(hex(publicKey))
        }
        assert.equal(seen.size, 40)
    })

    it('rejects secret keys of the wrong size or type', () => {
        for (const len of [0, 31, 33, 64]) {
            assert.throws(() => getPublicKey(new Uint8Array(len)), RangeError)
            assert.throws(
                () => sign(utf8('m'), new Uint8Array(len)),
                RangeError
            )
        }
        assert.throws(
            () => getPublicKey('a'.repeat(32) as unknown as Uint8Array),
            TypeError
        )
    })

    it('does not modify the secret key', () => {
        const seed = new Uint8Array(32).fill(0xff)
        getPublicKey(seed)
        sign(utf8('x'), seed)
        assert.deepEqual(seed, new Uint8Array(32).fill(0xff))
    })
})

describe('Ed25519 sign / verify', () => {
    const seed = seededBytes(7, 32)
    const pub = getPublicKey(seed)
    const msg = utf8('tsonion signs this')
    const sig = sign(msg, seed)

    it('produces 64-byte, deterministic signatures', () => {
        assert.equal(sig.length, SIGNATURE_LENGTH)
        assert.deepEqual(sign(msg, seed), sig)
        assert.notDeepEqual(sign(utf8('other message'), seed), sig)
        assert.notDeepEqual(sign(msg, seededBytes(8, 32)), sig)
    })

    it('produces a canonical S < L', () => {
        for (let i = 0; i < 20; i++) {
            const s = sign(seededBytes(i, i), seededBytes(i + 99, 32))
            assert.ok(bytesToNumberLE(s.subarray(32)) < L)
        }
    })

    it('round-trips for many messages', () => {
        for (let i = 0; i < 25; i++) {
            const m = seededBytes(100 + i, i * 7)
            assert.ok(verify(sign(m, seed), m, pub))
        }
    })

    it('rejects a signature over a different message', () => {
        assert.equal(verify(sig, utf8('tsonion signs thiS'), pub), false)
        assert.equal(verify(sig, new Uint8Array(0), pub), false)
    })

    it('rejects a signature checked against another public key', () => {
        assert.equal(verify(sig, msg, getPublicKey(seededBytes(9, 32))), false)
    })

    it('rejects every single-bit flip in the signature', () => {
        for (let bit = 0; bit < 512; bit += 7) {
            const bad = sig.slice()
            bad[bit >> 3] ^= 1 << (bit & 7)
            assert.equal(verify(bad, msg, pub), false, `bit ${bit}`)
        }
    })

    it('rejects every single-byte change in the message', () => {
        for (let i = 0; i < msg.length; i++) {
            const bad = msg.slice()
            bad[i] ^= 0x01
            assert.equal(verify(sig, bad, pub), false, `byte ${i}`)
        }
    })

    it('rejects bit flips in the public key', () => {
        for (let bit = 0; bit < 256; bit += 11) {
            const bad = pub.slice()
            bad[bit >> 3] ^= 1 << (bit & 7)
            assert.equal(verify(sig, msg, bad), false, `bit ${bit}`)
        }
    })

    it('rejects malleated signatures with S + L (S must be < L)', () => {
        const S = bytesToNumberLE(sig.subarray(32))
        const malleated = sig.slice()
        malleated.set(numberToBytesLE(S + L, 32), 32)
        // [S + L]B equals [S]B, so only the explicit range check catches this
        assert.ok(multiplyBase(S + L).equals(multiplyBase(S)))
        assert.equal(verify(malleated, msg, pub), false)
    })

    it('rejects S = L and the all-ones S', () => {
        const a = sig.slice()
        a.set(numberToBytesLE(L, 32), 32)
        assert.equal(verify(a, msg, pub), false)
        const b = sig.slice()
        b.fill(0xff, 32)
        assert.equal(verify(b, msg, pub), false)
    })

    it('returns false for an undecodable R or public key', () => {
        // y = 2 is not on the curve
        const badPoint = numberToBytesLE(n(2), 32)
        assert.throws(() => Point.fromBytes(badPoint))
        const badR = sig.slice()
        badR.set(badPoint, 0)
        assert.equal(verify(badR, msg, pub), false)
        assert.equal(verify(sig, msg, badPoint), false)
        assert.equal(verify(sig, msg, numberToBytesLE(P, 32)), false)
    })

    it('returns false for wrong lengths', () => {
        assert.equal(verify(sig.subarray(0, 63), msg, pub), false)
        assert.equal(verify(new Uint8Array(65), msg, pub), false)
        assert.equal(verify(new Uint8Array(0), msg, pub), false)
        assert.equal(verify(sig, msg, pub.subarray(0, 31)), false)
        assert.equal(verify(sig, msg, new Uint8Array(33)), false)
    })

    it('throws for arguments that are not byte arrays', () => {
        const bad = 'not bytes' as unknown as Uint8Array
        assert.throws(() => verify(bad, msg, pub), TypeError)
        assert.throws(() => verify(sig, bad, pub), TypeError)
        assert.throws(() => verify(sig, msg, bad), TypeError)
        assert.throws(() => sign(bad, seed), TypeError)
    })

    it('rejects the trivial forgery with identity key and identity R', () => {
        // A = R = identity and S = 0 satisfies [S]B = R + [k]A for every
        // message; only the small-order check stops it.
        const identity = Point.ZERO.toBytes()
        const forged = new Uint8Array(64)
        forged.set(identity, 0)
        assert.equal(verify(forged, msg, identity), false)
        assert.equal(nodeVerify(forged, msg, identity), false)
    })

    it('rejects any small-order public key or R', () => {
        const torsion = [
            '0100000000000000000000000000000000000000000000000000000000000000',
            'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
            '0000000000000000000000000000000000000000000000000000000000000080',
            'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
        ].map(unhex)
        for (const t of torsion) {
            // small-order key with S = 0 and R = A: the equation holds
            const forged = new Uint8Array(64)
            forged.set(t, 0)
            assert.equal(verify(forged, msg, t), false)
            // valid key, but small-order R
            const badR = sig.slice()
            badR.set(t, 0)
            assert.equal(verify(badR, msg, pub), false)
        }
    })

    it('does not modify its inputs (also for Buffers)', () => {
        const s = Buffer.from(sig)
        const m = Buffer.from(msg)
        const p = Buffer.from(pub)
        assert.ok(verify(s, m, p))
        assert.deepEqual(s, Buffer.from(sig))
        assert.deepEqual(m, Buffer.from(msg))
        assert.deepEqual(p, Buffer.from(pub))
    })
})

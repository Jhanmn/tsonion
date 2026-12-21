import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    base32Decode,
    base32Encode,
    hexToUint8Array,
} from '../../src/Utils/base32'
import { seededBytes, utf8 } from '../helpers'

describe('base32 (RFC 4648)', () => {
    // RFC 4648, section 10
    const rfc: Array<[string, string, string]> = [
        ['', '', ''],
        ['f', 'MY======', 'CO======'],
        ['fo', 'MZXQ====', 'CPNG===='],
        ['foo', 'MZXW6===', 'CPNMU==='],
        ['foob', 'MZXW6YQ=', 'CPNMUOG='],
        ['fooba', 'MZXW6YTB', 'CPNMUOJ1'],
        ['foobar', 'MZXW6YTBOI======', 'CPNMUOJ1E8======'],
    ]

    for (const [input, b32, b32hex] of rfc) {
        it(`encodes ${JSON.stringify(input)}`, () => {
            assert.equal(base32Encode(utf8(input)), b32)
            assert.equal(base32Encode(utf8(input), 'RFC4648-HEX'), b32hex)
        })
        it(`decodes ${JSON.stringify(b32)}`, () => {
            assert.deepEqual(base32Decode(b32), utf8(input))
            assert.deepEqual(base32Decode(b32hex, 'RFC4648-HEX'), utf8(input))
        })
    }

    it('omits padding on request', () => {
        assert.equal(
            base32Encode(utf8('foobar'), 'RFC4648', { padding: false }),
            'MZXW6YTBOI'
        )
    })

    it('decodes lowercase and unpadded input', () => {
        assert.deepEqual(base32Decode('mzxw6ytboi'), utf8('foobar'))
    })

    it('round-trips random data of every length up to 100 in all variants', () => {
        for (const variant of [
            'RFC4648',
            'RFC4648-HEX',
            'Crockford',
            'RFC3548',
        ] as const) {
            for (let len = 0; len <= 100; len++) {
                const data = seededBytes(len + 1, len)
                assert.deepEqual(
                    base32Decode(base32Encode(data, variant), variant),
                    data,
                    `${variant} ${len}`
                )
            }
        }
    })

    it('rejects invalid characters', () => {
        assert.throws(() => base32Decode('MZXW1YTB'), /Invalid character/)
        assert.throws(() => base32Decode('MZXW6YT!'), /Invalid character/)
        assert.throws(() => base32Decode('MZ\u00e9W6YTB'), /Invalid character/)
    })

    it('rejects unknown variants', () => {
        assert.throws(
            () => base32Encode(utf8('a'), 'nope' as 'RFC4648'),
            /Unknown base32 variant/
        )
    })

    it('converts hex strings', () => {
        assert.deepEqual(
            hexToUint8Array('00ff10'),
            new Uint8Array([0, 255, 16])
        )
        assert.throws(() => hexToUint8Array('abc'), RangeError)
    })
})

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
    assertBytes,
    bytesToHex,
    concatBytes,
    equalBytes,
    hexToBytes,
    randomBytes,
} from '../../src/crypto/bytes'

describe('byte helpers', () => {
    it('assertBytes accepts Uint8Arrays and Buffers, checks length', () => {
        assert.doesNotThrow(() => assertBytes(new Uint8Array(3), 'x'))
        assert.doesNotThrow(() => assertBytes(Buffer.alloc(3), 'x', 3))
        assert.throws(
            () => assertBytes(new Uint8Array(3), 'x', 4),
            /x must be 4 bytes long, got 3/
        )
        assert.throws(() => assertBytes([1, 2], 'x'), TypeError)
        assert.throws(() => assertBytes(new Uint16Array(2), 'x'), TypeError)
        assert.throws(() => assertBytes(null, 'x'), TypeError)
        assert.throws(() => assertBytes('ab', 'x'), TypeError)
    })

    it('concatBytes joins arrays in order', () => {
        assert.deepEqual(concatBytes(), new Uint8Array(0))
        assert.deepEqual(
            concatBytes(
                new Uint8Array([1]),
                new Uint8Array(0),
                new Uint8Array([2, 3])
            ),
            new Uint8Array([1, 2, 3])
        )
    })

    it('concatBytes copies (result does not alias the inputs)', () => {
        const a = new Uint8Array([1, 2])
        const c = concatBytes(a)
        c[0] = 9
        assert.equal(a[0], 1)
    })

    it('equalBytes compares contents and lengths', () => {
        assert.ok(equalBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2])))
        assert.ok(equalBytes(new Uint8Array(0), new Uint8Array(0)))
        assert.ok(!equalBytes(new Uint8Array([1, 2]), new Uint8Array([1, 3])))
        assert.ok(
            !equalBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))
        )
        assert.ok(!equalBytes(new Uint8Array([0x80]), new Uint8Array([0x00])))
    })

    it('hex round-trips and is lowercase', () => {
        const all = new Uint8Array(256).map((_, i) => i)
        const h = bytesToHex(all)
        assert.equal(h.length, 512)
        assert.equal(h.slice(0, 8), '00010203')
        assert.equal(h.slice(-4), 'feff')
        assert.deepEqual(hexToBytes(h), all)
        assert.deepEqual(hexToBytes('ABcd'), new Uint8Array([0xab, 0xcd]))
        assert.equal(bytesToHex(new Uint8Array(0)), '')
    })

    it('hexToBytes rejects malformed input', () => {
        assert.throws(() => hexToBytes('abc'), RangeError)
        assert.throws(() => hexToBytes('zz'), RangeError)
        assert.throws(() => hexToBytes('0x'), RangeError)
        assert.throws(() => hexToBytes(' 1'), RangeError)
        assert.throws(() => hexToBytes(12 as unknown as string), TypeError)
    })

    it('randomBytes returns the requested amount of fresh randomness', () => {
        assert.equal(randomBytes(0).length, 0)
        assert.equal(randomBytes(32).length, 32)
        assert.notDeepEqual(randomBytes(32), randomBytes(32))
        // more than the 65536-byte getRandomValues limit
        const big = randomBytes(200_000)
        assert.equal(big.length, 200_000)
        // crude sanity check: the tail is filled too, and all byte values occur
        assert.ok(big.subarray(150_000).some((b) => b !== 0))
        assert.equal(new Set(big).size, 256)
    })

    it('randomBytes produces roughly uniform bits', () => {
        const data = randomBytes(100_000)
        let ones = 0
        for (const b of data) for (let i = 0; i < 8; i++) ones += (b >> i) & 1
        const ratio = ones / (data.length * 8)
        // expected 0.5, standard deviation ~0.0006
        assert.ok(Math.abs(ratio - 0.5) < 0.005, `ratio ${ratio}`)
    })

    it('randomBytes validates the length', () => {
        assert.throws(() => randomBytes(-1), RangeError)
        assert.throws(() => randomBytes(1.5), RangeError)
        assert.throws(() => randomBytes(Number.NaN), RangeError)
    })
})

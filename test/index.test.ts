import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { create, createFor, matchingMode, Result } from '../src/index'

const ADDRESS_PATTERN = /^[a-z2-7]{55}d$/

describe('public API', () => {
    it('create() returns a Result with a valid v3 address', () => {
        const r = create()
        assert.ok(r instanceof Result)
        assert.match(r.address, ADDRESS_PATTERN)
        assert.match(r.getFullAddress(), /^[a-z2-7]{56}\.onion$/)
    })

    it('createFor(startsWith) finds a matching prefix', () => {
        const r = createFor('x', matchingMode.startsWith)
        assert.ok(r.address.startsWith('x'))
        assert.match(r.address, ADDRESS_PATTERN)
    })

    it('createFor(contains) finds the pattern anywhere', () => {
        const r = createFor('ab', matchingMode.contains)
        assert.ok(r.address.includes('ab'))
    })

    it('createFor(endsWith) matches the suffix (v3 addresses always end in "d")', () => {
        assert.ok(createFor('d', matchingMode.endsWith).address.endsWith('d'))
        // the second to last character only ever is one of a, e, i, m, q, u, y, 3, 7
        assert.ok(createFor('ad', matchingMode.endsWith).address.endsWith('ad'))
    })

    it('createFor() matches case-insensitively', () => {
        const r = createFor('Q', matchingMode.startsWith)
        assert.ok(r.address.startsWith('q'))
    })
})

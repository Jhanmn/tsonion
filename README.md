# tsonion

_**Simple Typescript lib for v3 .onion address generation.**_

## Modes

**tsonion** spports the following two modes to generate addresses:

- creation of vanity addresses
- single random address generation

## Install

Just pull from npm using:

> `npm i @jhanmn/tsonion`

Native deno support might come in the future.

**tsonion** has no runtime dependencies: SHA-512, SHA3-256 and Ed25519 are implemented in the package itself (`src/crypto`) and tested against the RFC 8032 / FIPS test vectors and Node's OpenSSL-backed `node:crypto`. Randomness comes from the platform CSPRNG (`globalThis.crypto.getRandomValues`, available in Node.js 19+, Deno, Bun and browsers).

## Usage

To create a simple .onion address, just call the create method.

```js
import { create } from '@jhanmn/tsonion'

const result = create()
```

For vanity addresses, use the createFor method, passing the pattern to match and a setting to tell the package how to match the pattern.

```js
import { createFor, matchingMode } from '@jhanmn/tsonion'

const vanityResult = createFor('abc', matchingMode.startsWith)
```

Possible options for how to match the pattern:

```js
export enum matchingMode{
    /**
     * pattern must be detected at a random place. position does not matter.
     *
     * this will take significant less time to compute
     */
    contains,
    /**
     * pattern must be detected at the start of the sequence - this is most likely what you want
     *
     * YOURPATTERN[...].onion
     */
    startsWith,
    /**
     * pattern must be detected on the end of the sequence, before ".onion"
     *
     * [...]YOURPATTERN.onion
     *
     * every v3 address ends with 'd' (it encodes the version byte), so an
     * endsWith pattern MUST end on 'd' or it will never match
     */
    endsWith,
}
```

Both ways will return a Result object defined like this:

```js
class Result {
    privateKey: string;
    publicKey: string;
    address: string;

    /**
     * returns the address property of this result class with an appended ".onion" string
     */
    getFullAddress():string {
        return `${this.address}.onion`;
    }
}
```

## References

Please visit the [torspec](https://github.com/torproject/torspec/blob/12271f0e6db00dee9600425b2de063e02f19c1ee/rend-spec-v3.txt#L2136-L2158) repository to learn how v3 .onion addresses are made.
The cryptographic primitives follow [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) (Ed25519), [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-512) and [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) (SHA-3).

## Development

```sh
npm install
npm test       # compiles src + test and runs the node:test suite
npm run build  # emits dist/
```

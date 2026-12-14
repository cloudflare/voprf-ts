// Copyright (c) 2021 Cloudflare, Inc. and contributors.
// Copyright (c) 2021 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or
// at https://opensource.org/licenses/BSD-3-Clause

import { describeCryptoTests } from './describeCryptoTests.js'
import { serdesEquals } from './util.js'

describeCryptoTests(({ provider, supportedGroups }) => {
    describe.each(supportedGroups)('%s', (id) => {
        const gg = provider.Group.get(id)

        it('serdeElement', async () => {
            const P = gg.mulGen(await gg.randomScalar())

            for (const compress of [true, false]) {
                const serP = P.serialize(compress)
                const Q = gg.desElt(serP)
                expect(P.isEqual(Q)).toBe(true)
            }
        })

        it('serdeElementZero', () => {
            const Z = gg.identity()
            expect(serdesEquals(gg.eltDes, Z)).toBe(true)
        })

        it('serdeScalar', async () => {
            const k = await gg.randomScalar()
            expect(serdesEquals(gg.scalarDes, k)).toBe(true)
        })

        it('serdeScalarZero', () => {
            const z = gg.newScalar()
            expect(serdesEquals(gg.scalarDes, z)).toBe(true)
        })

        it('desScalarRejectsWrongLength', async () => {
            const bytes = (await gg.randomScalar()).serialize()
            expect(() => gg.desScalar(bytes.subarray(1))).toThrow()
            expect(() => gg.desScalar(new Uint8Array([...bytes, 0]))).toThrow()
        })
    })
})

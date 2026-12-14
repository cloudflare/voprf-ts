// Copyright (c) 2021 Cloudflare, Inc. and contributors.
// Copyright (c) 2021 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or
// at https://opensource.org/licenses/BSD-3-Clause

import { DLEQProver } from './dleq.js'
import type { Elt, Scalar } from './groupTypes.js'
import type { EvaluationRequest, ModeID, SuiteID } from './oprf.js'
import { Evaluation, Oprf } from './oprf.js'
import { ctEqual, zip } from './util.js'
import type { CryptoProviderArg } from './cryptoImpl.js'

class baseServer extends Oprf {
    protected prover = new DLEQProver(this.getDLEQParams(), this.crypto) // hook-able
    protected privateKey: Uint8Array
    public supportsWebCryptoOPRF = false

    constructor(mode: ModeID, suite: SuiteID, privateKey: Uint8Array, ...arg: CryptoProviderArg) {
        super(mode, suite, ...arg)
        this.privateKey = privateKey
    }

    protected doBlindEvaluation(blinded: Elt, key: Uint8Array): Promise<Elt> {
        // RFC 9497 Section 3.3: elements received from the client must not
        // be the group identity.
        if (blinded.isIdentity()) {
            return Promise.reject(new Error('InvalidInputError'))
        }
        return this.supportsWebCryptoOPRF
            ? this.blindEvaluateWebCrypto(blinded, key)
            : Promise.resolve(this.blindEvaluateGroup(blinded, key))
    }

    private async blindEvaluateWebCrypto(blinded: Elt, key: Uint8Array): Promise<Elt> {
        const crKey = await crypto.subtle.importKey(
            'raw',
            key,
            {
                name: 'OPRF',
                namedCurve: this.group.id
            },
            true,
            ['sign']
        )
        // webcrypto accepts only compressed points.
        const compressed = blinded.serialize(true)
        const evalBytes = new Uint8Array(await crypto.subtle.sign('OPRF', crKey, compressed))
        return this.group.desElt(evalBytes)
    }

    private blindEvaluateGroup(blinded: Elt, key: Uint8Array): Elt {
        return blinded.mul(this.group.desScalar(key))
    }

    protected async secretFromInfo(info: Uint8Array): Promise<[Scalar, Scalar]> {
        const m = await this.scalarFromInfo(info)
        const skS = this.group.desScalar(this.privateKey)
        const t = m.add(skS)
        if (t.isZero()) {
            throw new Error('inverse of zero')
        }
        const tInv = t.inv()
        return [t, tInv]
    }

    protected async doEvaluate(input: Uint8Array, info = new Uint8Array(0)): Promise<Uint8Array> {
        let secret = this.privateKey
        if (this.mode === Oprf.Mode.POPRF) {
            const [, evalSecret] = await this.secretFromInfo(info)
            secret = evalSecret.serialize()
        }

        const P = await this.group.hashToGroup(input, this.getDST(Oprf.LABELS.HashToGroupDST))
        if (P.isIdentity()) {
            throw new Error('InvalidInputError')
        }
        const evaluated = await this.doBlindEvaluation(P, secret)
        return this.coreFinalize(input, evaluated.serialize(true), info)
    }
}

export class OPRFServer extends baseServer {
    constructor(suite: SuiteID, privateKey: Uint8Array, ...arg: CryptoProviderArg) {
        super(Oprf.Mode.OPRF, suite, privateKey, ...arg)
    }

    async blindEvaluate(req: EvaluationRequest): Promise<Evaluation> {
        return new Evaluation(
            this.mode,
            await Promise.all(req.blinded.map((b) => this.doBlindEvaluation(b, this.privateKey)))
        )
    }

    async evaluate(input: Uint8Array): Promise<Uint8Array> {
        return this.doEvaluate(input)
    }

    async verifyFinalize(input: Uint8Array, output: Uint8Array): Promise<boolean> {
        return ctEqual(output, await this.doEvaluate(input))
    }
}

export class VOPRFServer extends baseServer {
    constructor(suite: SuiteID, privateKey: Uint8Array, ...arg: CryptoProviderArg) {
        super(Oprf.Mode.VOPRF, suite, privateKey, ...arg)
    }

    async blindEvaluate(req: EvaluationRequest): Promise<Evaluation> {
        const evalList = await Promise.all(
            req.blinded.map((b) => this.doBlindEvaluation(b, this.privateKey))
        )
        const skS = this.group.desScalar(this.privateKey)
        const pkS = this.group.mulGen(skS)
        const proof = await this.prover.prove_batch(
            skS,
            [this.group.generator(), pkS],
            zip(req.blinded, evalList)
        )
        return new Evaluation(this.mode, evalList, proof)
    }

    async evaluate(input: Uint8Array): Promise<Uint8Array> {
        return this.doEvaluate(input)
    }

    async verifyFinalize(input: Uint8Array, output: Uint8Array): Promise<boolean> {
        return ctEqual(output, await this.doEvaluate(input))
    }
}

export class POPRFServer extends baseServer {
    constructor(suite: SuiteID, privateKey: Uint8Array, ...arg: CryptoProviderArg) {
        super(Oprf.Mode.POPRF, suite, privateKey, ...arg)
    }

    async blindEvaluate(req: EvaluationRequest, info = new Uint8Array(0)): Promise<Evaluation> {
        const [keyProof, evalSecret] = await this.secretFromInfo(info)
        const secret = evalSecret.serialize()
        const evalList = await Promise.all(
            req.blinded.map((b) => this.doBlindEvaluation(b, secret))
        )
        const kG = this.group.mulGen(keyProof)
        const proof = await this.prover.prove_batch(
            keyProof,
            [this.group.generator(), kG],
            zip(evalList, req.blinded)
        )
        return new Evaluation(this.mode, evalList, proof)
    }

    async evaluate(input: Uint8Array, info = new Uint8Array(0)): Promise<Uint8Array> {
        return this.doEvaluate(input, info)
    }

    async verifyFinalize(
        input: Uint8Array,
        output: Uint8Array,
        info = new Uint8Array(0)
    ): Promise<boolean> {
        return ctEqual(output, await this.doEvaluate(input, info))
    }
}

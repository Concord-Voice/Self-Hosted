import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildAgeClaimCanonicalV2,
  validateAgeClaimV2,
  type AgeClaimObligationSource,
  type AgeClaimV2,
} from '../../../../src/renderer/services/age/ageClaimCanonicalV2';

const FIXTURE_PATH = path.resolve(
  __dirname,
  '../../../../../../services/control-plane/internal/age/testdata/age-claim-canonical-v2.json'
);

interface FixtureVector {
  name: string;
  claim: {
    canonical_version: 2;
    user_id: string;
    valid_age: boolean;
    nsfw_auth: boolean;
    jurisdiction_obligation: 0 | 1 | 2;
    obligation_sources: AgeClaimObligationSource[];
    confidence: 'low' | 'medium' | 'high';
    conflict_flag: boolean;
    claim_kind: 'attestation' | 'assurance';
    assurance_provider: '' | 'apple' | 'google';
    assured_date: string;
    assurance_sub_hash: string;
    attestation_date: string;
    nonce: string;
    timestamp: number;
    key_version: number;
    client_version: string;
  };
  canonical_utf8: string;
  signature_b64: string;
  public_key_spki_b64: string;
}

function fromBase64(b64: string): Uint8Array {
  const buf = Buffer.from(b64, 'base64');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function toClaim(v: FixtureVector['claim']): AgeClaimV2 {
  return {
    canonicalVersion: v.canonical_version,
    userId: v.user_id,
    validAge: v.valid_age,
    nsfwAuth: v.nsfw_auth,
    jurisdictionObligation: v.jurisdiction_obligation,
    obligationSources: v.obligation_sources,
    confidence: v.confidence,
    conflictFlag: v.conflict_flag,
    claimKind: v.claim_kind,
    assuranceProvider: v.assurance_provider,
    assuredDate: v.assured_date,
    assuranceSubHash: v.assurance_sub_hash,
    attestationDate: v.attestation_date,
    nonce: v.nonce,
    timestamp: v.timestamp,
    keyVersion: v.key_version,
    clientVersion: v.client_version,
  };
}

describe('ageClaimCanonicalV2', () => {
  it('matches the Go parity fixture bytes and verifies RSA-PSS saltLength=32 signatures via WebCrypto', async () => {
    const fixture = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8')) as {
      canonical_version: number;
      salt_length: number;
      vectors: FixtureVector[];
    };
    expect(fixture.canonical_version).toBe(2);
    expect(fixture.salt_length).toBe(32);

    for (const vec of fixture.vectors) {
      const canonical = buildAgeClaimCanonicalV2(toClaim(vec.claim));
      expect(canonical).toBe(vec.canonical_utf8);
      expect(canonical.endsWith('\n')).toBe(false);

      const spkiBytes = fromBase64(vec.public_key_spki_b64);
      const key = await crypto.subtle.importKey(
        'spki',
        spkiBytes as BufferSource,
        { name: 'RSA-PSS', hash: 'SHA-256' },
        false,
        ['verify']
      );
      const ok = await crypto.subtle.verify(
        { name: 'RSA-PSS', saltLength: 32 },
        key,
        fromBase64(vec.signature_b64) as BufferSource,
        new TextEncoder().encode(canonical)
      );
      expect(ok).toBe(true);
    }
  });

  it('sorts obligation_sources canonically and rejects duplicates/unknowns/inconsistent flags/bad dates', () => {
    const valid: AgeClaimV2 = {
      canonicalVersion: 2,
      userId: '11111111-1111-4111-8111-111111111111',
      validAge: true,
      nsfwAuth: true,
      jurisdictionObligation: 1,
      obligationSources: ['user_declared', 'client'],
      confidence: 'medium',
      conflictFlag: false,
      claimKind: 'assurance',
      assuranceProvider: 'google',
      assuredDate: '2026-12-28T12:00:00Z',
      assuranceSubHash: 'a'.repeat(64),
      attestationDate: '',
      nonce: 'b'.repeat(64),
      timestamp: 1750000000,
      keyVersion: 1,
      clientVersion: '0.7.0',
    };
    expect(buildAgeClaimCanonicalV2(valid)).toContain('obligation_sources=client,user_declared\n');

    expect(() => validateAgeClaimV2({ ...valid, validAge: false, nsfwAuth: true })).toThrow();
    expect(() => validateAgeClaimV2({ ...valid, obligationSources: ['sso', 'sso'] })).toThrow();
    expect(() => validateAgeClaimV2({ ...valid, assuredDate: '2026-02-30T00:00:00Z' })).toThrow();
    expect(() =>
      validateAgeClaimV2({ ...valid, attestationDate: '2026-12-28T12:00:00Z' })
    ).toThrow();
    expect(() => validateAgeClaimV2({ ...valid, clientVersion: '0.7.0\ninjected=true' })).toThrow();
  });
});

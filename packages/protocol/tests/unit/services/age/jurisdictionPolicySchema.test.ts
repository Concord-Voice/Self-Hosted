import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_AGE_JURISDICTION_POLICY,
  isValidPublicHttpsVerifierUrl,
  parseAgeJurisdictionPolicy,
  safeParseAgeJurisdictionPolicy,
} from '../../../../src/renderer/services/age/jurisdictionPolicySchema';

const FIXTURE_PATH = path.resolve(
  __dirname,
  '../../../../../../services/control-plane/internal/age/testdata/age-jurisdiction-policy-v1.json'
);

describe('jurisdictionPolicySchema', () => {
  it('matches the Go control-plane parity fixture identically', () => {
    const raw = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8'));
    const parsed = parseAgeJurisdictionPolicy(raw);
    expect(parsed).toEqual(DEFAULT_AGE_JURISDICTION_POLICY);
  });

  it('accepts a valid redirect policy with a public HTTPS verifier URL', () => {
    const parsed = parseAgeJurisdictionPolicy({
      ...DEFAULT_AGE_JURISDICTION_POLICY,
      level_2_policy: {
        action: 'redirect',
        verifier_url: 'https://verify.example.com/age?flow=level2',
      },
    });
    expect(parsed.level_2_policy).toEqual({
      action: 'redirect',
      verifier_url: 'https://verify.example.com/age?flow=level2',
    });
  });

  it('tolerates additive unknown fields for forward compatibility', () => {
    const parsed = parseAgeJurisdictionPolicy({
      ...DEFAULT_AGE_JURISDICTION_POLICY,
      future_field: 'ignored',
    });
    expect(parsed.policy_version).toBe(DEFAULT_AGE_JURISDICTION_POLICY.policy_version);
  });

  it('rejects forces_level_2: true and invalid schema versions', () => {
    expect(() =>
      parseAgeJurisdictionPolicy({
        ...DEFAULT_AGE_JURISDICTION_POLICY,
        vpn_policy: { ...DEFAULT_AGE_JURISDICTION_POLICY.vpn_policy, forces_level_2: true },
      })
    ).toThrow();

    expect(() =>
      parseAgeJurisdictionPolicy({
        ...DEFAULT_AGE_JURISDICTION_POLICY,
        obligation_schema_version: 'v2',
      })
    ).toThrow();
  });

  it('safeParseAgeJurisdictionPolicy falls back to default on malformed input', () => {
    expect(safeParseAgeJurisdictionPolicy(null)).toEqual(DEFAULT_AGE_JURISDICTION_POLICY);
    expect(safeParseAgeJurisdictionPolicy({ policy_version: '' })).toEqual(
      DEFAULT_AGE_JURISDICTION_POLICY
    );
  });

  it.each([
    ['https://verify.example.com/age', true],
    ['https://sub.verify.example.com/start?x=1', true],
    ['', false],
    [' https://verify.example.com/age ', false],
    ['http://verify.example.com/age', false],
    ['javascript:alert(1)', false],
    ['https://user:pass@verify.example.com/age', false], // pragma: allowlist secret; trufflehog:ignore -- synthetic URL, not a credential
    ['https://verify.example.com/age#frag', false],
    ['https://localhost/age', false],
    ['https://foo.localhost/age', false],
    ['https://verify.local/age', false],
    ['https://verify.internal/age', false],
    ['https://verifier/age', false],
    ['https://127.0.0.1/age', false],
    ['https://127.1/age', false],
    ['https://0177.0.0.1/age', false],
    ['https://0x7f.0.0.1/age', false],
    ['https://verify.example.com\\@evil.example/age', false],
    ['https://10.0.0.1/age', false],
    ['https://169.254.169.254/latest', false],
    ['https://[::1]/age', false],
  ])('isValidPublicHttpsVerifierUrl(%j) === %s', (url, expected) => {
    expect(isValidPublicHttpsVerifierUrl(url)).toBe(expected);
  });
});

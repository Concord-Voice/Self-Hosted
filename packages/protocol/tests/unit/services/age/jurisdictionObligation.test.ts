import { describe, expect, it } from 'vitest';
import {
  resolveJurisdictionObligation,
  type JurisdictionEstimateInput,
  type NegativeCertificationResponse,
} from '../../../../src/renderer/services/age/jurisdictionObligation';
import {
  DEFAULT_AGE_JURISDICTION_POLICY,
  type AgeJurisdictionPolicy,
  type ObligationConfidence,
  type ObligationLevel,
} from '../../../../src/renderer/services/age/jurisdictionPolicySchema';

const ALLOWED_KEYS = new Set([
  'obligationLevel',
  'confidence',
  'obligationSources',
  'conflictFlag',
  'vpnFlagged',
  'requiresNegativeCertification',
  'gateAction',
  'verifierUrl',
  'policyVersion',
]);

function assertNoLocationLeak(result: Record<string, unknown>) {
  for (const key of Object.keys(result)) {
    expect(ALLOWED_KEYS.has(key)).toBe(true);
  }
  const serialized = JSON.stringify(result);
  for (const forbidden of [
    'countryCode',
    'regionCode',
    'timezone',
    'US-TX',
    'US-UT',
    'US-LA',
    '"AU"',
    '"SG"',
    '"CA"',
    '"US"',
    '"TX"',
    '"NY"',
  ]) {
    expect(serialized).not.toContain(forbidden);
  }
}

interface TruthRow {
  label: string;
  input: JurisdictionEstimateInput;
  level: ObligationLevel;
  confidence: ObligationConfidence;
  conflict: boolean;
  requiresCert: boolean;
  gate: 'checkbox' | 'age_signal_required' | 'level_2_block' | 'level_2_redirect';
}

const TRUTH_TABLE: TruthRow[] = [
  // Known Level 0 (CA)
  {
    label: 'L0/noVPN/unanswered',
    input: { countryCode: 'CA', vpnDetected: false, negativeCertification: 'unanswered' },
    level: 0,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'L0/noVPN/certified',
    input: {
      countryCode: 'CA',
      vpnDetected: false,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'L0/noVPN/declined',
    input: { countryCode: 'CA', vpnDetected: false, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'L0/VPN/unanswered',
    input: { countryCode: 'CA', vpnDetected: true, negativeCertification: 'unanswered' },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'checkbox',
  },
  {
    label: 'L0/VPN/certified',
    input: {
      countryCode: 'CA',
      vpnDetected: true,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'L0/VPN/declined',
    input: { countryCode: 'CA', vpnDetected: true, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },

  // Known Level 1 (US-TX)
  {
    label: 'L1/noVPN/unanswered',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: false,
      negativeCertification: 'unanswered',
    },
    level: 1,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'age_signal_required',
  },
  {
    label: 'L1/noVPN/declined',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: false,
      negativeCertification: 'declined_or_resident',
    },
    level: 1,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'age_signal_required',
  },
  {
    label: 'L1/noVPN/certified(conflict)',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: false,
      negativeCertification: 'certified_non_resident',
    },
    level: 1,
    confidence: 'low',
    conflict: true,
    requiresCert: false,
    gate: 'age_signal_required',
  },
  {
    label: 'L1/VPN/unanswered',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: true,
      negativeCertification: 'unanswered',
    },
    level: 1,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'age_signal_required',
  },
  {
    label: 'L1/VPN/declined',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: true,
      negativeCertification: 'declined_or_resident',
    },
    level: 1,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'age_signal_required',
  },
  {
    label: 'L1/VPN/certified(conflict)',
    input: {
      countryCode: 'US',
      regionCode: 'TX',
      vpnDetected: true,
      negativeCertification: 'certified_non_resident',
    },
    level: 1,
    confidence: 'low',
    conflict: true,
    requiresCert: false,
    gate: 'age_signal_required',
  },

  // Known Level 2 (AU)
  {
    label: 'L2/noVPN/unanswered',
    input: { countryCode: 'AU', vpnDetected: false, negativeCertification: 'unanswered' },
    level: 2,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'L2/noVPN/declined',
    input: { countryCode: 'AU', vpnDetected: false, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'high',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'L2/noVPN/certified(conflict)',
    input: {
      countryCode: 'AU',
      vpnDetected: false,
      negativeCertification: 'certified_non_resident',
    },
    level: 2,
    confidence: 'low',
    conflict: true,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'L2/VPN/unanswered',
    input: { countryCode: 'AU', vpnDetected: true, negativeCertification: 'unanswered' },
    level: 2,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'level_2_block',
  },
  {
    label: 'L2/VPN/declined',
    input: { countryCode: 'AU', vpnDetected: true, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'L2/VPN/certified(conflict)',
    input: {
      countryCode: 'AU',
      vpnDetected: true,
      negativeCertification: 'certified_non_resident',
    },
    level: 2,
    confidence: 'low',
    conflict: true,
    requiresCert: false,
    gate: 'level_2_block',
  },

  // Subnational ambiguous (US without state)
  {
    label: 'US-ambig/noVPN/unanswered',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: false,
      negativeCertification: 'unanswered',
    },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'checkbox',
  },
  {
    label: 'US-ambig/noVPN/certified',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: false,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'US-ambig/noVPN/declined',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: false,
      negativeCertification: 'declined_or_resident',
    },
    level: 1,
    confidence: 'medium',
    conflict: false,
    requiresCert: false,
    gate: 'age_signal_required',
  },
  {
    label: 'US-ambig/VPN/unanswered',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: true,
      negativeCertification: 'unanswered',
    },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'checkbox',
  },
  {
    label: 'US-ambig/VPN/certified',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: true,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'US-ambig/VPN/declined',
    input: {
      countryCode: 'US',
      regionCode: null,
      vpnDetected: true,
      negativeCertification: 'declined_or_resident',
    },
    level: 2,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },

  // Unknown jurisdiction
  {
    label: 'unknown/noVPN/unanswered',
    input: { countryCode: null, vpnDetected: false, negativeCertification: 'unanswered' },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'checkbox',
  },
  {
    label: 'unknown/noVPN/certified',
    input: {
      countryCode: null,
      vpnDetected: false,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'unknown/noVPN/declined',
    input: { countryCode: null, vpnDetected: false, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
  {
    label: 'unknown/VPN/unanswered',
    input: { countryCode: null, vpnDetected: true, negativeCertification: 'unanswered' },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: true,
    gate: 'checkbox',
  },
  {
    label: 'unknown/VPN/certified',
    input: {
      countryCode: null,
      vpnDetected: true,
      negativeCertification: 'certified_non_resident',
    },
    level: 0,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'checkbox',
  },
  {
    label: 'unknown/VPN/declined',
    input: { countryCode: null, vpnDetected: true, negativeCertification: 'declined_or_resident' },
    level: 2,
    confidence: 'low',
    conflict: false,
    requiresCert: false,
    gate: 'level_2_block',
  },
];

describe('resolveJurisdictionObligation', () => {
  it.each(TRUTH_TABLE)('truth table: $label', (row) => {
    const result = resolveJurisdictionObligation(row.input);
    expect(result.obligationLevel).toBe(row.level);
    expect(result.confidence).toBe(row.confidence);
    expect(result.conflictFlag).toBe(row.conflict);
    expect(result.vpnFlagged).toBe(row.input.vpnDetected);
    expect(result.requiresNegativeCertification).toBe(row.requiresCert);
    expect(result.gateAction).toBe(row.gate);
    expect(result.policyVersion).toBe(DEFAULT_AGE_JURISDICTION_POLICY.policy_version);
    expect(result.verifierUrl).toBeUndefined();
    if (row.conflict) {
      expect(result.obligationSources).toContain('conflict_declared_non_resident');
    }
    assertNoLocationLeak(result as unknown as Record<string, unknown>);
  });

  it('normalizes case, whitespace, composite region codes, and ignores contradictory prefixes', () => {
    const tx = resolveJurisdictionObligation({
      countryCode: ' us ',
      regionCode: ' tx ',
      source: 'app_store_signal',
      vpnDetected: false,
      negativeCertification: 'unanswered',
    });
    expect(tx.obligationLevel).toBe(1);
    expect(tx.obligationSources).toEqual(['app_store_signal']);

    const compositeOnly = resolveJurisdictionObligation({
      regionCode: 'us-ut',
      vpnDetected: false,
      negativeCertification: 'unanswered',
    });
    expect(compositeOnly.obligationLevel).toBe(1);

    const contradictory = resolveJurisdictionObligation({
      countryCode: 'CA',
      regionCode: 'US-TX',
      vpnDetected: false,
      negativeCertification: 'unanswered',
    });
    expect(contradictory.obligationLevel).toBe(0);
    expect(contradictory.gateAction).toBe('checkbox');
  });

  it('emits level_2_redirect only when verifier URL is valid public HTTPS, otherwise fails closed', () => {
    const redirectPolicy: AgeJurisdictionPolicy = {
      ...DEFAULT_AGE_JURISDICTION_POLICY,
      level_2_policy: {
        action: 'redirect',
        verifier_url: 'https://verify.example.com/age',
      },
    };
    const redirected = resolveJurisdictionObligation(
      { countryCode: 'SG', vpnDetected: false, negativeCertification: 'unanswered' },
      redirectPolicy
    );
    expect(redirected.gateAction).toBe('level_2_redirect');
    expect(redirected.verifierUrl).toBe('https://verify.example.com/age');

    // Bypass Zod to prove resolver itself fails closed.
    const unsafePolicy = {
      ...DEFAULT_AGE_JURISDICTION_POLICY,
      level_2_policy: { action: 'redirect', verifier_url: 'http://evil.example.com' },
    } as unknown as AgeJurisdictionPolicy;
    const blocked = resolveJurisdictionObligation(
      { countryCode: 'AU', vpnDetected: false, negativeCertification: 'unanswered' },
      unsafePolicy
    );
    expect(blocked.gateAction).toBe('level_2_block');
    expect(blocked.verifierUrl).toBeUndefined();
  });

  it('preserves epic #44 source enums for negative certification and conflicts', () => {
    const cert: NegativeCertificationResponse = 'certified_non_resident';
    const result = resolveJurisdictionObligation({
      countryCode: 'US',
      regionCode: 'LA',
      source: 'sso',
      vpnDetected: true,
      negativeCertification: cert,
    });
    expect(result.obligationSources).toEqual([
      'sso',
      'user_declared',
      'conflict_declared_non_resident',
    ]);
  });
});

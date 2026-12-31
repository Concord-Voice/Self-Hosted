import {
  DEFAULT_AGE_JURISDICTION_POLICY,
  isValidPublicHttpsVerifierUrl,
  type AgeJurisdictionPolicy,
  type ObligationConfidence,
  type ObligationLevel,
} from './jurisdictionPolicySchema';

export type NegativeCertificationResponse =
  'certified_non_resident' | 'declined_or_resident' | 'unanswered';

export type EstimateSource = 'client' | 'ip_geo' | 'sso' | 'payment' | 'app_store_signal';

/** Exact obligation_sources enum defined by epic #44. */
export type ObligationSource =
  | 'ip_geo'
  | 'user_declared'
  | 'sso'
  | 'payment'
  | 'client'
  | 'app_store_signal'
  | 'conflict_declared_non_resident';

export type JurisdictionGateAction =
  'checkbox' | 'age_signal_required' | 'level_2_redirect' | 'level_2_block';

export interface JurisdictionEstimateInput {
  readonly countryCode?: string | null;
  readonly regionCode?: string | null;
  readonly source?: EstimateSource;
  readonly vpnDetected: boolean;
  readonly negativeCertification: NegativeCertificationResponse;
}

export interface ResolvedJurisdictionObligation {
  readonly obligationLevel: ObligationLevel;
  readonly confidence: ObligationConfidence;
  readonly obligationSources: readonly ObligationSource[];
  readonly conflictFlag: boolean;
  readonly vpnFlagged: boolean;
  readonly requiresNegativeCertification: boolean;
  readonly gateAction: JurisdictionGateAction;
  readonly verifierUrl?: string;
  readonly policyVersion: string;
}

const COUNTRY_CODE_RE = /^[A-Z]{2}$/;
const COMPOSITE_REGION_RE = /^([A-Z]{2})-([A-Z0-9]{1,3})$/;
const BARE_REGION_RE = /^[A-Z0-9]{1,3}$/;

interface NormalizedEstimate {
  readonly countryCode: string | null;
  readonly subdivisionCode: string | null;
}

function normalizeEstimate(
  rawCountry?: string | null,
  rawRegion?: string | null
): NormalizedEstimate {
  const countryCandidate = rawCountry?.trim().toUpperCase() ?? '';
  let countryCode = COUNTRY_CODE_RE.test(countryCandidate) ? countryCandidate : null;

  const regionCandidate = rawRegion?.trim().toUpperCase() ?? '';
  let subdivisionCode: string | null = null;

  const composite = COMPOSITE_REGION_RE.exec(regionCandidate);
  if (composite) {
    const prefix = composite[1];
    if (countryCode === null) {
      countryCode = prefix;
      subdivisionCode = regionCandidate;
    } else if (countryCode === prefix) {
      subdivisionCode = regionCandidate;
    }
  } else if (BARE_REGION_RE.test(regionCandidate) && countryCode !== null) {
    subdivisionCode = `${countryCode}-${regionCandidate}`;
  }

  return { countryCode, subdivisionCode };
}

function maxLevel(levels: readonly ObligationLevel[]): ObligationLevel {
  let highest: ObligationLevel = 0;
  for (const level of levels) {
    if (level > highest) highest = level;
  }
  return highest;
}

function resolveGate(
  obligationLevel: ObligationLevel,
  policy: AgeJurisdictionPolicy
): { readonly gateAction: JurisdictionGateAction; readonly verifierUrl?: string } {
  if (obligationLevel === 0) {
    return { gateAction: 'checkbox' };
  }
  if (obligationLevel === 1) {
    return { gateAction: 'age_signal_required' };
  }
  const level2 = policy.level_2_policy;
  if (
    level2.action === 'redirect' &&
    typeof level2.verifier_url === 'string' &&
    isValidPublicHttpsVerifierUrl(level2.verifier_url)
  ) {
    return { gateAction: 'level_2_redirect', verifierUrl: level2.verifier_url };
  }
  return { gateAction: 'level_2_block' };
}

function collectSources(
  input: JurisdictionEstimateInput,
  estimateKnown: boolean,
  conflictFlag: boolean
): readonly ObligationSource[] {
  const sources: ObligationSource[] = [];
  const add = (source: ObligationSource) => {
    if (!sources.includes(source)) sources.push(source);
  };

  if (estimateKnown || input.vpnDetected) {
    add(input.source ?? 'client');
  }
  if (input.negativeCertification !== 'unanswered') {
    add('user_declared');
  }
  if (conflictFlag) {
    add('conflict_declared_non_resident');
  }
  return sources;
}

function resolveConfidence(
  conflictFlag: boolean,
  inferredLevel: ObligationLevel,
  subdivisionAmbiguous: boolean,
  countryKnown: boolean,
  vpnDetected: boolean,
  negativeCertification: NegativeCertificationResponse,
  confidenceCap: ObligationConfidence
): ObligationConfidence {
  let confidence: ObligationConfidence;
  if (conflictFlag || !countryKnown) {
    confidence = 'low';
  } else if (subdivisionAmbiguous) {
    confidence = !vpnDetected && negativeCertification !== 'unanswered' ? 'medium' : 'low';
  } else if (negativeCertification === 'declined_or_resident' && inferredLevel === 0) {
    confidence = vpnDetected ? 'medium' : 'low';
  } else if (vpnDetected) {
    confidence = negativeCertification === 'unanswered' ? 'low' : 'medium';
  } else {
    confidence = 'high';
  }

  const rank: Record<ObligationConfidence, number> = { low: 0, medium: 1, high: 2 };
  if (vpnDetected && rank[confidence] > rank[confidenceCap]) {
    return confidenceCap;
  }
  return confidence;
}

/**
 * Pure, zero-I/O client-side obligation resolver.
 * Consumes ephemeral jurisdiction signals and returns only the obligation level,
 * confidence, source tags, conflict/VPN flags, and gate action — never raw
 * country, region, IP, or timezone values.
 */
export function resolveJurisdictionObligation(
  input: JurisdictionEstimateInput,
  policy: AgeJurisdictionPolicy = DEFAULT_AGE_JURISDICTION_POLICY
): ResolvedJurisdictionObligation {
  const { countryCode, subdivisionCode } = normalizeEstimate(input.countryCode, input.regionCode);
  const countryKnown = countryCode !== null;
  const subdivisionKnown = subdivisionCode !== null;

  const matchedLevels = policy.jurisdictions
    .filter((j) => j.code === countryCode || j.code === subdivisionCode)
    .map((j) => j.level);
  const inferredLevel = maxLevel(matchedLevels);

  const countrySubLevels = countryKnown
    ? policy.jurisdictions.filter((j) => j.code.startsWith(`${countryCode}-`)).map((j) => j.level)
    : [];
  const subdivisionAmbiguous =
    countryKnown && !subdivisionKnown && inferredLevel === 0 && countrySubLevels.length > 0;

  const maxPolicyLevel = maxLevel(policy.jurisdictions.map((j) => j.level));
  const maxCountrySubLevel = maxLevel(countrySubLevels);

  const conflictFlag =
    inferredLevel >= 1 && input.negativeCertification === 'certified_non_resident';

  let obligationLevel: ObligationLevel = inferredLevel;
  if (input.negativeCertification === 'declined_or_resident' && inferredLevel === 0) {
    obligationLevel =
      subdivisionAmbiguous && !input.vpnDetected ? maxCountrySubLevel : maxPolicyLevel;
  }

  const requiresNegativeCertification =
    input.negativeCertification === 'unanswered' &&
    ((input.vpnDetected && policy.vpn_policy.requires_negative_certification) ||
      !countryKnown ||
      subdivisionAmbiguous);

  const confidence = resolveConfidence(
    conflictFlag,
    inferredLevel,
    subdivisionAmbiguous,
    countryKnown,
    input.vpnDetected,
    input.negativeCertification,
    policy.vpn_policy.confidence_cap
  );

  const gate = resolveGate(obligationLevel, policy);
  const obligationSources = collectSources(input, countryKnown || subdivisionKnown, conflictFlag);

  const base: ResolvedJurisdictionObligation = {
    obligationLevel,
    confidence,
    obligationSources,
    conflictFlag,
    vpnFlagged: input.vpnDetected,
    requiresNegativeCertification,
    gateAction: gate.gateAction,
    policyVersion: policy.policy_version,
  };

  if (gate.verifierUrl !== undefined) {
    return { ...base, verifierUrl: gate.verifierUrl };
  }
  return base;
}

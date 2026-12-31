import { z } from 'zod';

const PRINTABLE_ASCII_NO_SPACE = /^[\x21-\x7e]+$/;
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const NUMERIC_HOST_LITERAL = /^(?:0x[0-9a-f]+|\d+)$/i;

/**
 * Validates an optional external Level-2 age verifier URL.
 * Mirrors services/control-plane/pkg/config/age_policy.go: printable ASCII only,
 * HTTPS scheme, no userinfo, no fragment, and a public FQDN (rejecting localhost,
 * .localhost, .local, .internal, single-label hosts, and IP/numeric literals).
 */
export function isValidPublicHttpsVerifierUrl(raw: string): boolean {
  if (
    raw.length === 0 ||
    raw !== raw.trim() ||
    !PRINTABLE_ASCII_NO_SPACE.test(raw) ||
    raw.includes('\\')
  ) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  if (parsed.hash !== '') {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  if (!host.includes('.') || host.startsWith('.') || host.endsWith('.')) {
    return false;
  }
  if (host.startsWith('[') || IPV4_LITERAL.test(host) || NUMERIC_HOST_LITERAL.test(host)) {
    return false;
  }
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return false;
  }
  return true;
}

export const ObligationLevelSchema = z.union([z.literal(0), z.literal(1), z.literal(2)]);
export type ObligationLevel = z.infer<typeof ObligationLevelSchema>;

export const ObligationConfidenceSchema = z.enum(['high', 'medium', 'low']);
export type ObligationConfidence = z.infer<typeof ObligationConfidenceSchema>;

export const AgeJurisdictionEntrySchema = z.object({
  code: z.string().regex(/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/),
  label: z.string().min(1),
  level: ObligationLevelSchema,
  effective_date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});
export type AgeJurisdictionEntry = z.infer<typeof AgeJurisdictionEntrySchema>;

export const AgeVpnPolicySchema = z.object({
  requires_negative_certification: z.boolean(),
  forces_level_2: z.literal(false),
  confidence_cap: ObligationConfidenceSchema,
});
export type AgeVpnPolicy = z.infer<typeof AgeVpnPolicySchema>;

export const AgeLevel2PolicySchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('block'),
  }),
  z.object({
    action: z.literal('redirect'),
    verifier_url: z.string().refine(isValidPublicHttpsVerifierUrl, {
      message: 'verifier_url must be a valid public HTTPS URL',
    }),
  }),
]);
export type AgeLevel2Policy = z.infer<typeof AgeLevel2PolicySchema>;

export const AgeJurisdictionPolicySchema = z.object({
  policy_version: z.string().min(1),
  obligation_schema_version: z.literal('v1'),
  jurisdictions: z.array(AgeJurisdictionEntrySchema),
  vpn_policy: AgeVpnPolicySchema,
  level_2_policy: AgeLevel2PolicySchema,
});
export type AgeJurisdictionPolicy = z.infer<typeof AgeJurisdictionPolicySchema>;

export const DEFAULT_AGE_JURISDICTION_POLICY: AgeJurisdictionPolicy = {
  policy_version: '2026-12-28.1',
  obligation_schema_version: 'v1',
  jurisdictions: [
    { code: 'AU', label: 'Australia', level: 2, effective_date: '2025-12-10' },
    { code: 'SG', label: 'Singapore', level: 2, effective_date: '2026-03-31' },
    { code: 'US-LA', label: 'Louisiana, United States', level: 1, effective_date: '2026-07-01' },
    { code: 'US-TX', label: 'Texas, United States', level: 1, effective_date: '2026-01-01' },
    { code: 'US-UT', label: 'Utah, United States', level: 1, effective_date: '2026-05-06' },
  ],
  vpn_policy: {
    requires_negative_certification: true,
    forces_level_2: false,
    confidence_cap: 'medium',
  },
  level_2_policy: {
    action: 'block',
  },
};

export function parseAgeJurisdictionPolicy(raw: unknown): AgeJurisdictionPolicy {
  return AgeJurisdictionPolicySchema.parse(raw);
}

export function safeParseAgeJurisdictionPolicy(raw: unknown): AgeJurisdictionPolicy {
  const result = AgeJurisdictionPolicySchema.safeParse(raw);
  return result.success ? result.data : DEFAULT_AGE_JURISDICTION_POLICY;
}

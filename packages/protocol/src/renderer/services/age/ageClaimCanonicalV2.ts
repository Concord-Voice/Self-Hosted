import { z } from 'zod';
import { ObligationLevelSchema, type ObligationLevel } from './jurisdictionPolicySchema';

export const AGE_CLAIM_CANONICAL_V2_VERSION = 2 as const;
export const AGE_ASSURANCE_SUB_HASH_DOMAIN = 'concord-age-assurance-sub/v1';

export const ALLOWED_OBLIGATION_SOURCES = [
  'app_store_signal',
  'client',
  'conflict_declared_non_resident',
  'ip_geo',
  'payment',
  'sso',
  'user_declared',
] as const;

export type AgeClaimObligationSource = (typeof ALLOWED_OBLIGATION_SOURCES)[number];
export type AgeClaimKind = 'attestation' | 'assurance';
export type AgeAssuranceProvider = 'apple' | 'google';
export type AgeClaimConfidence = 'low' | 'medium' | 'high';

const UUID_LOWER_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const CLIENT_VERSION_RE = /^[0-9A-Za-z.+-]{1,32}$/;
const UTC_TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

function isValidCalendarUTCTimestamp(raw: string): boolean {
  const m = UTC_TS_RE.exec(raw);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day &&
    date.getUTCHours() === hour &&
    date.getUTCMinutes() === minute &&
    date.getUTCSeconds() === second
  );
}

function validateAssuranceClaimFields(
  c: {
    assuranceProvider: '' | AgeAssuranceProvider;
    assuredDate: string;
    assuranceSubHash: string;
    attestationDate: string;
  },
  ctx: z.RefinementCtx
): void {
  if (c.assuranceProvider !== 'apple' && c.assuranceProvider !== 'google') {
    ctx.addIssue({ code: 'custom', message: 'invalid assuranceProvider' });
  }
  if (!isValidCalendarUTCTimestamp(c.assuredDate)) {
    ctx.addIssue({ code: 'custom', message: 'invalid assuredDate' });
  }
  if (!HEX64_RE.test(c.assuranceSubHash)) {
    ctx.addIssue({ code: 'custom', message: 'invalid assuranceSubHash' });
  }
  if (c.attestationDate !== '') {
    ctx.addIssue({ code: 'custom', message: 'attestationDate must be empty for assurance' });
  }
}

function validateAttestationClaimFields(
  c: {
    assuranceProvider: '' | AgeAssuranceProvider;
    assuredDate: string;
    assuranceSubHash: string;
    attestationDate: string;
  },
  ctx: z.RefinementCtx
): void {
  if (!isValidCalendarUTCTimestamp(c.attestationDate)) {
    ctx.addIssue({ code: 'custom', message: 'invalid attestationDate' });
  }
  if (c.assuranceProvider !== '' || c.assuredDate !== '' || c.assuranceSubHash !== '') {
    ctx.addIssue({
      code: 'custom',
      message: 'assurance fields must be empty for attestation',
    });
  }
}

function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

const ObligationSourceSchema = z.enum(ALLOWED_OBLIGATION_SOURCES);

export const AgeClaimV2Schema = z
  .object({
    canonicalVersion: z.literal(AGE_CLAIM_CANONICAL_V2_VERSION),
    userId: z.string().regex(UUID_LOWER_RE),
    validAge: z.boolean(),
    nsfwAuth: z.boolean(),
    jurisdictionObligation: ObligationLevelSchema,
    obligationSources: z.array(ObligationSourceSchema).max(ALLOWED_OBLIGATION_SOURCES.length),
    confidence: z.enum(['low', 'medium', 'high']),
    conflictFlag: z.boolean(),
    claimKind: z.enum(['attestation', 'assurance']),
    assuranceProvider: z.union([z.literal(''), z.literal('apple'), z.literal('google')]),
    assuredDate: z.string(),
    assuranceSubHash: z.string(),
    attestationDate: z.string(),
    nonce: z.string().regex(HEX64_RE),
    timestamp: z.number().int().positive(),
    keyVersion: z.number().int().positive(),
    clientVersion: z.string().regex(CLIENT_VERSION_RE),
  })
  .superRefine((c, ctx) => {
    if (!c.validAge && c.nsfwAuth) {
      ctx.addIssue({
        code: 'custom',
        message: 'nsfwAuth cannot be true when validAge is false',
      });
    }
    if (new Set(c.obligationSources).size !== c.obligationSources.length) {
      ctx.addIssue({
        code: 'custom',
        message: 'obligationSources must not contain duplicates',
      });
    }
    if (c.claimKind === 'assurance') {
      validateAssuranceClaimFields(c, ctx);
    } else {
      validateAttestationClaimFields(c, ctx);
    }
  });

export interface AgeClaimV2 {
  readonly canonicalVersion: typeof AGE_CLAIM_CANONICAL_V2_VERSION;
  readonly userId: string;
  readonly validAge: boolean;
  readonly nsfwAuth: boolean;
  readonly jurisdictionObligation: ObligationLevel;
  readonly obligationSources: readonly AgeClaimObligationSource[];
  readonly confidence: AgeClaimConfidence;
  readonly conflictFlag: boolean;
  readonly claimKind: AgeClaimKind;
  readonly assuranceProvider: '' | AgeAssuranceProvider;
  readonly assuredDate: string;
  readonly assuranceSubHash: string;
  readonly attestationDate: string;
  readonly nonce: string;
  readonly timestamp: number;
  readonly keyVersion: number;
  readonly clientVersion: string;
}

export function validateAgeClaimV2(claim: AgeClaimV2): AgeClaimV2 {
  return AgeClaimV2Schema.parse(claim) as AgeClaimV2;
}

/**
 * Produces the exact ASCII-only, '\n'-joined, no-trailing-newline age-claim/v2
 * canonical signing string matching services/control-plane/internal/age/canonical.go.
 */
export function buildAgeClaimCanonicalV2(claim: AgeClaimV2): string {
  const validated = validateAgeClaimV2(claim);
  const sortedSources = [...validated.obligationSources].sort(compareAscii);
  return [
    'age-claim/v2',
    `canonical_version=${validated.canonicalVersion}`,
    `user_id=${validated.userId}`,
    `valid_age=${validated.validAge}`,
    `nsfw_auth=${validated.nsfwAuth}`,
    `jurisdiction_obligation=${validated.jurisdictionObligation}`,
    `obligation_sources=${sortedSources.join(',')}`,
    `confidence=${validated.confidence}`,
    `conflict_flag=${validated.conflictFlag}`,
    `claim_kind=${validated.claimKind}`,
    `assurance_provider=${validated.assuranceProvider}`,
    `assured_date=${validated.assuredDate}`,
    `assurance_sub_hash=${validated.assuranceSubHash}`,
    `attestation_date=${validated.attestationDate}`,
    `nonce=${validated.nonce}`,
    `timestamp=${validated.timestamp}`,
    `key_version=${validated.keyVersion}`,
    `client_version=${validated.clientVersion}`,
  ].join('\n');
}

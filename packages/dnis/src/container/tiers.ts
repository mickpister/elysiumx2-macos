import type { LinuxFlavor } from "../bridge/repo-cascade.js";

export type TierSizeMb = 150 | 250 | 500;
export type WebStack = "none" | "nginx" | "apache";
export type MailStack = "none" | "light-mail" | "full-mail";

export interface TierBudget {
  tierCode: "S" | "M" | "L";
  decimalMb: TierSizeMb;
  binaryMiB: number;
  osCeilingMiB: number;
  updateHeadroomMiB: number;
  rotatedLogsMiB: number;
  mailSpoolMiB: number;
  userContentMiB: number;
  ramLimitMiB: number;
  swapZramMiB: number;
  inodeQuota: number;
  mirrorCachePolicy: "index-only" | "index-plus-recent" | "full-recent-pool";
}

export const TIER_BUDGETS: Record<TierSizeMb, TierBudget> = {
  150: {
    tierCode: "S",
    decimalMb: 150,
    binaryMiB: 143,
    osCeilingMiB: 60,
    updateHeadroomMiB: 15,
    rotatedLogsMiB: 8,
    mailSpoolMiB: 5,
    userContentMiB: 55,
    ramLimitMiB: 128,
    swapZramMiB: 0,
    inodeQuota: 20_000,
    mirrorCachePolicy: "index-only"
  },
  250: {
    tierCode: "M",
    decimalMb: 250,
    binaryMiB: 238,
    osCeilingMiB: 125,
    updateHeadroomMiB: 25,
    rotatedLogsMiB: 14,
    mailSpoolMiB: 16,
    userContentMiB: 58,
    ramLimitMiB: 256,
    swapZramMiB: 0,
    inodeQuota: 40_000,
    mirrorCachePolicy: "index-plus-recent"
  },
  500: {
    tierCode: "L",
    decimalMb: 500,
    binaryMiB: 477,
    osCeilingMiB: 220,
    updateHeadroomMiB: 45,
    rotatedLogsMiB: 24,
    mailSpoolMiB: 38,
    userContentMiB: 150,
    ramLimitMiB: 512,
    swapZramMiB: 128,
    inodeQuota: 100_000,
    mirrorCachePolicy: "full-recent-pool"
  }
};

const BASE_FLAVOR_MIB: Record<LinuxFlavor, number> = {
  alpine: 8,
  "void-musl": 35,
  "debian-slim": 78,
  "ubuntu-minimal": 78,
  "devuan-slim": 76
};

const WEB_STACK_MIB: Record<WebStack, number> = {
  none: 0,
  nginx: 18,
  apache: 42
};

const MAIL_STACK_MIB: Record<MailStack, number> = {
  none: 0,
  "light-mail": 18,
  "full-mail": 48
};

export interface TierValidationResult {
  valid: boolean;
  tier: TierBudget;
  estimatedOsMiB: number;
  warnings: string[];
  reason: string;
}

export function validateTierSelection(params: {
  tierMb: TierSizeMb;
  flavor: LinuxFlavor;
  webStack: WebStack;
  mailStack: MailStack;
}): TierValidationResult {
  const tier = TIER_BUDGETS[params.tierMb];
  const estimatedOsMiB =
    BASE_FLAVOR_MIB[params.flavor] +
    WEB_STACK_MIB[params.webStack] +
    MAIL_STACK_MIB[params.mailStack];

  const warnings: string[] = [];

  if (estimatedOsMiB > tier.osCeilingMiB) {
    return {
      valid: false,
      tier,
      estimatedOsMiB,
      warnings,
      reason: `${params.flavor} + ${params.webStack} + ${params.mailStack} (~${estimatedOsMiB} MiB) exceeds Tier ${tier.tierCode} (${tier.decimalMb} MB) OS ceiling of ${tier.osCeilingMiB} MiB`
    };
  }

  if (params.mailStack === "full-mail" && params.tierMb < 500) {
    return {
      valid: false,
      tier,
      estimatedOsMiB,
      warnings,
      reason: "Full mail stack requires Tier L (500 MB) for spool and index headroom"
    };
  }

  if (estimatedOsMiB > tier.osCeilingMiB * 0.85) {
    warnings.push(
      `Tight fit: estimated OS footprint (${estimatedOsMiB} MiB) uses >85% of Tier ${tier.tierCode} OS ceiling (${tier.osCeilingMiB} MiB)`
    );
  }

  return {
    valid: true,
    tier,
    estimatedOsMiB,
    warnings,
    reason: `Compatible with Tier ${tier.tierCode} (${tier.decimalMb} MB)`
  };
}

export interface ProgramProfileLimits {
  maxRPS: number; // 0 = unlimited; default 10000 matching db.ProgramProfileMaxRPS
  maxConcurrent: number; // 0 = unlimited; default 512 matching db.ProgramProfileMaxConcurrent
}

export const DEFAULT_PROGRAM_PROFILE_LIMITS: ProgramProfileLimits = {
  maxRPS: 10000,
  maxConcurrent: 512,
};

export interface ProgramProfileLimitsValidation {
  ok: boolean;
  rps: number;
  maxConcurrent: number;
  error?: string;
  rpsError?: string;
  maxConcurrentError?: string;
}

function parseOptionalNonNegativeNumber(raw: number | string | null | undefined): { valid: boolean; value: number } {
  if (raw === undefined || raw === null) return { valid: true, value: 0 };
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return { valid: true, value: 0 };
    const n = Number(trimmed);
    return Number.isFinite(n) ? { valid: true, value: n } : { valid: false, value: 0 };
  }
  return typeof raw === "number" && Number.isFinite(raw) ? { valid: true, value: raw } : { valid: false, value: 0 };
}

export function validateProgramProfileLimits(
  input: { rps?: number | string | null; maxConcurrent?: number | string | null },
  limits: Partial<ProgramProfileLimits> = DEFAULT_PROGRAM_PROFILE_LIMITS,
): ProgramProfileLimitsValidation {
  const maxRPS =
    typeof limits.maxRPS === "number" && Number.isFinite(limits.maxRPS) && limits.maxRPS >= 0
      ? limits.maxRPS
      : DEFAULT_PROGRAM_PROFILE_LIMITS.maxRPS;
  const maxConcurrentLimit =
    typeof limits.maxConcurrent === "number" && Number.isFinite(limits.maxConcurrent) && limits.maxConcurrent >= 0
      ? limits.maxConcurrent
      : DEFAULT_PROGRAM_PROFILE_LIMITS.maxConcurrent;

  const parsedRPS = parseOptionalNonNegativeNumber(input.rps);
  const parsedConc = parseOptionalNonNegativeNumber(input.maxConcurrent);

  let rpsError: string | undefined;
  if (!parsedRPS.valid || parsedRPS.value < 0 || (maxRPS > 0 && parsedRPS.value > maxRPS)) {
    rpsError =
      maxRPS > 0 ? `Program RPS 须在 0–${maxRPS} 之间（0 表示不限）` : "Program RPS 须为不小于 0 的数字（0 表示不限）";
  }

  let maxConcurrentError: string | undefined;
  if (
    !parsedConc.valid ||
    !Number.isInteger(parsedConc.value) ||
    parsedConc.value < 0 ||
    (maxConcurrentLimit > 0 && parsedConc.value > maxConcurrentLimit)
  ) {
    maxConcurrentError =
      maxConcurrentLimit > 0
        ? `并发上限须在 0–${maxConcurrentLimit} 之间（0 表示不限）`
        : "并发上限须为不小于 0 的整数（0 表示不限）";
  }

  const error = rpsError ?? maxConcurrentError;
  return {
    ok: !error,
    rps: parsedRPS.value,
    maxConcurrent: parsedConc.value,
    ...(error ? { error } : {}),
    ...(rpsError ? { rpsError } : {}),
    ...(maxConcurrentError ? { maxConcurrentError } : {}),
  };
}

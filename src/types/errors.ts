export type SwarmErrorCode =
  | 'INVALID_INPUT'
  | 'UNAUTHORIZED'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'LEASE_CONFLICT'
  | 'LEASE_EXPIRED'
  | 'STALE_BASE'
  | 'PRECHECK_FAILED'
  | 'VERIFICATION_FAILED'
  | 'RATE_LIMITED'
  | 'DEADLINE_PASSED';

export interface SwarmErrorEnvelope {
  error: {
    code: SwarmErrorCode;
    message: string;
    retryable: boolean;
    details: Record<string, unknown>;
  };
}

export class SwarmError extends Error {
  constructor(
    public readonly code: SwarmErrorCode,
    message: string,
    public readonly retryable = false,
    public readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'SwarmError';
  }

  toEnvelope(): SwarmErrorEnvelope {
    return {
      error: {
        code: this.code,
        message: this.message,
        retryable: this.retryable,
        details: this.details,
      },
    };
  }
}

export type CheckSeverity = 'high' | 'medium' | 'low' | 'info';

export interface CheckFinding {
  check: string;
  severity: CheckSeverity;
  title: string;
  detail: string;
  recommendation: string;
}

export interface CheckResult<T = Record<string, unknown>> {
  ok: boolean;
  findings: CheckFinding[];
  metadata: T;
}

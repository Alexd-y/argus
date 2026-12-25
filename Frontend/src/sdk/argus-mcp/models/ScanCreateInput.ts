/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
import type { QuickMcpOptions } from './QuickMcpOptions';
import type { ScanProfile } from './ScanProfile';
import type { ScanScopeInput } from './ScanScopeInput';
/**
 * ``scan.create(target, scope, profile, execution_mode)`` arguments.
 */
export type ScanCreateInput = {
  /**
   * Immutable execution profile: production | lab_unrestricted | quick. Distinct from profile (scan depth). Omit for production.
   */
  execution_mode?: (string | null);
  /**
   * Operator-provided justification; required for HIGH-risk profiles.
   */
  justification?: (string | null);
  profile?: ScanProfile;
  quick?: (QuickMcpOptions | null);
  /**
   * Existing scan options payload (execution_mode, lab_lease). Must not contain argv/command strings.
   */
  scan_options?: (Record<string, any> | null);
  scope?: ScanScopeInput;
  /**
   * URL or domain to scan (must already be in the tenant's allow-list).
   */
  target: string;
};


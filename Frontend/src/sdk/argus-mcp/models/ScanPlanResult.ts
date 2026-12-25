/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
/**
 * Result of ``scan.plan`` — typed plan, never argv/command.
 */
export type ScanPlanResult = {
  assumptions?: Array<any>;
  budget?: Record<string, any>;
  coverage_intent?: Array<any>;
  deadline_at: string;
  mode?: string;
  plan_version: number;
  profile: string;
  scan_id: string;
  stages?: Array<any>;
  tasks?: Array<any>;
};


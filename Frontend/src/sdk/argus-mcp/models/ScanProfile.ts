/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
/**
 * Public-facing scan **depth** names exposed to MCP clients.
 *
 * Maps 1-to-1 to ``Settings.scan_mode`` (``quick`` / ``standard`` / ``deep``).
 * This is **not** ``execution_mode``: ``ScanProfile.QUICK`` is Strix-style
 * depth, while Quick execution mode is the separate ``execution_mode`` field.
 */
export type ScanProfile = 'quick' | 'standard' | 'deep';

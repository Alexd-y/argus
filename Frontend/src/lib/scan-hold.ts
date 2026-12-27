/**
 * TEMPORARY: while true, the scan page only shows "scan in progress" and never the report, even
 * after the scan has finished. Progress, report, and Stripe unlock logic are untouched — flip this
 * to false to restore the normal behavior.
 */
export const HOLD_SCAN_RESULTS = false;

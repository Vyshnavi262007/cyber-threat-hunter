# Patch notes — dataset throttling and navigation polish

## Changes in this update
1. Increased default DRF anonymous request budget from 30/min to 120/min and authenticated budget from 600/min to 1200/min. Existing `.env` overrides (`THROTTLE_ANON`, `THROTTLE_USER`) still take precedence.
2. Slowed Dataset Analysis status polling from every 1.5 seconds to every 5 seconds while a job is active. This reduces unnecessary API traffic and makes the normal polling cadence fit the default throttle budget.
3. Added explicit sidebar button reset and navy/teal states so navigation buttons do not inherit browser-default grey button backgrounds or white borders.

## Validation performed for this patch
- Frontend Node test suite: 31/31 passed.
- ZIP integrity: verified after packaging.
- Django integration tests and Vite production build were not run in this environment. Run them on the Windows machine after dependencies are installed.

## Detection model note
No detection threshold or reported performance metric was changed in this patch. The package's saved CICIDS2017 held-out report records overall recall of about 98.79%, but Bot recall is 0% on the reported split. The legacy Isolation Forest alone has low recall at its saved threshold. A meaningful detection improvement requires the actual target CSVs and an independent evaluation; lowering thresholds without that evaluation can inflate false positives.

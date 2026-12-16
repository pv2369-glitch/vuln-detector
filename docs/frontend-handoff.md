# Connecting the frontend

`web/src/api.js` exports `createScanApi({ baseUrl, apiKey })`. Configure S3 report bucket CORS for GET requests from the dashboard origin.

- Replace the simulated submission in App.jsx with `api.submit({ repoKey, ref, force })`. Use the returned scan_id. When reused is true, navigate to the existing scan.
- Poll `api.get(scanId)` while the scan is QUEUED or RUNNING. DONE scans fetch their report through a presigned URL.
- Use `api.history(repoKey, cursor)` for repository history. There is no unfiltered history endpoint.
- Show a loading or unavailable state when counts, timings, findings or usage are null. Do not display an unloaded report as zero findings.
- Replace the hardcoded model label in Findings.jsx with the real model label.
- Keep demo fixtures separate from live data.

The report must contain a findings array. Each finding needs its fingerprint, rule ID, severity, file path and line. The adapter converts API fields to the dashboard format.

The browser's API key is visible to its users. It is for demo usage tracking, not authentication.

Run adapter tests with `node --test web/tests/api.test.js`.

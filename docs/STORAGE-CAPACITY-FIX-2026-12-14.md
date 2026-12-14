# Storage capacity and download allowance correction

## Diagnosis

Read-only production inspection on December 14 found Sorski O.D. still had a 4,000,000,000,000-byte storage quota. Its individual download plan had been saved as 6,000,000,000,000 bytes per month, in notice mode. Download settings and storage pricing never changed the actual storage quota. Multiple screens also hard-coded 4 TB.

## Implementation

- MSP administrators can use **Plan & usage → Change storage capacity**, or the matching button in Workspace settings. Enter total decimal TB, not additional TB. Entering 6 means 6,000,000,000,000 total bytes.
- The separate **Edit download allowance & pricing** action preserves its existing function. Labels and default-plan copy distinguish downloads, prices and stored capacity.
- `PATCH /api/tenants/:id/quota` validates a positive safe integer byte count, at most 1,000 TB, with existing MSP/MFA/session/origin/CSRF/recovery protections. The change and audit entry are transactional. No schema or provider-bucket change is required.
- Reductions cannot fall below usage including trash and unfinished upload reservations; nothing is deleted. Capacity edits share the upload reservation lock. Upload initialization now checks the quota reread under that lock rather than a potentially stale pre-lock value.
- Sidebar, selected overview, aggregate usage, practice cards and settings render actual quotas. Progress displays cannot overflow or show negative remaining capacity. Standalone synthetic preview supports the same capacity control.
- New workspaces still default to 4 TB. Editing capacity does not change downloads, pricing, billing, file retention, bucket assignment, encryption or access roles.

## Verification and rollout

Browser verification used only the local synthetic server: saved 6 TB, then observed the new capacity in Plan & usage, sidebar, workspace settings, aggregate and selected overview, and practice cards. The download publication state remained unchanged.

Regression coverage checks MSP-only/CSRF authorization, validation, independent download settings, upload enforcement after quota edits, blocked reductions, trash/reservations, audit records and isolated preview behavior. Application and PostgreSQL suites plus syntax checks must pass before rollout.

Production has not been changed. Vercel's connector currently requires reauthentication; no hosting changes were attempted. The release branch also contains the previously approved-for-testing session-cleanup crash patch, which remains undeployed pending rollout approval.

After Patrick approves rollout: deploy the reviewed commits; verify health beyond a full 30-second cleanup interval; use the new audited capacity control to set Sorski O.D. to 6 TB; verify stored capacity is 6 TB and independently confirm the intended monthly download allowance. Do not silently undo the existing 6 TB download setting. No automatic billing is created.

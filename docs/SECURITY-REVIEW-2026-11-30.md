# Streamlined Vault security and HIPAA control review

Review date: November 30, 2026. Owner: Streamlined Consulting. Production: https://www.streamlinedvault.com. Baseline commit: be434ad91e614a1b94bfff336c63f585d01ff5fc; this report accompanies the subsequent maintenance fix and dependency update.

## Conclusion and scope

Application regression checks and the authorized production checks below passed. One maintenance failure-reporting defect was fixed. No known npm dependency vulnerabilities were reported before or after the updates. Two important controls remain unverified or insufficient: the hosting firewall configuration is inaccessible to the connected account, and observed GitHub availability probes do not meet the intended 15-minute cadence. Do not interpret dashboard readiness or this review as a HIPAA certification or proof that exploitation is impossible.

Reviewed the custom Node portal, browser code, Clerk integration, PostgreSQL access, practice authorization, storage provisioning and transfer grants, uploader/installer distribution, encrypted metadata recovery, protected audit archive, email notifications, scheduled jobs and CI. Rechecked the November 24 review and the newer invitation/download paths. No patient files were accessed. This was a source review, synthetic regression testing and bounded production inspection, not an independent penetration test or a complete organizational risk analysis.

## Changes made

1. Invitation retries previously ran outside maintenance's lease, failure record and notification handling. A provider failure could stop security maintenance without its normal maintenance-failure record. Retries now run inside the tracked job after log verification/archival and before successful completion. A failed row stays pending, other rows are attempted, and only a generic failure leaves the invitation service. Last-success state and scheduled success heartbeat are written only after the work finishes. Manual execution still cannot reset scheduled monitoring.
2. Updated and pinned the reviewed direct dependencies: AWS S3 client/presigner 3.1181.0, Clerk backend 3.34.0 and jose 6.2.18. The earlier versions had no reported npm advisories at review time; these are currency updates, not a claim that an exploitable advisory was fixed. The lockfile records transitive versions.
3. Added regression tests for partial revocation failure, safe error reporting, maintained membership denial, tracked maintenance failure, archival continuing before retry failure, lease release, recovery and absence of false success records.
4. Deployment inspection found application compute in `iad1` (US East), despite the stated US-West preference. Added an explicit `pdx1` (US West, Portland) compute region. This does not constrain provider control planes, logs, identity services or global network processing; strict regional restrictions still require service-specific review.

No database migration, credential rotation, client retention change, additional Object Lock period, installer replacement or production approval override was needed.

## Fresh verification

| Check | Result |
|---|---|
| JavaScript syntax checks | Passed |
| Application suite | 79 passed; one PostgreSQL-only case skipped in this run |
| Separate PostgreSQL integration suite | 24 passed, no skipped cases |
| Python uploader/installer suite | 11 passed |
| Dependency advisory scan | Zero known vulnerabilities in the resolved npm tree |
| Known current-secret source check | Four checked secrets absent from 93 tracked files at the baseline; not an exhaustive historical/provider-secret scan |
| Three production practice storage configurations | Private, encrypted, dedicated and bucket-restricted credentials |
| Audit/recovery writers | Single-bucket scope; no delete, key administration or retention bypass |
| Public homepage and database health endpoint | HTTP 200 |
| Anonymous account, MSP security, practice-file and internal-status requests | HTTP 401 |
| Public `.env` and server source probes | HTTP 404 |
| Portal TLS | Certificate validated; TLS 1.3 negotiated; this is not an exhaustive cipher/legacy-protocol scan |
| Response headers | HSTS, CSP, frame denial, nosniff, no-referrer, permissions restrictions and no-store observed |
| Scheduled maintenance at inspection | Successful November 30, 16:45 UTC; no last failure |
| Latest scheduled off-site metadata backup at inspection | Verified November 30, 16:07 UTC; approximately 3.39 MB against 64 MiB cap; 30-day recovery retention |
| Audit/log integrity and portal technical gates | Passing at inspection; Sorski pilot and endpoint gates remain separate and incomplete |
| Monthly restore review | Recorded review expires December 20, 2026; this audit did not repeat a full timed production recovery |
| Independent availability workflow | Successful unattended runs exist, but latest observed intervals were several hours; 15-minute monitoring is not established |
| Vercel firewall | Inspection denied by connector; no authenticated local CLI available; no rules changed or declared verified |
| Compute-region correction | Previously `iad1`; configuration now pins `pdx1`. Verify the deployment metadata before treating the correction as active |

Ignored `data/security-2026-11-30-*.log/json` files hold local test and bounded inspection outputs. They are not published with the application. They contain operational metadata and must remain in the protected administrator workspace. The initial Windows `python` command resolved to the Store alias; rerunning with the existing Python 3.12 executable passed. No machine execution policy or aliases were changed.

## HIPAA control mapping

The current HHS Security Rule summary and NIST SP 800-66 Rev. 2 guide this mapping. “Tested” means the stated technical behavior was tested, not that every implementation specification or organizational process is certified. Required and addressable specifications both need a documented assessment; addressable does not mean automatically optional.

| Standard | Existing implementation and evidence | Boundary / remaining responsibility |
|---|---|---|
| 164.306; 164.308(a)(1), risk management and activity review | This review, prior findings, audit chains, alert outbox, tenant/role regression tests | Maintain the organization's complete asset/data-flow inventory, risk analysis, risk treatment decisions and periodic review; this code audit is only one input |
| 164.308(a)(2), assigned security responsibility | Streamlined Consulting administers security and receives generic operational alerts | Maintain named responsible people, coverage and emergency contacts |
| 164.308(a)(3)-(4), workforce and information access | App-owned memberships; pinned Clerk identity; scoped practice roles; immediate membership denial; restricted storage and DB credentials | Workforce authorization, termination procedures, minimum-necessary decisions and periodic reviews are organizational controls |
| 164.308(a)(5), awareness and training | MFA and role restrictions reduce credential exposure | Training, phishing response, endpoint protection and password-management practices require ongoing operation |
| 164.308(a)(6), incident procedures | Durable alerts, generic email, acknowledgment separate from resolution, protected audit trail, scheduled failure monitoring | Incident triage, containment, escalation, breach assessment and notification decisions require an operator; availability cadence gap below remains open |
| 164.308(a)(7), contingency planning | Hourly encrypted off-site metadata backups, per-bundle encryption, private recovery key outside Vercel, restore quarantine, empty-target and chain verification tests | Monthly isolated restore due December 20; maintain actual timed recovery measurements and business continuity procedures. One-hour metadata RPO/four-hour portal RTO are targets, not guarantees. Practice file restoration depends on volume and connectivity |
| 164.308(a)(8), evaluation | Repeatable local/CI tests and dated reviews | Reevaluate after material changes and threats; arrange independent testing appropriate to risk |
| 164.308(b); 164.314, business associates | Four production provider approvals remain administrator-attested, as previously instructed | Verify service/plan/region/subprocessor scope and account controls through normal vendor governance; no new attestation requested in this review |
| 164.310(a), facility access | Infrastructure is hosted by managed providers | Provider physical safeguards and office access are outside source-code verification |
| 164.310(b)-(c), workstation use/security | Branded uploader uses explicitly enrolled local folders and protected local credential state | Sorski endpoint protection, BitLocker/physical security, source exclusions and two scheduled nights remain deferred |
| 164.310(d), device/media controls | No embedded account secret in installer; device credentials encrypted with Windows DPAPI and restricted installation paths | Local data disposal, reinstallation, lost equipment and endpoint backup policies require practice/MSP processes; installer remains unsigned pilot |
| 164.312(a), access control | Unique verified identities, recent second factor, online session checks, 15-minute app session, role/tenant and upload-owner checks, explicit emergency recovery keys | Account recovery/emergency access and session-revocation completion remain administrator attestations; already issued download/upload URLs can remain valid for 60/300 seconds respectively |
| 164.312(b), audit controls | Append-only restricted-role database logs, hash chains, 365-day protected off-site audit archive, review dashboard | Investigate alerts and choose/document appropriate retention; protecting logs does not eliminate the need to review them |
| 164.312(c), integrity | Multipart checksums, completed-object checks, log chain verification, authenticated encrypted backup corruption/wrong-key tests | Checksums do not establish that a source file is clinically correct or malware-free; uploader is file protection, not an application-consistent database backup |
| 164.312(d), authentication | Clerk JWT issuer/audience-party/session binding, active account/session checks, authenticator MFA, token hashing and one-time enrollment | Hosting firewall/rate-limit settings need separate review; per-process peer rate limiting is not a distributed WAF |
| 164.312(e), transmission security | HTTPS browser/agent/storage transfer, validated PostgreSQL TLS with minimum TLS 1.2, HTTPS-only approved storage endpoints, observed portal TLS 1.3 | No exhaustive provider transport scan performed; ordinary encrypted email is not used to carry patient files or raw security logs |
| 164.316, policies/documentation | Versioned technical operations, recovery and security review documents | Required HIPAA documentation must be retained six years from creation or last effective date, whichever is later. That is not a blanket rule that every operational log must be retained six years. The existing 365-day protected-log policy was not changed; confirm a separate durable documentation retention process |
| Privacy Rule and Breach Notification Rule | Restricted access/export and no-patient-data operational alerts support these workflows | Permitted disclosures, individual access requests, amendments, accounting where applicable, breach assessment/reporting, minimum necessary and client instructions are not replaced by a storage dashboard |

File names, paths, audit references and other metadata can themselves contain PHI. Treat the database, backups and operational exports accordingly; do not assume only file contents need protection. AES-256/HTTPS usage alone is not a HIPAA certification, nor a conclusion about breach-notification safe harbor.

## Open risk register and follow-up

| Priority | Item | Action / owner |
|---|---|---|
| High | Availability schedule does not meet intended interval | Streamlined Consulting: move primary public HTTPS monitoring to an independent uptime service with an enforced interval and out-of-band notifications. Check both `/` and `/health` without credentials or patient data; test failure and recovery. Keep GitHub as a secondary probe. Do not weaken Healthchecks thresholds simply to hide missing runs |
| High, verification gap | Hosting firewall and provider account administrative controls | Reconnect Vercel with project security read access or have the team owner review/export the active rules and rate limits. Verify least privilege/MFA on provider administrator accounts. Application tests cannot substitute for this |
| High, policy verification gap | End-to-end regional processing restrictions | Compute is explicitly pinned to US West and storage is US West; this does not prove every provider's identity/log/control-plane processing is confined there. Streamlined Consulting must reconcile actual service scope with any strict contractual residency restriction |
| Medium | OS/container scan and independent external testing not performed | No Docker engine is available in this workspace. Scan the built image/base OS and arrange a scoped external assessment before claiming those checks passed. npm audit covers neither |
| Medium | Unsigned pilot Windows installer, manual upgrade process | Obtain appropriate Windows code-signing credentials before broad distribution; retain published SHA-256 checks and protected release publishing. Do not disable endpoint security to install it. Pilot testing remains outstanding |
| Medium | Uploaded content is not scanned for malware | Treat downloads as untrusted; retain endpoint protection. Evaluate a quarantine/scanning design and its PHI/provider implications before introducing content execution or previews |
| Ongoing | Evidence and operational retention | Retain required compliance documentation separately for six years; maintain review dates, incident response and the monthly isolated restore. Do not alter irreversible bucket retention without approval |

These items do not automatically revoke the existing administrator's production authorization. They do limit what can honestly be claimed about assurance. No live attack, credential guessing, patient-content access, provider security-setting change or destructive recovery was performed.

## Regulatory currency and primary sources

- [HHS current Security Rule summary](https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html). Administrative, physical and technical safeguards all remain relevant.
- [HHS Security Rule NPRM fact sheet](https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/factsheet/index.html). The proposed security overhaul is not treated as an effective final rule here; HHS says the current rule remains in force during rulemaking.
- [NIST SP 800-66 Rev. 2](https://csrc.nist.gov/pubs/sp/800/66/r2/final). Implementation guidance, not certification.
- [HHS documentation requirements, including 164.316(b)(2)(i)](https://www.hhs.gov/sites/default/files/ocr/privacy/hipaa/administrative/securityrule/pprequirements.pdf).
- [November 19, 2026 Privacy Rule final, 91 FR 74848](https://www.govinfo.gov/content/pkg/FR-2026-11-19/html/2026-23429.htm). Effective January 19, 2027; compliance date July 19, 2027. Streamlined Consulting should review applicability to access/disclosure procedures and client agreements before that deadline. This is a Privacy Rule change, not the proposed Security Rule overhaul.
- [GitHub scheduled-event limitations](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). Scheduled runs can be delayed or dropped under load, so this workflow cannot establish a guaranteed monitoring interval.
- Dependency release sources: [AWS SDK](https://github.com/aws/aws-sdk-js-v3/releases), [Clerk](https://github.com/clerk/javascript/releases), [JOSE](https://github.com/panva/jose/releases); [Node supported releases](https://nodejs.org/en/about/previous-releases) (Node 24 remains LTS).

Next operator priorities: independent HTTPS uptime monitoring, hosting firewall review, endpoint pilot, signed installer and broader image/external assessment. Continue scheduled backups and maintenance and conduct the next isolated restore review by December 20, 2026.

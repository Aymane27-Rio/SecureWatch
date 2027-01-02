# SecureWatch roadmap

This roadmap describes intended work, not shipped features or release promises.
The published [`0.5.0` release](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
covers the native Linux CLI and documented optional dashboard. Its release
evidence is in the [qualification record](RELEASE_QUALIFICATION.md). Enterprise
integration and remediation are later work with separate acceptance criteria.

Priorities can change with field reports. Each phase should ship in reviewable
increments with its own tests, documentation and compatibility decision.

## 1. Maintain the stable Linux release

- Triage public feedback and security reports. Keep audit gaps visible, including
  hosts without supported authentication sources or an initialized AIDE database.
- For a patch release, qualify the exact package and source revision on the
  declared platform matrix. Review private artifact permissions, failure
  reporting, upgrades, recovery, delivery and dashboard accessibility.
- Publish future tags only after their checksums, notes, automated jobs and human
  acceptance evidence agree. A passing PR or older release is insufficient.

## 2. Produce analyst-ready data

The current scanner emits JSON events, and the dashboard exports filtered CSV.
An analyst data contract would add a versioned, documented representation that
can be used across reports without parsing presentation text.

- Define stable fields for scan identity, asset identity, check identity, observed
  time, outcome, severity, evidence reference and source/provenance. Keep audit
  states such as failed, partial and unavailable distinct from clean results.
- Normalize values and dates consistently. Provide an explicit, configurable
  redaction step for identifiers and sensitive evidence; never silently discard
  findings to make a dataset look clean. Preserve the private original report.
- Add machine-readable export and ingestion examples, schema validation,
  compatibility tests and documented migration rules for older reports.

Acceptance: two exports from the same report have the same records and ordering;
redaction behavior is testable; analysts can join findings across scans without
guessing from summary strings; incomplete audit coverage remains visible.

## 3. Support company-host deployment

Build on the existing private local storage and optional API before claiming
enterprise readiness. Design for self-hosted deployments and explicit trust
boundaries between hosts, users and organizations.

- Identify assets reliably, authenticate each ingestion source, and make replay
  and duplicate handling predictable. Define retention, backup/restore and
  deletion behavior for reports and derived datasets.
- Add role-based access, tenant isolation where needed, transport security and
  access logs before exposing multi-host data to a broader audience.
- Validate install, upgrade, resource use and failure recovery on representative
  company servers. Document which checks require elevated access or network
  contact and how operators opt into scheduled scans.

Acceptance: one host cannot read or overwrite another host's data outside its
authorized scope; operators can trace a received record to its scan and source;
backup and restore preserve access controls and report integrity.

## 4. Add controlled remediation

The dashboard currently offers advisory guidance and does not change the host.
Start with more precise, persona-aware suggestions for common findings. Any
action feature should be a separate, opt-in capability.

- Show the proposed command or configuration diff, its expected effect,
  prerequisites and rollback path before asking for a **Yes/No** decision.
- Require explicit approval for each proposed action. Request only the privileges
  that action needs, verify the result, and record who approved it and what ran.
- Refuse ambiguous or unsupported changes. Test idempotence, partial failure and
  recovery on disposable hosts before enabling an action on user systems.

Acceptance: declining a proposal leaves the host untouched; an approved action
has a reviewable before/after record and a tested recovery path. Scans and
recommendations never grant approval on the user's behalf.

## 5. Explore optional AI-assisted follow-up

AI may help summarize findings, correlate repeated events or draft remediation
plans after the data contract and action controls exist. It should expose the
evidence behind a suggestion, state uncertainty, respect data-sharing settings,
and use the same per-action approval and privilege boundaries as other actions.
An AI suggestion alone must not trigger host changes.

## UI and usability across every phase

Keep report reading, filtering and remediation decisions clear for standard
users, developers, pentesters and analysts. Test new flows with keyboard and
screen-reader use, narrow layouts, zoom, realistic large reports and explicit
empty/error states. Measure task completion and confusion from real user feedback
rather than treating visual polish as proof of usability.

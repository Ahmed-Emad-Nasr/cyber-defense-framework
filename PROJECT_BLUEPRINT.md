# Offline Cybersecurity Academy — Product Blueprint

**Baseline:** existing static training site, reviewed 2026-12-10  
**Status:** this document distinguishes existing behavior from planned work; listed future capabilities are not claims of implementation.

## 1. Product Requirements Document

### Vision
Provide a Windows-friendly, offline-first learning and practice environment for cybersecurity fundamentals, defensive operations, investigations, detection engineering, and governance. The learning loop is **Learn → Understand → Practice → Investigate → Detect → Respond → Evaluate**.

### Users and outcomes
- A learner progresses from beginner to advanced through ordered learning paths.
- A SOC analyst practices alert triage, escalation, investigation, reporting, and handover.
- A detection engineer writes and tests rules against labelled local datasets.
- An instructor can review or export learner progress without a hosted service.

### Product requirements
- Core lessons, datasets, simulations, search, and saved progress work without internet.
- No required account, cloud API, external CDN, or remote runtime asset.
- Preserve browser-based `index.html` use and optional loopback localhost mode.
- Provide clear objectives, evidence, expected outcomes, and debriefs for practical work.
- Save progress locally and provide understandable export/import and recovery paths.
- Clearly label simulations, unsupported features, and synthetic evidence.
- Keep potentially dangerous exercises inert and isolated; never execute untrusted samples on the host.

### Existing baseline
The repository already contains Practice, Study Center, Foundations, Training Files, CaseDesk/IMS, SOC Workbench, GRC Lab, and Specialist Practice. It includes local question banks, synthetic investigations, PCAP/log exercises, local progress, and a localhost Service Worker path. See [README.md](./README.md) and [ARCHITECTURE.md](./ARCHITECTURE.md) for the current inventory and limitations.

## 2. Feature Specification

### Learning and assessment
- Organize learning by domain, level, prerequisites, lesson, example, lab, and assessment.
- Support quizzes, exams, written responses, flashcards, spaced review, bookmarks, notes, progress, and feedback.
- Show correct-answer reasoning and explain distractors where authored; disclose missing explanations.
- Use rubrics and model answers for subjective work, rather than representing it as objectively graded.

### Defensive operations
- Provide synthetic alert queues, L1/L2/L3 handoffs, cases, evidence timelines, investigation notes, reports, and post-incident reviews.
- Provide hunting tasks that state a hypothesis, data sources, query, expected evidence, and debrief.
- Provide defensive-only SOAR, EDR, SIEM, TIP, firewall, and asset-management simulations, clearly marked as local simulations.

### Detection engineering
- Teach Sigma, YARA/YARA-X, SPL, KQL, regex, and related rule workflows.
- Offer local editors, syntax/semantic validation, test fixtures, rule-to-event matching, false-positive tests, coverage mapping, version comparison, and export.
- Report the exact subset supported by any local parser or query engine; do not claim parity with commercial tools.

### Forensics, malware, identity, cloud, GRC, and other tracks
- Provide safe static-analysis exercises, synthetic artifacts, evidence-preservation tasks, and simulated timelines.
- Include Windows/Linux, networking, cryptography, Active Directory, cloud, vulnerability management, web security, GRC, scripting, and tool-knowledge paths.
- Never run malware, exploit code, or untrusted scripts on the host as part of a lesson.

## 3. System Architecture

### Current architecture
- Static HTML, CSS, and vanilla JavaScript; no build pipeline or backend.
- Content is local JavaScript/HTML and synthetic files; application state is currently split across browser `localStorage` keys.
- Applications can be opened from disk. Optional localhost mode serves the files on `127.0.0.1` and enables the Service Worker.

### Target boundary
- Keep the static browser application as the primary compatibility target.
- Introduce shared, versioned storage and search services incrementally, without rewriting every app or silently migrating learner data.
- Consider a desktop wrapper or database-backed edition only as a separately tested future phase.
- Keep content packages, UI, local simulations, and persistence behind explicit interfaces so each can evolve independently.

## 4. Logical Local Data Schema

The following is a target logical schema, not a claim that these tables exist today. Static lesson content remains versioned files; learner-owned data is local and exportable.

| Store | Key fields | Purpose |
|---|---|---|
| `settings` | `key`, `value`, `updatedAt` | Preferences, theme, accessibility, and schema version |
| `progress` | `userId`, `contentId`, `status`, `score`, `updatedAt` | Completion and per-item progress |
| `attempts` | `id`, `contentId`, `answers`, `score`, `startedAt`, `finishedAt` | Quiz and assessment history |
| `notes` | `id`, `contentId`, `body`, `createdAt`, `updatedAt` | Personal notes |
| `bookmarks` | `contentId`, `createdAt` | Saved lessons, questions, and cases |
| `flashcards` | `id`, `front`, `back`, `tags`, `sourceId` | Learner-created cards |
| `reviews` | `cardId`, `dueAt`, `interval`, `ease`, `lastResult` | Spaced-repetition schedule |
| `scenarioRuns` | `id`, `scenarioId`, `state`, `score`, `startedAt`, `finishedAt` | Local simulation outcomes |
| `labArtifacts` | `id`, `labId`, `name`, `mimeType`, `data`, `createdAt` | Learner-generated local outputs |
| `contentPackages` | `id`, `version`, `manifest`, `installedAt` | Manually imported content updates |

Any future IndexedDB/SQLite implementation must define schema versions, migrations, backup compatibility, quotas, and recovery behavior before moving existing state.

## 5. Application Navigation Structure

### Current entry points
Practice, Specialist tracks, CaseDesk, Workbench, GRC Lab, Study Center, Foundations, and Training Files are separate local pages linked through shared navigation.

### Target information architecture
1. Dashboard and Continue Learning
2. Learning Paths and Fundamentals
3. Detection Engineering and Rule Library
4. SOC Simulator and Incident Management
5. Threat Hunting and Threat Intelligence
6. DFIR and Malware Analysis
7. Active Directory and Cloud Security
8. Vulnerability Management and Web Security
9. GRC, Cryptography, and Programming
10. Security Arsenal and Local Documentation
11. Labs, Challenges, Flashcards, and Assessments
12. Notes, Bookmarks, Analytics, Backup, and Settings

Every destination must have a stable local URL, an active-navigation state, and a keyboard-accessible path.

## 6. Module Dependency Map

```text
Networking + Windows/Linux + Security Fundamentals
  ├─> Log Analysis ─> SOC L1 ─> SOC L2/L3 ─> Incident Response
  ├─> Detection Engineering ─> SIEM/Hunting ─> Detection Validation
  └─> Identity/AD + Cloud ─> DFIR and Advanced SOC Scenarios

Cryptography + Programming ─> Detection Engineering, DFIR, Malware Triage
GRC + Risk + Asset Management ─> Incident Governance, Audit, Resilience
All tracks ─> Assessments, Capstones, Analytics
```

Prerequisites should be explicit per learning path. Learners may still open any lesson directly; prerequisites guide rather than lock access.

## 7. Offline Architecture

- Bundle all runtime scripts, styles, fonts, icons, lesson text, and initial datasets locally.
- Direct-file mode must remain usable without Service Worker assumptions.
- Localhost mode may register the Service Worker and cache the application shell and declared content.
- Treat large training datasets as local files with explicit download/open actions and checksums where useful.
- Provide a visible offline/readiness status and report missing or corrupt resources rather than returning success-shaped placeholders.
- Test both cold start and repeat use with networking disabled; distinguish browser cache behavior from direct-file behavior.
- Do not make external links or remote reference checks prerequisites for lessons.

## 8. Technical Stack Justification

| Area | Current choice | Rationale / future gate |
|---|---|---|
| UI | Static HTML, CSS, vanilla JS | Preserves current no-build and direct-file workflow; keep unless measurable limits justify migration |
| Local serving | Optional Node/Python loopback server | Simple Windows launch path; bind only to loopback |
| State | Existing `localStorage` | Compatible with current apps; consolidate carefully and retain legacy data until migration is verified |
| Future larger datasets | IndexedDB in browser; SQLite only in an optional desktop edition | Decide after storage needs, backup format, and migration tests are defined |
| Editors and parsers | Bundled local assets or small in-house subsets | No CDN; disclose syntax/runtime coverage and avoid unsafe host execution |
| Desktop wrapper | Not currently required | Evaluate Tauri only as an optional packaged target after browser/offline acceptance passes |

The suggested Next.js/React/TypeScript/Tauri stack is not adopted as an immediate rewrite: the current site has no package/build setup and direct-file operation is a core constraint. Revisit only with a migration plan that preserves routes, content, and learner data.

## 9. Content Organization Structure

- `data/`: module lesson and assessment data.
- `assets/*_data*.js`: local simulation and case content.
- `labs/`: manifest plus synthetic PCAP, CSV, and log artifacts.
- HTML entry pages: application shells and Foundations/Training Files.
- `tests/`: focused data-integrity and parser tests.

Future content records should carry stable IDs, title, domain, level, prerequisites, learning objectives, estimated time, tags, source/version, safety classification, and links to exercises and assessments. Keep content separate from UI rendering.

## 10. Implementation Roadmap

### Phase 1 — Core infrastructure
1. Maintain the static offline shell and shared navigation.
2. **Completed 2026-12-10:** expose course search in shared navigation and include nested answer explanations in its index.
3. **Completed 2026-12-10:** add local notes/bookmarks in Study Center and validate/rollback application backup restores.
4. **Completed:** add backup validation/rollback guidance and automated integrity checks for the new offline training datasets without discarding existing data.

### Phase 2 — Fundamentals
Audit networking, Windows, Linux, security, and cryptography coverage; fill only verified gaps with lessons, examples, labs, flashcards, and assessments.

### Phase 3 — Detection engineering
Document supported rule/query subsets (**documented in README**), add deterministic parser fixtures and tests, then expand Sigma/YARA and SPL/KQL training safely.

### Phase 4 — SOC operations
Connect synthetic logs, alerts, cases, hunts, handoffs, and reports through clear scenario objectives and reproducible scoring. **Completed 2026-12-10:** added nine cross-domain log datasets, three CaseDesk investigations, two scored SOC simulations, and two five-inject tabletop exercises.

### Phase 5 — Advanced security
Expand DFIR, safe malware triage, identity/AD, cloud, vulnerability management, web security, and GRC with isolated, non-executing labs.

### Phase 6 — Advanced assessment
Add multi-stage scenarios, blue-team challenges, purple-team configuration exercises, capstones, and skill reports.

After each phase, update this baseline, test persistence and imports, and document incomplete behavior.

## 11. Testing Strategy

- Unit/data tests: content schema, stable IDs, explanation coverage, answer references, manifests, and PCAP structure.
- Parser tests: accepted syntax, rejected syntax, edge cases, and deterministic rule/event results.
- Browser smoke tests: direct-file startup, localhost startup, navigation, search, quiz flow, and case workflow.
- Persistence tests: reload, corrupt-state handling, quota/write errors, export/import, and legacy-key preservation.
- Offline tests: cold cache, warm cache, airplane-mode repeat use, missing resource behavior, and no unexpected network requests.
- Accessibility/responsive checks: keyboard navigation, focus handling, labels, contrast, and narrow viewport layout.
- Regression commands currently available: `node tests\yaml-lite.test.js`, `node tests\advanced-content.test.js`, and `node tests\expanded-practice.test.js`; add focused tests alongside new shared behavior.

## 12. Security Architecture

- Use synthetic identities, organizations, indicators, and evidence; clearly label simulation-only controls.
- Do not execute uploaded scripts, malware, macros, or exploit payloads on the host.
- Keep any future execution engine in a disposable, isolated environment with explicit user consent and strict resource limits.
- Restrict the optional server to `127.0.0.1`; never expose it on a LAN by default.
- Validate imported JSON/content packages before writes; stage and verify restores, preserve a rollback copy, and reject unknown schema versions.
- Escape user-controlled text in rendered HTML and avoid unsafe dynamic script evaluation.
- Minimize stored personal data; make exports explicit and provide reset/retention controls.
- Security exercises focus on detection, investigation, validation, and defensive response—not attacks against third-party systems.

## 13. Module Acceptance Criteria

Every learning module must provide stable content IDs, objectives, level/prerequisite metadata, offline text, at least one worked example, an exercise with expected results, assessment/debrief, locally saved progress, and tested backup compatibility.

| Domain | Additional acceptance evidence |
|---|---|
| Networking | Learner can interpret packet/flow evidence and complete DNS, TCP, scan, TLS, and beaconing exercises using local captures |
| Windows | Learner can reason over process, authentication, PowerShell, Sysmon, and Windows event evidence without host changes |
| Linux | Learner can analyze auth, service, audit, process, and persistence evidence from synthetic logs |
| Security fundamentals | Assessments distinguish risk, vulnerability, control, identity, and cryptographic concepts with explained distractors |
| Detection engineering | Rules validate against documented subsets, match labelled fixtures, expose false positives, and explain coverage |
| Log analysis | Event lessons identify source, fields, event meaning, limitations, and corroborating evidence |
| MITRE ATT&CK | Mappings include technique rationale and do not imply an alert alone proves attribution |
| Threat hunting | Hunts define hypothesis, data, query, expected result, pivots, and a defensible conclusion |
| SOC simulator | Scenarios support triage, classification, escalation, evidence citations, reporting, and deterministic scoring |
| IMS / SOC operations | Case state, ownership, notes, handoff, and simulated actions persist locally and remain clearly synthetic |
| DFIR | Evidence acquisition, hashes, chain-of-custody, timeline, uncertainty, and reporting are assessed without altering host artifacts |
| Malware analysis | Exercises are static or safely simulated; no sample execution is required or triggered on the host |
| Active Directory / identity | Learner correlates synthetic authentication, directory, and endpoint evidence and selects proportionate response |
| Vulnerability / web security | Labs use local or synthetic evidence; findings include scope, impact, verification, remediation, and safe boundaries |
| Cloud security | Scenarios teach identity, logging, exposure, and response using synthetic cloud audit records, not cloud APIs |
| GRC | Decisions cite control intent, evidence quality, risk, ownership, and limitations; no legal/compliance certification is implied |
| Cryptography / authentication | Exercises distinguish encoding, hashing, encryption, signatures, key handling, and authentication outcomes |
| Programming / scripting | Tasks operate on provided fixtures and explain safe input handling; no host persistence or remote actions |
| Security tools / SOAR | Every tool is labelled as documentation, parser, or simulation; outputs are reproducible and never imply real execution |
| LMS / assessment / knowledge management | Progress, notes, bookmarks, cards, review scheduling, reports, export, and restore survive reload and validate locally |

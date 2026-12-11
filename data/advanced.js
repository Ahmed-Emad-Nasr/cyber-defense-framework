window.DQ_ADVANCED = (function () {
  "use strict";
  function question(q, h, options, answer, why, otherReasons) {
    var reasons = Object.assign({}, otherReasons);
    reasons[String(answer)] = why;
    return { t: "mc", q: q, h: h, o: options, a: answer, w: why, wn: reasons };
  }
  function session(id, title, items) {
    var key = "Module" + id + "_Advanced_Casefile";
    return [{
      key: key,
      short: "Advanced",
      name: "Advanced analyst casefile",
      sets: [{
        id: key + "#0",
        kind: "case",
        title: "Advanced casefile: " + title,
        help: "Fictional telemetry. Separate verified observations from hypotheses; select the next proportionate defensive step.",
        img: [],
        items: items
      }]
    }];
  }

  return {
    1: session(1, "DNS and network evidence", [
      question(
        "Which conclusion is supported by this telemetry?",
        "10:00–10:12Z | host=10.20.4.18 | 240 TXT lookups | labels: high-entropy, 48–56 chars | parent=sync-gw.example\n10:12Z | resolver action=NOERROR | destination=198.51.100.27\nPeer workstations: 0–3 TXT lookups in the same interval",
        ["The host definitely exfiltrated confidential data.", "The host is a high-priority investigation: unusual TXT volume merits process and egress validation, but the records alone do not prove data transfer.", "The activity is benign because DNS returned NOERROR.", "The resolver is compromised because it answered the queries."],
        1,
        "The host's outlier TXT pattern justifies a scoped investigation. DNS query evidence alone cannot establish payload contents or intent.",
        {
          0: "Query shape is suspicious, but the log contains no payload, endpoint process, or confirmed transfer evidence.",
          2: "A successful DNS response says nothing about whether the request was expected or safe.",
          3: "A resolver answering a valid query is normal behavior; the client pattern is the relevant anomaly."
        }
      ),
      question(
        "A flow record shows 180 MB from a finance laptop to a familiar cloud provider over TLS. What is the most useful next pivot?",
        "14:02Z | src=10.20.8.41 | dst=203.0.113.44:443 | bytes_out=180MB | SNI=drive.example\nDLP: no block | asset label=Finance-Restricted | user has an approved browser session",
        ["Block the provider's entire address space immediately.", "Correlate the user's approved file activity, endpoint process, object/audit events, and the destination's organization tenancy before deciding whether the transfer was authorized.", "Treat TLS as proof the content was encrypted and therefore safe.", "Close the alert because the provider is familiar."],
        1,
        "A familiar service can be used legitimately or for unsanctioned transfer. Correlating endpoint, identity, and object-level records determines scope without an indiscriminate block.",
        {
          0: "A broad provider block could disrupt unrelated services and does not establish which object or tenant was involved.",
          2: "TLS protects transport; it does not establish authorization, destination tenant, or data classification.",
          3: "A known provider is not proof that this account, device, or transfer was approved."
        }
      ),
      question(
        "A sensor reports many TCP resets from one host, but no successful sessions. Which check best distinguishes a scan from a service fault?",
        "09:15Z | src=10.20.2.9 | 420 SYNs to 180 internal destinations | 417 RST responses | 3 SYN-ACK responses\nChange calendar: network health-check deployment at 09:00Z, owner=unknown",
        ["Compare the destinations and timing with the approved health-check scope and owner, then validate the three completed connections and host process.", "Declare lateral movement because the host touched many systems.", "Suppress all reset alerts for the subnet.", "Reboot the source host before preserving telemetry."],
        0,
        "The broad pattern could be an unapproved scan or a misconfigured check. Change ownership, destination scope, and the few completed sessions are discriminating evidence.",
        {
          1: "A connection attempt is not proof of compromise or successful lateral movement; the scheduled check is a plausible competing explanation.",
          2: "A subnet-wide suppression would hide unrelated behavior and does not verify the deployment.",
          3: "A reboot risks losing volatile evidence and service context before the activity is understood."
        }
      ),
      question(
        "Two sensors disagree by seven minutes about an event sequence. What is the soundest timeline method?",
        "EDR host clock=10:07:12Z | NTP offset=+6m58s\nProxy collector time=10:00:20Z | collector clock verified\nIdentity audit event=10:01:03Z | provider timestamp is UTC",
        ["Sort raw timestamps as received and select the earliest.", "Correct the host time using the measured offset, retain original timestamps and source metadata, then compare uncertainty and event ordering.", "Discard the EDR data because its clock is wrong.", "Change every event to the proxy time without recording the adjustment."],
        1,
        "Preserving raw and normalized time supports a defensible timeline and lets reviewers understand clock uncertainty.",
        {
          0: "Raw clock skew can invert event order and produce a false chronology.",
          2: "Skew lowers timestamp confidence but does not make the endpoint evidence worthless.",
          3: "Overwriting source times destroys provenance and prevents another analyst from checking the normalization."
        }
      )
    ]),
    2: session(2, "Windows service and sign-in timeline", [
      question(
        "Which finding best fits the sequence below?",
        "08:40Z 4624 type 10 | user=svc-report | host=WS-22\n08:42Z 4688 | parent=services.exe | image=C:\\Program Files\\Corp\\report-agent.exe | signer=valid\n08:43Z 7045 | service=ReportAgent | change=CHG-4812 approved 08:00–09:00Z\n08:50Z EDR | no child process or external connection",
        ["Confirmed persistence by an intruder.", "Likely approved service maintenance, but verify the binary hash, service parameters, and change owner before closure.", "A log-clear event occurred.", "The type-10 sign-in proves remote desktop abuse."],
        1,
        "The signed image and matching change ticket support benign activity, while verifying the installed hash and service configuration closes the remaining gap.",
        {
          0: "The available sequence lacks unauthorized change or suspicious follow-on behavior; the approved change is material context.",
          2: "No Security event 1102 or equivalent log-clear evidence appears in this sequence.",
          3: "Logon type 10 is remote interactive, but its presence alone does not establish abuse."
        }
      ),
      question(
        "A PowerShell alert has no 4104 script-block event on the host. What is the best interpretation?",
        "EDR: powershell.exe started at 11:04Z | parent=winword.exe\nPowerShell operational log: no 4104 events\nPolicy inventory: script-block logging disabled on this OU since last month's baseline change",
        ["The command did not run because 4104 is absent.", "Treat the missing event as a visibility gap; preserve EDR process evidence and collect other authorized records before concluding.", "Enable verbose logging remotely on every workstation immediately.", "Clear the EDR alert because the audit source is incomplete."],
        1,
        "A disabled audit policy explains the absence without disproving the EDR observation. Use available evidence and document the gap.",
        {
          0: "An absent event is not evidence of absence when the policy did not generate that event.",
          2: "A fleet-wide live policy change may disrupt operations and alter evidence; use approved change control.",
          3: "Incomplete visibility increases uncertainty; it does not invalidate an independent process alert."
        }
      ),
      question(
        "What should an analyst verify before labeling a new local administrator account malicious?",
        "4720 account=svc_patch | 4732 added to Administrators | host=SRV-14\nSoftware deployment window=22:00–23:00Z | ticket references service accounts, not this hostname",
        ["Check account owner, creation method, host scope, approved change records, sign-in/use history, and whether the membership is still required.", "Delete the account immediately because every new admin is malicious.", "Assume it is approved because it starts with svc_.", "Reset every domain user's password."],
        0,
        "The evidence confirms a privileged account change, not its authorization. Scope, owner, provenance, and use determine the safe disposition.",
        {
          1: "Immediate deletion can interrupt a legitimate service and destroy context; validate and contain through the approved owner.",
          2: "A service-like name is not proof of ownership or authorization.",
          3: "There is no evidence of domain-wide credential exposure; indiscriminate resets add disruption without answering the question."
        }
      ),
      question(
        "A host has an unexplained reboot during collection. Which evidence should be prioritized next?",
        "Endpoint uptime reset=13:21Z | last EDR heartbeat=13:19Z | Windows event log has a gap from 13:18–13:24Z\nCentral identity and proxy logs remain available",
        ["Preserve central records and endpoint acquisition metadata, establish the reboot cause and time source, then document the local logging gap.", "Treat the log gap itself as proof of deliberate wiping.", "Overwrite the endpoint to restore normal operation.", "Use the analyst laptop clock as the authoritative time for every source."],
        0,
        "Independent central evidence and collection metadata preserve the timeline while the reboot and local gap are investigated.",
        {
          1: "A gap can result from a crash, update, power event, or tampering; corroboration is needed.",
          2: "Overwriting the endpoint destroys evidence and may alter the incident state.",
          3: "A workstation clock is not authoritative without synchronization evidence."
        }
      )
    ]),
    3: session(3, "Security control decisions under uncertainty", [
      question(
        "A supplier account accessed a restricted portal from a new region. MFA succeeded, but no download event is present. What is the best initial statement?",
        "Identity: new region, successful MFA | Portal: sensitive records viewed | download audit: delayed 25 min | supplier access approved for one project",
        ["The supplier stole customer data.", "A valid account viewed restricted records from an anomalous context; access scope and delayed download telemetry are being verified.", "No incident occurred because MFA succeeded.", "The supplier must be terminated immediately."],
        1,
        "This separates verified access from unverified impact and records the visibility delay that affects confidence.",
        {
          0: "No download is confirmed, and a view event does not establish exfiltration.",
          2: "MFA success does not prove the actor was legitimate or that access was appropriate.",
          3: "Contract and personnel decisions require evidence and designated business/legal owners, not an initial alert alone."
        }
      ),
      question(
        "A critical server has a confirmed vulnerable component, but patching requires a restart. Which decision is most defensible?",
        "Exposure: internal-only | exploit activity: none observed | service: clinical scheduling | vendor fix available | maintenance window: 4 hours",
        ["Never patch the service because it is important.", "Validate the affected version and dependencies, apply available mitigations, obtain service-owner approval for a tested maintenance and rollback plan, then verify the fix.", "Restart immediately without informing the owner.", "Accept the risk indefinitely because no exploit is observed."],
        1,
        "This balances exposure and availability through a time-bounded, tested change and explicit verification.",
        {
          0: "Business criticality changes the change plan, not the need to reduce the vulnerability.",
          2: "An uncoordinated restart can disrupt care and bypass change controls.",
          3: "No observed exploitation is not proof of no risk; any exception needs an owner, mitigation, expiry, and review."
        }
      ),
      question(
        "A control owner claims encryption makes an exposed storage bucket acceptable. What evidence best resolves the control question?",
        "Control objective: prevent unauthorized disclosure | Bucket policy: public read enabled for 4 hours | encryption: provider-managed at rest | access audit: retained",
        ["The encryption setting alone.", "Policy history, access logs, data classification, key/access design, and the approved exception or change record.", "The current policy only.", "A screenshot from the owner."],
        1,
        "Encryption at rest does not prevent an authorized public read path. The investigation needs configuration history, access evidence, data context, and governance records.",
        {
          0: "At-rest encryption protects stored media but does not itself control who can read objects.",
          2: "A current snapshot cannot show whether access was enabled earlier or whether it was used.",
          3: "A screenshot is weak, time-limited evidence and lacks an auditable event history."
        }
      ),
      question(
        "A risk exception is due to expire, but the remediation is incomplete. Which renewal record is strongest?",
        "Finding: unsupported service | compensating control: network allow-list | due date passed | owner requests another 90 days",
        ["Renew automatically because the team is busy.", "Record residual risk, evidence that the mitigation still works, accountable risk acceptance, a bounded new expiry, milestones, and review triggers.", "Close the finding and reopen it next year.", "Let the technical team accept the risk without a business owner."],
        1,
        "A valid exception is explicit, time-bound, monitored, owned by the appropriate risk authority, and tied to measurable remediation.",
        {
          0: "A deadline or staffing issue does not establish that the residual risk is acceptable.",
          2: "Closing an unresolved finding hides the risk and removes accountability.",
          3: "Risk acceptance belongs to the designated accountable owner, not solely the implementer."
        }
      )
    ]),
    4: session(4, "Defensive analysis of an intrusion sequence", [
      question(
        "Which hypothesis best fits the sequence, without overclaiming attribution?",
        "09:10Z email gateway: attachment delivered to WS-18\n09:13Z EDR: document reader spawned an unsigned child process\n09:14Z DNS: one new domain lookup\n09:15Z proxy: outbound request blocked | no credential or lateral-movement alert",
        ["A complete enterprise-wide compromise is confirmed.", "A suspicious execution chain is plausible on WS-18; preserve process and DNS evidence and scope related activity before asserting impact.", "The block proves the host is clean.", "The event can be attributed to a named state actor."],
        1,
        "The sequence supports a local suspicious chain and a blocked request, but not broader compromise or attribution.",
        {
          0: "The telemetry is limited to one host and does not show enterprise-wide impact.",
          2: "A blocked connection reduces one observed path but does not establish what ran or whether other actions occurred.",
          3: "No unique attribution evidence is present; behavior alone rarely identifies an actor."
        }
      ),
      question(
        "A command-line detection fires on an approved software deployment. What is the safest tuning approach?",
        "Alert: signed deployment agent launched a scripting host | 240 endpoints | all within CHG-4812 window\nOne endpoint has a different parent process and is outside the approved OU",
        ["Suppress the entire command-line pattern globally.", "Retain the behavior signal and add narrow, auditable context for the verified deployment identity, parent, scope, and window; investigate the outlier separately.", "Disable process logging during deployments.", "Treat the change ticket as proof every endpoint is benign."],
        1,
        "Narrow tuning preserves detection coverage while distinguishing the known deployment and leaving the outlier visible.",
        {
          0: "A global suppression could hide the same behavior outside the deployment context.",
          2: "Turning off telemetry removes the evidence needed to validate both expected and unexpected activity.",
          3: "A ticket explains authorized scope but does not validate activity outside that scope."
        }
      ),
      question(
        "Which evidence would most strongly support that a defense-evasion alert is a false positive?",
        "Security log reports audit-policy change | actor=SYSTEM | host=DC-02 | same minute as approved GPO rollout",
        ["The timing and actor match the approved GPO, the resulting policy matches the signed change, and independent audit records show no unexplained follow-on changes.", "The alert has a low severity label.", "The change occurred during business hours.", "The host is a domain controller."],
        0,
        "Independent change and audit evidence that matches the exact host, actor, policy, and scope supports a documented benign disposition.",
        {
          1: "Severity is a prioritization label, not evidence about intent or authorization.",
          2: "Business hours do not establish that an action was approved.",
          3: "Criticality raises the need for careful review; it does not prove maliciousness or benignness."
        }
      ),
      question(
        "A suspicious file hash appears on two endpoints. What is the best way to use it in a defensive hunt?",
        "Hash feed: confidence=medium, last_seen=70 days ago | Endpoint A: file quarantined | Endpoint B: same hash in a software cache",
        ["Treat every match as confirmed compromise.", "Validate provenance and file context, then pivot on signer, path, process lineage, prevalence, and time-bounded host events.", "Block every file from the publisher.", "Publish the hash before checking whether it is stale."],
        1,
        "A hash is a useful lead but needs confidence, recency, provenance, and local context; behavior pivots help distinguish a true threat from a cached artifact.",
        {
          0: "A match alone does not prove execution or impact, especially with medium-confidence stale intelligence.",
          2: "Publisher-wide blocking is disproportionate without evidence and may disrupt legitimate software.",
          3: "Unvalidated sharing can propagate stale or incorrect indicators."
        }
      )
    ]),
    5: session(5, "Blue-team triage and containment", [
      question(
        "Which alert should the lone L1 analyst open first?",
        "A | MEDIUM | 6 failed logins, then success | standard user laptop\nB | HIGH | EDR credential-access behavior | domain controller | response action pending\nC | LOW | approved vulnerability scan | change ticket attached\nD | MEDIUM | DNS anomaly | isolated lab subnet | no endpoint match",
        ["A, because it arrived first.", "B, because asset criticality and credential-access behavior create the highest plausible impact; follow the escalation and containment authority.", "C, because scanners should always be investigated first.", "D, because DNS anomalies are always command-and-control."],
        1,
        "Prioritize by credible impact and asset value, while following authorized response controls for a domain controller.",
        {
          0: "Arrival time alone ignores severity, asset criticality, and evidence of progression.",
          2: "The approved scan has corroborating change context and lower immediate risk.",
          3: "A DNS anomaly is a lead, not proof of command-and-control."
        }
      ),
      question(
        "The EDR agent is offline on a host with a suspicious process tree. What should happen next?",
        "EDR: parent-child chain observed at 02:14Z; agent heartbeat stopped at 02:16Z\nNetwork sensor: host still online | server owner: overnight batch job",
        ["Assume isolation succeeded because the agent stopped reporting.", "Confirm the actual network and host state through independent telemetry, notify the owner, and use the approved containment path while preserving the outage as a visibility gap.", "Reinstall the agent immediately and erase its local queue.", "Close the alert because no new EDR events arrived."],
        1,
        "An offline agent is not proof of isolation. Independent sources and owner coordination establish current state without destroying queued evidence.",
        {
          0: "A heartbeat loss can reflect failure, network interruption, or tampering; it does not confirm containment.",
          2: "Reinstallation can overwrite evidence and alter the host before collection.",
          3: "Loss of telemetry increases uncertainty rather than demonstrating resolution."
        }
      ),
      question(
        "A user reports a suspicious login, but identity logs show a familiar device and a valid passkey. Which next step is most proportionate?",
        "Identity: passkey authentication, known device ID | Session: new mailbox forwarding rule created 3 minutes later | user says they did not create it",
        ["Close as benign because passkey authentication succeeded.", "Preserve identity and mailbox audit records, revoke the affected session through the approved process, and investigate the forwarding-rule change and related actions.", "Disable all workforce sign-ins.", "Delete the forwarding rule and discard its audit event."],
        1,
        "Strong authentication is not conclusive proof of user intent; the unrecognized post-login change warrants targeted containment and evidence preservation.",
        {
          0: "Authentication strength does not explain an action the user denies.",
          2: "A global shutdown is disproportionate before assessing account scope and service impact.",
          3: "Removing the rule may contain risk, but deleting or ignoring the audit record destroys crucial context."
        }
      ),
      question(
        "When should the analyst escalate to L2 rather than continue routine L1 checks?",
        "Two hosts show the same rare process lineage; one is a privileged server; the affected identity has elevated access; scope is still unknown",
        ["After completing every possible L1 checklist item.", "Now, with the shared evidence, affected assets, uncertainty, actions taken, and a specific decision request.", "Only if the user confirms an incident.", "Never; L1 should decide containment alone."],
        1,
        "Privilege, multiple hosts, and uncertain scope meet a reasonable escalation threshold; a concise evidence-led handoff speeds safe decisions.",
        {
          0: "Waiting for exhaustive checks can delay response when impact and privilege are already elevated.",
          2: "A user report is one evidence source, not a prerequisite for escalation.",
          3: "Containment authority and role boundaries should follow the incident plan."
        }
      )
    ]),
    6: session(6, "SIEM query reasoning", [
      question(
        "A 15-minute search returns 37 failures and one success. Which next query refinement best tests whether they are related?",
        "Data fields: user, src_ip, host, event_time_utc, event_id | some VPN events have a shared NAT address",
        ["Group only by src_ip and label every match as one actor.", "Correlate by normalized user, source context, host, and ordered time window; account for NAT and check the successful session's later actions.", "Increase the time range to 90 days without narrowing.", "Count all failures globally and compare the total with yesterday."],
        1,
        "Multi-field, ordered correlation tests the hypothesis while avoiding a false merge of users sharing an egress address.",
        {
          0: "NAT can make unrelated users share an address, so IP-only grouping overstates linkage.",
          2: "A much wider unbounded range increases noise and does not strengthen the immediate sequence.",
          3: "A global count loses the user, source, and temporal relationships needed to assess the success."
        }
      ),
      question(
        "A SPL-style search shows 120 events before aggregation and 8 rows after `stats count by host`. What does this result mean?",
        "Search window=30m | raw events=120 | grouped rows=8 | result column=count",
        ["Only eight events occurred.", "The aggregation returned eight distinct host groups; the counts across those rows should reconcile to the matched raw events if no filtering or sampling changed the set.", "The search engine silently removed 112 malicious events.", "Each host generated exactly 15 events."],
        1,
        "A grouped result's row count is the number of groups, not the number of raw events; inspect the per-group counts and pipeline.",
        {
          0: "The 8 output rows represent groups, not necessarily 8 underlying records.",
          2: "Aggregation is expected behavior and is not evidence of suppression.",
          3: "Distribution can be uneven; the total alone does not imply equal counts."
        }
      ),
      question(
        "A KQL-style join multiplies a sign-in row into 14 matches. Which check should come first?",
        "SignIns: 1 row per event | AssetInventory: 14 historical records for device_id=WS-04\nJoin key=device_id | time predicate absent",
        ["Increase the join timeout.", "Constrain the inventory side to the relevant current record and time context, then validate join cardinality before interpreting results.", "Drop the device_id field.", "Treat the 14 matches as 14 separate sign-ins."],
        1,
        "A one-to-many historical dimension join duplicates the event. Correct the data window and cardinality before drawing conclusions.",
        {
          0: "Timeout affects execution duration, not duplicate matching rows.",
          2: "Removing the key prevents useful correlation and obscures the cause.",
          3: "The source table contains one sign-in; join expansion does not create new authentication events."
        }
      ),
      question(
        "A detection rule's alert volume falls 90% after a parser update. What is the best validation?",
        "Parser v2 renamed `client_ip` to `src_ip`; rule still filters `client_ip`; ingestion volume is unchanged",
        ["Assume the threat disappeared.", "Inspect parsed field availability and rule test events, update the field mapping or rule, then compare known-positive and benign samples.", "Increase the alert threshold.", "Disable the parser so the old rule works."],
        1,
        "The field mismatch explains a likely coverage regression. Validate the parser and rule on labelled data before changing thresholds.",
        {
          0: "Unchanged ingestion and a renamed field point to detection logic, not necessarily a change in adversary behavior.",
          2: "A higher threshold would further reduce detection and would not repair the missing field.",
          3: "Reverting parsing without impact analysis may break other searches and dashboards."
        }
      )
    ]),
    7: session(7, "Telemetry quality and tool selection", [
      question(
        "EDR reports a file as quarantined, but a second sensor still sees the process. What should the analyst do?",
        "EDR action=quarantine reported success at 16:20Z | Network sensor: process continues outbound at 16:23Z | host=WS-31",
        ["Trust the EDR success message and close.", "Verify the action scope and current process state with independent telemetry; preserve events and escalate if execution continues.", "Run another quarantine repeatedly without checking.", "Disable the network sensor."],
        1,
        "A success response may refer to a file, not a running process or every copy. Verify state independently and avoid blind repeated actions.",
        {
          0: "The independent sensor conflicts with the success status and needs reconciliation.",
          2: "Repeated action without verifying target and outcome can obscure state or disrupt work.",
          3: "Disabling corroborating telemetry removes visibility rather than resolving the conflict."
        }
      ),
      question(
        "The malware sandbox and endpoint disagree about a file's risk. Which evidence is most useful to reconcile?",
        "Sandbox: suspicious behavior in isolated detonation | Endpoint: signed binary path under managed updater | hash prevalence high | file timestamp differs from change window",
        ["The sandbox score alone.", "Compare exact file hash and signer, acquisition path, parent process, version, prevalence, and approved update record; repeat analysis on a verified sample if needed.", "The endpoint label alone.", "Upload the file to an unapproved public service."],
        1,
        "Different samples or versions can explain the disagreement. Establish identity and provenance before deciding, and use approved analysis handling.",
        {
          0: "A score is a signal, not a complete verdict; sample identity and context matter.",
          2: "A managed path and signature do not prove the exact file is expected or unmodified.",
          3: "Public upload may disclose sensitive material and bypass evidence-handling policy."
        }
      ),
      question(
        "A log source is delayed by 40 minutes during a live investigation. How should the dashboard represent it?",
        "Collector status=delayed | last_event=40m ago | pipeline queue depth rising | source host still reachable",
        ["Green, because data is still arriving.", "Show delayed/degraded status with the last-event time and queue condition; do not treat the absence of recent events as clean.", "Red and automatically declare an incident on every monitored host.", "Hide the source from the dashboard."],
        1,
        "Freshness is part of evidence quality. A visible delay prevents analysts from mistaking stale telemetry for a quiet environment.",
        {
          0: "Some data arriving does not mean the feed meets its freshness objective.",
          2: "A collector delay is a monitoring issue, not proof of compromise across all hosts.",
          3: "Hiding the source creates a dangerous blind spot."
        }
      ),
      question(
        "When is an enrichment result useful enough to influence priority?",
        "Threat feed: medium confidence, observed 110 days ago | internal DNS match=1 | endpoint corroboration=none | asset criticality=high",
        ["Use the feed label as a confirmed verdict.", "Use it as one contextual signal, record provenance/age, and seek fresh endpoint or network corroboration before escalating the confidence.", "Discard the event because confidence is not high.", "Block the entire hosting provider."],
        1,
        "The high-value asset warrants review, while stale medium-confidence intelligence should remain a lead rather than a verdict.",
        {
          0: "A feed score does not prove the current domain is malicious or that the host is compromised.",
          2: "Low confidence reduces certainty but does not make a relevant asset event irrelevant.",
          3: "Provider-wide blocking is disproportionate and unsupported by one old indicator."
        }
      )
    ]),
    8: session(8, "Analyst interview casework", [
      question(
        "A hiring panel asks whether a suspicious login was a breach. You have one anomalous sign-in and no confirmed action. Which answer is strongest?",
        "Identity record: successful sign-in from new device | MFA=passkey | no privileged action found in available 20-minute window | user not yet reached",
        ["Yes; any new device is a breach.", "State the observed sign-in, explain what the available window does and does not show, and name the evidence and owner needed to determine impact.", "No; passkeys make account misuse impossible.", "Refuse to answer until every log source is collected."],
        1,
        "A strong analyst communicates facts, limits, and next steps without overstating or delaying all useful communication.",
        {
          0: "A new device is anomalous context, not proof of unauthorized access or impact.",
          2: "Passkeys reduce phishing risk but do not make misuse or session theft impossible.",
          3: "You can give a qualified update while clearly stating that collection is incomplete."
        }
      ),
      question(
        "Two incidents compete for your attention: a low-confidence alert on a critical server and a confirmed malware detection on a test laptop. How do you explain prioritization?",
        "Server: anomalous privileged activity, impact unknown, business owner=available | laptop: confirmed sample, isolated lab VLAN, no production route",
        ["Always take the confirmed malware first.", "Compare credible impact, asset value, containment state, confidence, and available owners; immediately escalate the server risk while ensuring the isolated malware case remains assigned.", "Close the server alert because confidence is low.", "Handle whichever case is easier."],
        1,
        "Priority is a risk decision, not a severity label or convenience choice; both cases retain ownership and proportionate action.",
        {
          0: "Confirmation matters, but an isolated lab host may have lower current impact than a privileged production server.",
          2: "Low confidence should prompt validation, not automatic closure when the asset is critical.",
          3: "Ease of work is not a defensible risk criterion."
        }
      ),
      question(
        "A teammate wants to paste an entire incident log into a public chat to get help. What is the best response?",
        "Log contains user names, internal hostnames, tokens in URLs, and fictional-looking external indicators",
        ["Allow it because external indicators are public.", "Use the approved internal collaboration path; minimize and redact sensitive fields, preserve the original securely, and confirm sharing authorization.", "Delete the original log before sharing.", "Replace only the hostnames and send the rest."],
        1,
        "Logs can contain credentials and personal or internal data. Share only through approved channels with minimization and evidence integrity preserved.",
        {
          0: "Public indicators do not make the rest of the log safe to disclose.",
          2: "Deleting the source harms evidence integrity and may violate retention requirements.",
          3: "Tokens, user details, and URLs may remain sensitive even if hostnames are changed."
        }
      ),
      question(
        "A manager asks for a one-sentence executive update during an active investigation. Which format is best?",
        "Verified: one account accessed a restricted portal; sessions revoked; scope review ongoing; no confirmed download; next update due 30 minutes",
        ["A long list of every raw event.", "Verified impact, containment, uncertainty, and next update in plain language.", "A definitive claim that data was stolen.", "No update until the investigation is complete."],
        1,
        "Decision-makers need concise facts, action, open uncertainty, and a predictable next checkpoint.",
        {
          0: "Raw event detail obscures the decision-relevant status.",
          2: "No download is confirmed, so a theft claim would overstate the evidence.",
          3: "Silence during response can delay business decisions; provide a qualified update."
        }
      )
    ]),
    9: session(9, "Threat-hunting hypothesis and validation", [
      question(
        "Which hunt hypothesis is most testable with the available fields?",
        "Available: process, parent_process, host, user, timestamp, destination, bytes_out | retention=14 days | 3% endpoint sensor gap",
        ["A named actor is inside the network.", "A subset of user workstations may show periodic outbound sessions from an unexpected process; define interval, host scope, and benign software exclusions before searching.", "All outbound HTTPS is malicious.", "The sensor gap proves evasion."],
        1,
        "The hypothesis is behavior-based, bounded, and falsifiable with the available telemetry; it explicitly records a visibility gap.",
        {
          0: "No attribution evidence or unique actor-specific behaviors are provided.",
          2: "HTTPS is common and cannot be treated as malicious without context.",
          3: "A sensor gap may have multiple causes and does not prove deliberate evasion."
        }
      ),
      question(
        "A hunt finds a periodic process on 12 hosts, all with the same signed management agent. What is the best next step?",
        "Interval=300s ± 8s | signer=Corp IT | deployment ticket covers 11 hosts | twelfth host belongs to a different OU",
        ["Close all 12 as benign.", "Compare binary hash/version and deployment scope; validate the out-of-scope host with its owner and retain a narrow detection for unexplained instances.", "Declare a coordinated intrusion.", "Exclude every signed process from future hunts."],
        1,
        "The common agent explains most matches, but the twelfth host is outside approved scope and warrants a targeted check.",
        {
          0: "The ticket does not cover one host, so the apparent match needs scope validation.",
          2: "Shared periodic behavior is not enough to prove coordination or maliciousness.",
          3: "Valid signatures do not establish that every execution is authorized; broad exclusions create blind spots."
        }
      ),
      question(
        "A hunt query returns no matches. What is the best way to report the result?",
        "Search window=14 days | endpoint process table has 3% collection gap | query tested against a known-positive sample successfully",
        ["No threat exists.", "No matching behavior was found in the searched data and interval; report the tested query, coverage gap, and remaining evidence limits.", "The query is useless because it found nothing.", "Extend the hunt to all historical data without a hypothesis."],
        1,
        "A negative result is bounded by the query, data coverage, and time window; stating those limits prevents false assurance.",
        {
          0: "A clean search cannot prove absence beyond the available telemetry and time range.",
          2: "A validated query can return no matches and still answer the hypothesis.",
          3: "Unbounded searching increases cost and noise without a defined question."
        }
      ),
      question(
        "Which outcome best turns a successful hunt into durable detection?",
        "Hunt result: rare executable launched by office software on two hosts; one approved document-conversion workflow explains both",
        ["Create an alert for every office child process.", "Document the expected workflow, identify a discriminating process/signature/context combination, test against positive and benign samples, and assign an owner for tuning.", "Keep the hunt private so no one can challenge it.", "Block all office software."],
        1,
        "A durable analytic should detect the behavior while accounting for the approved workflow and being tested against both classes.",
        {
          0: "A broad parent-child rule may create excessive false positives and alert fatigue.",
          2: "Peer review and clear ownership improve detection quality and maintainability.",
          3: "Blocking a whole productivity suite is disproportionate to the evidence."
        }
      )
    ]),
    10: session(10, "Incident response authority and evidence", [
      question(
        "A suspected ransomware event affects a shared file server. Which first action is most defensible?",
        "EDR: rapid file changes on FS-03 | 40 departments depend on the share | backup status unknown | no confirmed encryption of the backup tier",
        ["Shut down every server in the data center.", "Notify the incident lead and service owner, preserve volatile and central evidence, and use the approved containment procedure to limit spread while assessing recovery dependencies.", "Restore last night's backup immediately.", "Delete the suspected process and clear temporary files."],
        1,
        "This balances containment, evidence, and service continuity; the designated authority can select a scoped isolation and recovery path.",
        {
          0: "A site-wide shutdown is highly disruptive and unsupported without understanding scope.",
          2: "Restoring before scoping can overwrite evidence or reintroduce a compromised state.",
          3: "Cleanup can destroy evidence and does not establish whether other systems are affected."
        }
      ),
      question(
        "A responder needs to isolate a payment server, but the service owner is unreachable. What determines whether they may proceed?",
        "Response plan: emergency isolation delegated for active spread | current telemetry: suspicious process, no confirmed lateral movement | next business transaction in 10 minutes",
        ["The analyst's personal preference.", "The incident plan's authority threshold, evidence of imminent harm, service impact, and escalation fallback; record the decision and reassess.", "A rule that critical services must never be isolated.", "A rule that every alert requires isolation."],
        1,
        "Predefined emergency authority and evidence allow proportionate action while documenting business impact and the reason for acting or waiting.",
        {
          0: "Personal preference is not an accountable response authority.",
          2: "A blanket prohibition can permit active spread; criticality informs the plan but does not eliminate containment options.",
          3: "Automatic isolation for every alert ignores confidence, scope, and operational risk."
        }
      ),
      question(
        "Which statement correctly describes chain of custody?",
        "Evidence disk image copied for analysis | source device remains sealed | hash recorded at acquisition and analyst handoff",
        ["The hash proves who created the original file.", "The hash supports integrity comparison; custody records document who handled the evidence, when, why, and how.", "A matching hash proves the incident was malicious.", "A spreadsheet of names is enough even without timestamps or identifiers."],
        1,
        "Integrity hashes and custody records serve related but distinct purposes; neither independently proves intent or authorship.",
        {
          0: "A hash identifies content integrity, not the person who created it.",
          2: "A hash does not classify behavior or establish malicious intent.",
          3: "Without timestamps, evidence identifiers, and transfer purpose, the record is incomplete."
        }
      ),
      question(
        "At what point should recovery be declared complete?",
        "Systems restored from backup | authentication and monitoring not yet validated | business owner has not tested a critical workflow",
        ["As soon as servers respond to ping.", "After technical checks, security monitoring, data-integrity validation, and business-owner confirmation meet the approved recovery criteria.", "After the backup job reports success.", "When the incident lead runs out of time."],
        1,
        "Recovery is service restoration against agreed criteria, including integrity, security visibility, and business validation.",
        {
          0: "Network reachability does not prove the service or its data is usable and safe.",
          2: "A successful backup job does not prove the restore or business workflow works.",
          3: "Time pressure does not replace defined recovery evidence and accountable sign-off."
        }
      )
    ]),
    11: session(11, "Detection engineering and rule quality", [
      question(
        "A Sigma-style rule matches 18 benign inventory jobs and one suspicious event. What should be changed first?",
        "Selection: process creation | current fields: Image, ParentImage, User, CommandLine, Signed\nBenign jobs: signed inventory agent, fixed path, approved task window\nSuspicious event: same parent class, unsigned image, unusual user",
        ["Add a global exclusion for the parent process.", "Use validated context that separates the approved signer/path/task window from the suspicious image and user; replay labelled positive and benign events.", "Increase severity to Critical.", "Remove the process-creation condition."],
        1,
        "A discriminating, evidence-backed condition reduces false positives while preserving the true event; replay tests verify both sides.",
        {
          0: "A parent-wide exclusion would hide the suspicious event that shares the parent class.",
          2: "Severity changes prioritization, not detection precision.",
          3: "Removing the core behavior condition would reduce coverage without addressing the benign subset."
        }
      ),
      question(
        "A detection uses `Image|endswith: powershell.exe` and misses a renamed binary. Which assessment is best?",
        "Known event: image path ends in `pwsh.exe` | signer=Microsoft | parent=approved updater | command line includes a policy-approved script",
        ["Add every possible executable name to the rule and alert on all of them.", "Revisit the detection objective: combine process identity with parent, signer, command context, and expected policy, then test renamed and benign cases.", "Disable process logging.", "Change `endswith` to a wildcard that matches every image."],
        1,
        "A filename-only predicate is brittle. The rule should model the behavior and relevant context, then be validated against alternate names and normal activity.",
        {
          0: "An unbounded name list is hard to maintain and may increase noise without capturing intent.",
          2: "Removing telemetry eliminates the evidence needed for detection engineering.",
          3: "A catch-all image wildcard destroys the rule's selectivity."
        }
      ),
      question(
        "A YARA rule matches a clean vendor installer because it contains one common string. What is the strongest correction?",
        "Rule logic: one generic string is sufficient | clean installer and labelled training sample both match | two rarer family-specific strings are available",
        ["Keep the rule and raise its priority.", "Require a more discriminating combination of stable family-specific features, test against a clean corpus, and document the rule's scope.", "Add the vendor name as a match condition.", "Remove the clean installer from the test set."],
        1,
        "A stronger conjunction and clean-corpus testing reduce false positives while documenting the intended sample family.",
        {
          0: "Priority does not change match precision.",
          2: "A vendor name can be shared by legitimate and malicious files and may create brittle matching.",
          3: "Removing a known false positive hides a rule-quality problem instead of fixing it."
        }
      ),
      question(
        "A rule test reports zero matches on all 20 events. What should the author verify before revising the logic?",
        "Test file parsed successfully | event field names use `process_path` and `parent_process_path` | rule refers to `Image` and `ParentImage`",
        ["Assume the sample contains no relevant behavior.", "Check the normalized field mapping and rule translation, then test one known-positive event and one benign event.", "Broaden the rule to match any event.", "Delete the test corpus."],
        1,
        "A schema mismatch can explain zero matches. Verify field translation with labelled cases before changing detection breadth.",
        {
          0: "A successful parse does not prove that the rule fields exist in the test schema.",
          2: "A catch-all rule produces noise and does not answer whether the intended behavior is detected.",
          3: "Removing the corpus eliminates reproducible validation."
        }
      )
    ]),
    12: session(12, "GRC evidence and risk decisions", [
      question(
        "An auditor finds a signed policy but no operating evidence for the sampled quarter. What is the most accurate finding?",
        "Policy: approved and current | sample: 8 privileged access reviews | completed records: 5 | 3 have no reviewer or date",
        ["The control operated effectively because the policy exists.", "The design is documented, but operating effectiveness is not fully evidenced for the sample; quantify the gap and request corroborating records.", "The control never existed.", "All privileged access is unauthorized."],
        1,
        "A documented design does not establish that the control operated. The evidence supports a scoped sample gap, not a universal conclusion.",
        {
          0: "Policies describe expectations; they do not prove execution for the sampled period.",
          2: "The policy establishes that a control was designed, even though the sample lacks complete operating evidence.",
          3: "Missing review records do not prove every privilege was unauthorized."
        }
      ),
      question(
        "A vendor's security questionnaire says backups are immutable. What evidence should support reliance on that claim?",
        "Service supports regulated records | contract has no recovery metric | questionnaire completed 14 months ago",
        ["The questionnaire answer alone.", "Current technical evidence and a recent restore-test result, plus contractual scope, recovery targets, shared responsibilities, and an accountable owner.", "A sales presentation.", "A vendor logo on the trust page."],
        1,
        "Third-party assurance should be current, scoped, testable, and tied to the service and recovery obligations actually used.",
        {
          0: "A self-attestation is useful input but is stale and lacks evidence or contractual context.",
          2: "A presentation is not independent operating evidence.",
          3: "Branding does not demonstrate backup isolation or recoverability."
        }
      ),
      question(
        "A control failed for one month, but the owner says there was no incident. How should risk be assessed?",
        "Control: daily privileged access review | outage: 31 days | no misuse detected in available logs | logging coverage=92%",
        ["Close with no risk because no misuse was found.", "Record the control failure and exposure window, assess affected privileges and monitoring limits, assign remediation and residual-risk ownership, and avoid claiming either compromise or zero impact.", "Declare a confirmed breach.", "Remove the control from the register."],
        1,
        "A control failure creates exposure even without observed misuse; incomplete logging limits assurance and should be stated.",
        {
          0: "No observed misuse is not conclusive where log coverage is incomplete.",
          2: "The evidence establishes a control gap, not a confirmed breach.",
          3: "Removing the control record would conceal rather than manage the risk."
        }
      ),
      question(
        "A risk owner asks to accept an overdue high risk without an expiry date. Which response is most appropriate?",
        "Risk: internet-facing unsupported component | mitigation: partial network restriction | remediation: vendor migration not scheduled",
        ["Approve the request because the owner asked.", "Require a documented rationale, residual-risk assessment, accountable authority, compensating controls, expiry/review date, and a funded remediation milestone.", "Reject every exception automatically.", "Close the risk because a restriction exists."],
        1,
        "A bounded exception makes residual risk visible and reviewable while preserving an accountable path to remediation.",
        {
          0: "A request alone does not demonstrate authority, mitigation, or time-bounded acceptance.",
          2: "Automatic rejection ignores context and may prevent legitimate, controlled continuity decisions.",
          3: "A partial restriction reduces but does not eliminate exposure or the underlying unsupported component."
        }
      )
    ])
  };
})();

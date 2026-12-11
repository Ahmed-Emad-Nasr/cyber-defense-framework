(function () {
  var mk = window.__mkCase;
  if (!mk) return;
  var cases = [
    {
      id: "ADV01", title: "A new mailbox rule after an unusual sign-in", lead: "Tier 2 identity investigation. Authentication succeeded, but the user denies the follow-up change.",
      src: "Identity · mailbox audit", rule: "ID-430 Unusual sign-in followed by forwarding-rule creation", sev: "HIGH", time: "2027-06-12 10:04:00 UTC", host: "M365 · tenant training.example", user: "CORP\\m.amin",
      al: [["SIGN-IN", "Passkey accepted · new device · 09:58Z"], ["ACTION", "Inbox rule created · forward to archive@outside.example · 10:01Z"], ["USER", "Reports no activity on the new device"], ["DOWNLOAD", "No download event in available audit window"]],
      hl: [5, 6, 7, 8], obs: [["IDENTITY", "New device session", "Strong authentication, context not recognized"], ["MAILBOX", "Forwarding rule", "Created three minutes after sign-in"], ["AUDIT", "No download event", "Coverage is delayed by 20 minutes"]],
      tasks: ["What is confirmed, and what remains uncertain?", "Which evidence and account actions should be prioritized?", "How would you communicate impact without overclaiming?"],
      vt: "Identity and mailbox audit sequence", vl: "Fictional provider events; UTC.", win: "Identity and mailbox audit", vname: "AUDIT EVENTS", vf: "09:55–10:10 UTC", cols: ["time", "source", "event", "detail"],
      rows: [["09:58:02", "identity", "passkey sign-in", "new device · region differs"], ["10:01:14", "mailbox", "inbox rule created", "forward to archive@outside.example"], ["10:03:00", "user report", "denies sign-in", "helpdesk call logged"], ["10:04:00", "audit", "download events", "feed delayed · last event 09:44Z"]],
      vhl: [0, 1, 2], notice: "An anomalous successful session and an unrecognized forwarding rule are confirmed. No download is confirmed, and the audit feed is stale.", vd: ["TP", "Suspected account/session misuse with mailbox-rule change; data access scope remains unknown"],
      why: "The user denies the session, and an unrecognized mailbox rule followed immediately. Passkey success does not establish user intent; delayed audit coverage prevents a no-impact conclusion.",
      path: [["PRESERVE", "Retain identity, mailbox, and device audit records with their source timestamps."], ["CONTAIN", "Revoke the affected session and remove the rule through the approved response process."], ["VERIFY", "Confirm the user's known device and account recovery status through a trusted channel."], ["SCOPE", "Review mailbox access, rule changes, forwarding, and audit events after the feed catches up."], ["ESCALATE", "Notify the identity owner and incident lead; state that downloads are not confirmed, not that none occurred."], ["RECOVER", "Require re-authentication and monitor for re-created rules or new sessions."]],
      ttp: [["T1078", "Defense Evasion", "Valid Accounts", 1], ["T1098", "Persistence", "Account Manipulation", 1]],
      lesson: "A valid authentication event can still be unauthorized. Report the audit delay as a visibility gap, not as evidence that no data was accessed.",
      ar: "المؤكد هو تسجيل دخول بسياق غير معتاد وإنشاء قاعدة تحويل لا يعرفها المستخدم. لا يوجد تنزيل مؤكد، لكن سجل التدقيق متأخر؛ لذلك لا نستنتج عدم الوصول للبيانات.",
      cat: "Identity & Cloud", tier: 2, n: 21, rawsrc: "Identity and mailbox audit", raw: ["09:58Z sign-in result=success auth=passkey device=new", "10:01Z mailbox rule=created forward=archive@outside.example", "10:03Z user_report=denies session", "10:04Z audit_freshness=20m delayed"],
      v2t: "Raw audit timeline", v2l: "Fictional training records.", tags: ["L2", "Identity", "Cloud", "Audit"]
    },
    {
      id: "ADV02", title: "A restored server with an incomplete evidence trail", lead: "Tier 3 / DFIR. A service was restored before the incident lead received the acquisition notes.", 
      src: "DFIR · collection review", rule: "DFIR-021 Evidence continuity and recovery validation", sev: "HIGH", time: "2027-06-12 13:15:00 UTC", host: "APP-07 · 10.20.4.27", user: "Service owner: Applications",
      al: [["EVENT", "Unexpected service restart · 12:44Z"], ["EDR", "Last heartbeat · 12:42Z"], ["RESTORE", "Backup image started · 13:03Z"], ["HANDOFF", "No acquisition hash or operator noted in ticket"]],
      hl: [5, 6, 7, 8], obs: [["HOST", "APP-07", "Application tier · owner identified"], ["TIMELINE", "Restart then restore", "Local log gap spans 12:42–13:05Z"], ["EVIDENCE", "Handoff incomplete", "Hash and operator metadata absent"]],
      tasks: ["Which facts can still be reported confidently?", "What should be collected or documented now?", "What must be validated before declaring recovery complete?"],
      vt: "Recovery and collection timeline", vl: "Endpoint, backup, and ticket records.", win: "DFIR · APP-07", vname: "RECOVERY RECORDS", vf: "12:35–13:15 UTC", cols: ["time", "source", "event", "evidence"],
      rows: [["12:42:00", "EDR", "last heartbeat", "source timestamp retained"], ["12:44:10", "system", "unexpected restart", "reason not yet verified"], ["13:03:00", "backup", "restore started", "operator field blank"], ["13:15:00", "ticket", "handoff reviewed", "no hash / acquisition notes"]],
      vhl: [1, 2, 3], notice: "A restart and restore are confirmed; their cause and full pre-restore state are not. The evidence handoff is incomplete, but available central records remain useful.", vd: ["TP", "DFIR process gap requiring evidence reconciliation; compromise is not established by the gap alone"],
      why: "The missing hash and operator reduce confidence in evidence continuity; they do not prove deliberate tampering. Preserve remaining central records, document the gap, and validate the recovered service against defined criteria.",
      path: [["PRESERVE", "Secure central EDR, identity, proxy, backup, and ticket records before retention expires."], ["DOCUMENT", "Record who performed the restore, when, which image was used, and any source hashes that can still be verified."], ["TIMELINE", "Normalize source times while preserving originals and note the local logging gap."], ["VERIFY", "Have the service owner test critical workflows and validate data integrity."], ["MONITOR", "Confirm endpoint and security telemetry are healthy before returning to normal operations."], ["REPORT", "Separate established events, unknown cause, and collection limitations in the incident record."]],
      ttp: [["T1562", "Defense Evasion", "Impair Defenses", 0]],
      lesson: "An evidence-handling gap is a limitation to disclose and remediate, not proof of malicious activity. Recovery needs technical and business validation.",
      ar: "إعادة تشغيل الخادم والاستعادة مثبتتان، لكن السبب وحالة النظام قبل الاستعادة غير محسومين. نقص بيانات التسليم لا يثبت العبث؛ نحفظ السجلات المركزية ونوثق الفجوة ونتحقق من الخدمة قبل إعلان التعافي.",
      cat: "DFIR & Incident Response", tier: 3, n: 22, rawsrc: "Recovery records", raw: ["12:42Z EDR heartbeat ended", "12:44Z APP-07 restart observed", "13:03Z backup restore started; operator field absent", "13:15Z evidence handoff reviewed; hash field absent"],
      v2t: "Recovery and handoff log", v2l: "Fictional evidence records.", tags: ["L3", "DFIR", "Evidence", "Recovery"]
    },
    {
      id: "ADV03", title: "Public access on a restricted data bucket", lead: "Tier 2 cloud response. A policy change exposed a production export bucket; one external read is visible.", 
      src: "Cloud audit · storage policy", rule: "CLOUD-330 Public-read policy changed on restricted bucket", sev: "CRITICAL", time: "2027-06-12 15:20:00 UTC", host: "cloud · exports-prod", user: "CORP\\d.mahfouz (Engineering)",
      al: [["CHANGE", "Public read enabled · 15:02Z"], ["DATA", "Restricted customer export files present"], ["ACCESS", "One external object read · 15:11Z"], ["TICKET", "No approved change found in current records"]],
      hl: [5, 6, 7, 8], obs: [["BUCKET", "exports-prod", "Restricted classification"], ["POLICY", "Public read", "Enabled for 9 minutes before detection"], ["AUDIT", "External object read", "One object event; full scope still under review"]],
      tasks: ["What is the immediate exposure and the confirmed access?", "Which containment and preservation steps come first?", "Who should assess notification and contractual obligations?"],
      vt: "Storage policy and access events", vl: "Fictional cloud audit records.", win: "Cloud audit · exports-prod", vname: "CLOUD EVENTS", vf: "15:00–15:20 UTC", cols: ["time", "actor", "event", "detail"],
      rows: [["15:02:09", "d.mahfouz", "policy changed", "public read enabled"], ["15:02:10", "cloud", "classification", "restricted customer exports"], ["15:11:44", "external principal", "object read", "one object event recorded"], ["15:20:00", "monitor", "alert", "no approved change matched"]],
      vhl: [0, 2, 3], notice: "The bucket was publicly readable and one external object read is logged. The complete exposure window and affected object scope need verification.", vd: ["TP", "Confirmed public exposure with at least one external read; broader data impact is under investigation"],
      why: "At-rest encryption does not prevent public reads. Remove public access using the approved emergency control, preserve policy and access history, and involve the data owner and privacy/legal contacts for impact decisions.",
      path: [["CONTAIN", "Disable public access using the approved emergency control and verify effective policy."], ["PRESERVE", "Export policy history, object-level access events, and relevant identity records."], ["SCOPE", "Identify exposed objects, access window, external reads, and any downstream copies."], ["OWNER", "Notify the data owner and incident lead; involve privacy/legal per policy."], ["REMEDIATE", "Review least-privilege access and guardrails; validate policy protections."], ["REPORT", "Distinguish confirmed object reads from possible exposure and follow notification criteria."]],
      ttp: [["T1530", "Collection", "Data from Cloud Storage Object", 1]],
      lesson: "Public access is an exposure even if only one object read is currently visible. Do not equate encryption at rest with access control.",
      ar: "تم تفعيل القراءة العامة على حاوية بيانات مقيدة، وسُجلت قراءة خارجية واحدة. نقفل الوصول ونحفظ سجل السياسة والقراءات ونحدد النطاق مع مالك البيانات والخصوصية.",
      cat: "Cloud & Data Protection", tier: 2, n: 23, rawsrc: "Cloud audit", raw: ["15:02Z actor=d.mahfouz event=policy-change access=public-read", "15:02Z bucket=exports-prod classification=restricted", "15:11Z principal=external event=object-read count=1", "15:20Z alert=CLOUD-330 approved-change=none-found"],
      v2t: "Cloud audit records", v2l: "Fictional training records.", tags: ["L2", "Cloud", "GRC", "Data"]
    },
    {
      id: "ADV04", title: "A scheduled review with missing evidence", lead: "GRC / L2 handoff. A control is documented, but three sampled access reviews lack dated approvals.", 
      src: "GRC · control evidence review", rule: "GRC-AC-04 Quarterly privileged access review evidence incomplete", sev: "MEDIUM", time: "2027-06-13 09:00:00 UTC", host: "Control AC-04 · privileged access", user: "Control owner: Identity Operations",
      al: [["CONTROL", "Quarterly privileged access review"], ["SAMPLE", "8 privileged accounts sampled"], ["EVIDENCE", "5 dated approvals; 3 records missing reviewer/date"], ["IMPACT", "No misuse identified in available logs; coverage is 92%"]],
      hl: [5, 6, 7, 8], obs: [["DESIGN", "Current approved policy", "Control is documented"], ["OPERATION", "Sample 5/8 complete", "Three records do not show review execution"], ["MONITORING", "92% log coverage", "Absence of misuse is not conclusive"]],
      tasks: ["Does the evidence support design effectiveness, operating effectiveness, or both?", "What additional evidence and scope checks are appropriate?", "How should the risk owner document remediation or an exception?"],
      vt: "Control sample and supporting records", vl: "Fictional GRC training evidence.", win: "GRC · AC-04", vname: "SAMPLE EVIDENCE", vf: "Quarterly review", cols: ["record", "reviewer", "date", "status"],
      rows: [["PA-01", "Identity Ops", "2027-03-20", "complete"], ["PA-02", "Identity Ops", "2027-03-20", "complete"], ["PA-03", "Identity Ops", "—", "missing approval"], ["PA-04", "—", "—", "no dated evidence"]],
      vhl: [2, 3], notice: "The control design is documented, but evidence is incomplete for 3 of 8 sampled accounts. Available logs show no misuse but have a 8% coverage gap.", vd: ["TP", "Control evidence deficiency; no confirmed account misuse"],
      why: "The sample supports a scoped operating-evidence gap, not a claim that every account is unauthorized or that no incident occurred. Record the sample, limitations, accountable owner, and remediation milestone.",
      path: [["SCOPE", "Confirm the population, sample period, and privileged-account criteria."], ["REQUEST", "Seek dated review records or independent corroborating evidence for the three items."], ["ASSESS", "Evaluate access appropriateness and the 8% monitoring gap without inferring compromise."], ["OWNER", "Assign an accountable control owner and remediation date."], ["EXCEPTION", "If needed, document residual risk, compensating controls, approver, expiry, and review trigger."], ["VERIFY", "Retest a later sample and confirm evidence is retained."]],
      ttp: [],
      lesson: "A signed policy demonstrates control design, not that every scheduled review operated. Phrase findings to match the sample and evidence limits.",
      ar: "السياسة المعتمدة تثبت تصميم الضابط، لكن 3 من 8 مراجعات لا تحتوي على موافقة مؤرخة. نسجل فجوة تشغيل محددة ولا نستنتج اختراقاً أو سلامة كاملة.",
      cat: "GRC & Assurance", tier: 2, n: 24, rawsrc: "GRC evidence sample", raw: ["AC-04 population=privileged accounts period=quarterly", "sample=8 records dated approvals=5", "records missing reviewer or date=3", "available misuse events=0 logging coverage=92%"],
      v2t: "Control sample summary", v2l: "Fictional audit training data.", tags: ["GRC", "L2", "Audit", "Evidence"]
    }
  ];
  window.CD_CASES.push.apply(window.CD_CASES, cases.map(function (c) { return mk(c); }));
})();

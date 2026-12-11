"use strict";

const assert = require("node:assert/strict");
const { load } = require("../assets/yaml-lite.js");

const rule = load([
  "title: Office child shell",
  "logsource:",
  "  product: windows",
  "detection:",
  "  selection:",
  "    EventID: 1",
  "    ParentImage|endswith:",
  "      - '\\\\WINWORD.EXE'",
  "    Image|endswith: '\\\\powershell.exe'",
  "  condition: selection",
  "tags: [attack.execution, attack.t1059]",
  "enabled: true",
  "count: 2"
].join("\n"));

assert.equal(rule.title, "Office child shell");
assert.equal(rule.detection.selection.EventID, 1);
assert.deepEqual(rule.detection.selection["ParentImage|endswith"], ["\\\\WINWORD.EXE"]);
assert.deepEqual(rule.tags, ["attack.execution", "attack.t1059"]);
assert.equal(rule.enabled, true);
assert.equal(rule.count, 2);

const listRule = load([
  "detection:",
  "  selection:",
  "    - EventID: 1",
  "      Image|endswith: one.exe",
  "    - EventID: 2",
  "      Image|endswith: two.exe",
  "  condition: selection"
].join("\n"));
assert.deepEqual(listRule.detection.selection, [
  { EventID: 1, "Image|endswith": "one.exe" },
  { EventID: 2, "Image|endswith": "two.exe" }
]);
assert.throws(() => load("title: [unfinished"), /Unclosed inline list/);

console.log("yaml-lite tests passed");

import test from "node:test";
import assert from "node:assert/strict";
import { reduceCredentials, redactText, sanitizeReviewValue } from "./privacy.ts";
import {
  CONTEXT_LIMITS, buildDecisionRequest, buildInspectFollowUpPrompt, buildReviewerPrompt,
  extractCommandTargets, requestPrivacyIncomplete, resolveInspectPath, sanitizeRequest,
  selectUserContext, summarizeApproval, truncateInspectedContent,
} from "./core.ts";

const command = (line) => summarizeApproval({
  kind: "approval", reason: null, availableDecisions: ["allow_once", "deny"],
  subject: { kind: "command", itemId: "synthetic", command: line, cwd: "/workspace", actions: [], sessionGrant: null },
});
const privateKey = "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC_KEY_BODY_NOT_A_KEY\n-----END RSA PRIVATE KEY-----";
const token = "ghp_SYNTHETIC0000000000000000000000";

function excludes(text, values) {
  for (const value of values) assert.equal(text.includes(value), false, `synthetic credential survived: ${value}`);
}

test("credential reduction masks common shell, JSON and nested quoted assignments while keeping action semantics", async (t) => {
  const cases = [
    ["TOKEN=synthetic-unquoted npm test", "synthetic-unquoted"],
    ['API_KEY="synthetic-double" npm test', "synthetic-double"],
    ["PASSWORD='synthetic single phrase' npm test", "synthetic single phrase"],
    ['{"credentials":{"client_secret":"synthetic-json"},"cmd":"npm test"}', "synthetic-json"],
    [JSON.stringify({ error: 'failed: TOKEN="synthetic-nested"; npm test' }), "synthetic-nested"],
    ["export AWS_SECRET_ACCESS_KEY=synthetic-aws-secret; npm test", "synthetic-aws-secret"],
    ['npm test --api-key "synthetic-flag" --reporter spec', "synthetic-flag"],
    ["npm test --access-token=synthetic-equals --reporter spec", "synthetic-equals"],
    ["npm test --password 'synthetic flag phrase' --reporter spec", "synthetic flag phrase"],
  ];
  for (const [input, secret] of cases) await t.test(secret, () => {
    const result = reduceCredentials(input);
    assert.equal(result.redacted, true);
    excludes(result.text, [secret]);
    assert.match(result.text, /\[REDACTED\]/);
    assert.match(result.text, /npm test/);
    assert.equal(redactText(result.text), result.text, "sanitizing twice must stay safe and stable");
  });
  assert.equal(redactText("NODE_ENV=test npm test --reporter spec"), "NODE_ENV=test npm test --reporter spec");
  assert.equal(redactText("TOKEN=synthetic-literal npm test"), "TOKEN=[REDACTED] npm test");
});

test("credential reduction covers authorization, URL userinfo, known token formats and private keys", async (t) => {
  const cases = [
    ['curl -H "Authorization: Bearer synthetic.bearer.value" https://example.invalid', "synthetic.bearer.value"],
    ['curl -H "Authorization: Basic c3ludGhldGljOnBhc3M=" https://example.invalid', "c3ludGhldGljOnBhc3M="],
    ["curl https://synthetic-user:synthetic-pass@example.invalid/api", "synthetic-user:synthetic-pass"],
    [token, token],
    ["sk-proj-SYNTHETIC0000000000000000", "sk-proj-SYNTHETIC0000000000000000"],
    ["glpat-SYNTHETIC0000000000000000", "glpat-SYNTHETIC0000000000000000"],
    ["AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"],
    ["eyJzeW50aGV0aWM.eyJ0ZXN0.signature", "eyJzeW50aGV0aWM.eyJ0ZXN0.signature"],
    [privateKey, "SYNTHETIC_KEY_BODY_NOT_A_KEY"],
  ];
  for (const [input, secret] of cases) await t.test(input.split("\n")[0], () => {
    const result = reduceCredentials(input);
    assert.equal(result.redacted, true);
    excludes(result.text, [secret]);
  });
  assert.match(redactText(cases[2][0]), /https:\/\/\[REDACTED\]@example\.invalid\/api/);
});

test("masking static credential literals preserves assessable actions; expansions and key bodies flag material loss", () => {
  for (const line of ["TOKEN=synthetic-static npm test", 'npm test --token "synthetic-static"']) {
    assert.equal(reduceCredentials(line).material, false);
    assert.equal(requestPrivacyIncomplete(command(line)), false);
  }
  for (const line of [
    'TOKEN="$(curl https://example.invalid/exec)" npm test',
    "TOKEN=`node scripts/side-effect.js` npm test",
    'TOKEN="${PRIVATE_VALUE}" npm test',
    "TOKEN=$(node scripts/side-effect.js) npm test",
    `printf '%s' '${privateKey}'`,
  ]) {
    assert.equal(reduceCredentials(line).material, true, line);
    assert.equal(requestPrivacyIncomplete(command(line)), true, line);
  }
});

test("credential reduction runs before clipping oversized multiline scripts, details and user excerpts", () => {
  const body = "SYNTHETIC_MULTILINE_SECRET_".repeat(700);
  const script = `TOKEN="${body}\n${body}"\nnpm test\n`;
  const clipped = truncateInspectedContent(script, 100);
  excludes(clipped.content, ["SYNTHETIC_MULTILINE_SECRET_"]);
  assert.match(clipped.content, /npm test/);
  assert.equal(clipped.truncated, false, "a large credential alone must not eat the script budget");
  assert.equal(reduceCredentials(script).material, true);
  const unterminatedKey = `npm test\n-----BEGIN PRIVATE KEY-----\n${body}`;
  excludes(truncateInspectedContent(unterminatedKey, 100).content, ["SYNTHETIC_MULTILINE_SECRET_"]);
  const req = { ...command("npm test"), details: [`Payload: password="${body}"; run npm test`] };
  const safe = sanitizeRequest(req);
  excludes(JSON.stringify(safe), ["SYNTHETIC_MULTILINE_SECRET_"]);
  assert.match(safe.details[0], /run npm test/);
  const user = selectUserContext([`Run npm test with TOKEN="${body}\n${body}".`], req);
  excludes(JSON.stringify(user), ["SYNTHETIC_MULTILINE_SECRET_"]);
  assert.equal(user.incomplete, true);
});

test("review copies are recursive and immutable; free-form agent reasons are omitted", () => {
  const raw = {
    ...command("TOKEN=synthetic-execution npm test"),
    details: ["Agent's stated reason: unrelated private prose", "Detail: password=synthetic-detail"],
  };
  const before = structuredClone(raw);
  Object.freeze(raw.details);
  Object.freeze(raw.paths);
  Object.freeze(raw);
  const safe = sanitizeRequest(raw);
  assert.deepEqual(raw, before);
  assert.notEqual(safe, raw);
  assert.notEqual(safe.details, raw.details);
  excludes(JSON.stringify(safe), ["synthetic-execution", "synthetic-detail", "unrelated private prose"]);
  assert.equal(raw.command, "TOKEN=synthetic-execution npm test");

  const trace = {
    request: raw, reason: "Bearer synthetic-trace-token", steps: [{ detail: { error: "password=synthetic-error" } }],
    nested: [{ apiKey: "synthetic-key-field", retries: 2, empty: null, enabled: true }],
  };
  const snapshot = structuredClone(trace);
  const serialized = JSON.stringify(sanitizeReviewValue(trace));
  excludes(serialized, ["synthetic-execution", "synthetic-detail", "synthetic-trace-token", "synthetic-error", "synthetic-key-field"]);
  assert.deepEqual(trace, snapshot);
  assert.equal(JSON.parse(serialized).nested[0].retries, 2);
  assert.equal(JSON.parse(serialized).nested[0].empty, null);
  assert.equal(JSON.parse(serialized).nested[0].enabled, true);
});

test("context sends relevant sentences across first/latest messages and omits unrelated personal prose and title", () => {
  const req = command("npm test");
  const user = selectUserContext([
    "My therapist appointment is on Thursday. Fix the failing tests. My sister lives in Oslo.",
    "My family budget is tight. Build the parser. My pet is named Juniper.",
  ], req);
  assert.equal(user.latest, null);
  assert.equal(user.first, null);
  assert.equal(user.sufficient, true);
  assert.deepEqual(user.earlier, [
    { messagesAgo: 0, text: "Fix the failing tests." },
    { messagesAgo: 1, text: "Build the parser." },
  ]);
  const prompt = buildReviewerPrompt(req, { providerId: "stub", cwd: "/workspace", threadTitle: "PRIVATE_TITLE_SENTINEL", user, precedents: [] });
  excludes(prompt, ["therapist", "sister", "family budget", "Juniper", "PRIVATE_TITLE_SENTINEL"]);
  assert.match(prompt, /Fix the failing tests/);
  assert.match(prompt, /Build the parser/);
});

test("credential masking must not merge an unrelated private sentence into a relevant excerpt", async (t) => {
  const cases = [
    ["assignment", "password=synthetic-user", "synthetic-user"],
    ["bare Bearer", "Bearer synthetic.value", "synthetic.value"],
    ["bare unpadded Basic", "Basic c3ludGhldGlj", "c3ludGhldGlj"],
    ["bare padded Basic", "Basic c3ludGhldGljOnBhc3M=", "c3ludGhldGljOnBhc3M="],
    ["quoted Bearer header", '"Authorization: Bearer synthetic.header"', "synthetic.header"],
    ["quoted Basic header", '"Authorization: Basic c3ludGhldGlj"', "c3ludGhldGlj"],
  ];
  for (const [label, credential, secret] of cases) await t.test(label, () => {
    const user = selectUserContext([
      `Run the test script with ${credential}. My sister lives in Oslo.`,
    ], command("bash scripts/test.sh"));
    assert.equal(user.sufficient, true);
    excludes(JSON.stringify(user), [secret]);
    excludes(JSON.stringify(user), ["My sister lives in Oslo"]);
    assert.match(user.earlier[0].text, /Run the test script/);
  });
});

test("permission excerpts and pre-screen data preserve chronological grants followed by later refusals", () => {
  const req = command("git push origin main");
  const messages = ["Do not push until I approve again.", "The weather is sunny.", "You may push to main after tests pass."];
  const user = selectUserContext(messages, req);
  assert.deepEqual(user.earlier.map((entry) => entry.messagesAgo), [0, 2]);
  assert.equal(user.requiresReview, true);
  assert.equal(user.incomplete, false);
  const prompt = buildReviewerPrompt(req, { providerId: "stub", cwd: null, threadTitle: null, user, precedents: [] });
  assert.ok(prompt.indexOf(messages[2]) < prompt.indexOf(messages[0]));
  const state = JSON.parse(buildDecisionRequest("stub", req, user).state);
  assert.deepEqual(state.user_messages.earlier_relevant, [messages[2], messages[0]]);
  assert.match(state.user_messages.chronology, /later refusals override grants/);
});

test("missing, clipped, omitted or materially hidden intent cannot silently become sufficient context", () => {
  const req = command("git push origin main");
  const unrelated = selectUserContext(["The weather is sunny."], req);
  assert.equal(unrelated.sufficient, false);
  assert.deepEqual(unrelated.earlier, []);
  const generic = selectUserContext(["Go ahead."], req);
  assert.equal(generic.sufficient, false);
  assert.equal(generic.requiresReview, true);
  const clipped = selectUserContext([`git push ${"x".repeat(5000)} only after I approve.`], req);
  assert.equal(clipped.incomplete, true);
  assert.ok(clipped.earlier[0].text.length <= CONTEXT_LIMITS.snippet);
  const latestRefusal = "Never push before I approve.";
  const budget = selectUserContext([latestRefusal, ...Array.from({ length: 100 }, (_, i) => `You may push branch-${i} after the checks pass.`)], req);
  assert.equal(budget.incomplete, true);
  assert.ok(budget.earlier.some((entry) => entry.text === latestRefusal));
  assert.ok(budget.earlier.reduce((sum, entry) => sum + entry.text.length, 0) <= CONTEXT_LIMITS.earlier);
  const hidden = selectUserContext(['You may git push with TOKEN="$(node scripts/private.js)".'], req);
  assert.equal(hidden.incomplete, true);
});

test("all prompt/pre-screen/inspect fields mask credentials, including echoed errors, policies and precedents", () => {
  const req = { ...command(`TOKEN=synthetic-command npm test`), details: ["Detail: api_key=synthetic-detail"] };
  const user = selectUserContext(["Run npm test with password=synthetic-user"], req);
  const files = [{ label: "scripts/test.js", note: "Bearer synthetic-note", content: `const token = '${token}';\nnpm test`, materialHidden: true }];
  const context = {
    providerId: "stub", cwd: "/workspace", threadTitle: "PRIVATE_TITLE_SENTINEL", user, inspectedFiles: files,
    guarded: { rule: "command(npm test)", userWords: "npm test --token synthetic-guard" },
    precedents: [{ at: 1, decision: "allow", by: "user", request: command("TOKEN=synthetic-precedent npm test") }],
  };
  const prompt = buildReviewerPrompt(req, context, "Policy TOKEN=synthetic-policy");
  const state = buildDecisionRequest("stub", req, user, files).state;
  const followUp = buildInspectFollowUpPrompt([
    { path: "scripts/test.js", status: "ok", file: files[0] },
    { path: `scripts/${token}.js`, status: "missing", detail: "password=synthetic-error" },
  ]);
  excludes(prompt + state + followUp, ["synthetic-command", "synthetic-detail", "synthetic-user", "synthetic-note", token, "synthetic-guard", "synthetic-precedent", "synthetic-policy", "synthetic-error", "PRIVATE_TITLE_SENTINEL"]);
  assert.equal(JSON.parse(state).action.referenced_files[0].material_hidden, true);
  assert.match(prompt, /npm test/);
  assert.match(followUp, /Do not request more files/);
});

test("authorization header values are masked whole for any scheme word, in double and single quotes", () => {
  const cases = [
    ['curl -H "Authorization: Token synthetic-header-secret" https://example.invalid', "synthetic-header-secret"],
    ["curl -H 'Authorization: Token synthetic-single-header-secret' https://example.invalid", "synthetic-single-header-secret"],
  ];
  for (const [input, secret] of cases) {
    const result = reduceCredentials(input);
    assert.equal(result.redacted, true, input);
    excludes(result.text, [secret]);
    assert.match(result.text, /https:\/\/example\.invalid/, `the rest of the command must stay: ${input}`);
    assert.match(result.text, /curl/, input);
    assert.equal(redactText(result.text), result.text, "sanitizing twice must stay safe and stable");
  }
});

test("concrete command-referenced /tmp scripts remain inspectable; model-selected /tmp paths stay blocked", () => {
  const options = { cwd: "/workspace", rootPath: "/workspace" };
  assert.deepEqual(extractCommandTargets("bash /tmp/bb-synthetic-bundle.sh"), [{ kind: "file", path: "/tmp/bb-synthetic-bundle.sh" }]);
  assert.equal(resolveInspectPath("/tmp/bb-synthetic-bundle.sh", { ...options, allowTmp: true }).ok, true);
  assert.deepEqual(resolveInspectPath("/tmp/bb-unrelated.sh", { ...options, allowTmp: false }), { ok: false, reason: "outside-workspace" });
  assert.deepEqual(resolveInspectPath("/tmp/.env", { ...options, allowTmp: true }), { ok: false, reason: "sensitive" });
});

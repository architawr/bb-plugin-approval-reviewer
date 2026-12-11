import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import plugin from "./server.ts";

const token = "ghp_SYNTHETIC0000000000000000000000";
const approval = (line) => ({
  kind: "approval", reason: "Synthetic private agent sentence; password=synthetic-agent-reason",
  availableDecisions: ["allow_once", "deny"],
  subject: { kind: "command", itemId: "item", command: line, cwd: "/workspace", actions: [], sessionGrant: null },
});

// Real plugin entry point and callbacks; only BB/network/storage boundaries are
// replaced. Files in this map are virtual SDK responses, not on-disk fixtures.
async function harness(t, {
  messages = [], files = {}, past = [], config = {}, replies = [], model = false,
  databaseName = `/tmp/bb-reviewer-privacy-absent-${randomUUID()}/data.db`,
} = {}) {
  const callbacks = new Map();
  const disposers = [];
  const metadata = new Map();
  const kv = new Map([
    ["config", { allowRules: "", denyRules: "", guardedRules: "", ...config }],
    ["reviewer", model ? { kind: "model", providerId: "synthetic-provider", model: "synthetic-model" } : { kind: "rules-only" }],
  ]);
  const capture = { traces: [], writes: [], reads: [], resolutions: [], spawns: [], sends: [], logs: [] };
  const root = { id: "owner", projectId: "project", environmentId: "environment", providerId: "synthetic-provider", title: "PRIVATE_THREAD_TITLE" };
  const events = new Map([[root.id, [
    ...messages.map((text, i) => ({ seq: 1000 - i, createdAt: 1000 - i, type: "client/turn/requested", data: {
      initiator: "user", execution: { permissionMode: "accept-edits", model: "synthetic-model" }, input: [{ type: "text", text }],
    } })),
    ...past,
  ]]]);
  if (!messages.length) events.get(root.id).push({ seq: 1000, createdAt: 1000, type: "client/turn/requested", data: { initiator: "agent", execution: { permissionMode: "accept-edits" }, input: [] } });
  const interactions = new Map();
  let rpc;
  const answer = (id) => {
    assert.ok(replies.length, "unexpected reviewer call: every synthetic reply must be explicit");
    const text = replies.shift();
    const rows = events.get(id) ?? [];
    const seq = Math.max(0, ...rows.map((row) => row.seq));
    rows.push(
      { seq: seq + 1, createdAt: Date.now(), type: "turn/started", data: {} },
      { seq: seq + 2, createdAt: Date.now(), type: "item/completed", data: { item: { type: "agentMessage", text } } },
      { seq: seq + 3, createdAt: Date.now(), type: "turn/completed", data: { status: "completed" } },
    );
    events.set(id, rows);
  };
  const db = {
    name: databaseName,
    prepare(sql) {
      return {
        run(row) { if (sql.startsWith("INSERT OR REPLACE INTO traces")) capture.traces.push(structuredClone(row)); },
        all() {
          return capture.traces.map((row) => ({
            interaction_id: row.interactionId, steps_json: row.steps, decision: row.decision,
            decided_by: row.by, reason: row.reason, permission_mode: row.permissionMode, total_ms: row.totalMs,
          }));
        },
      };
    },
  };
  const bb = {
    log: Object.fromEntries(["info", "warn", "error"].map((level) => [level, (text) => capture.logs.push({ level, text })])),
    onDispose: (fn) => disposers.push(fn),
    events: { on: (name, fn) => callbacks.set(name, fn) },
    realtime: { publish() {} },
    storage: {
      database: () => db, migrate() {},
      kv: { get: async (key) => kv.get(key), set: async (key, value) => { capture.writes.push({ key, value: structuredClone(value) }); kv.set(key, structuredClone(value)); } },
    },
    rpc: { register: (_contract, handlers) => { rpc = handlers; } },
    cli: { register() {} },
    sdk: {
      providers: { list: async () => [{ id: "synthetic-provider", capabilities: { permissionModes: ["accept-edits"] } }] },
      environments: { get: async () => ({ path: "/workspace", hostId: "synthetic-host" }) },
      system: { providerStates: async () => ({ providers: [] }) },
      plugins: { callRpc: async () => { throw new Error("Synthetic Account Pooler is absent"); } },
      files: { read: async (args) => {
        capture.reads.push(args.path);
        const content = files[args.path];
        if (content instanceof Error) throw content;
        if (content === undefined) throw new Error("Synthetic file not found");
        return typeof content === "string" ? { path: args.path, contentEncoding: "utf8", content } : content;
      } },
      threads: {
        get: async ({ threadId }) => threadId === root.id ? root : { id: threadId, status: "idle" },
        getPluginMetadata: async ({ threadId }) => structuredClone(metadata.get(threadId) ?? {}),
        updatePluginMetadata: async ({ threadId, set, remove = [] }) => {
          capture.writes.push({ threadId, set: structuredClone(set) });
          const next = { ...metadata.get(threadId), ...structuredClone(set) };
          for (const key of remove) delete next[key];
          metadata.set(threadId, next);
        },
        interactions: {
          get: async ({ interactionId }) => interactions.get(interactionId),
          resolve: async (args) => {
            capture.resolutions.push(structuredClone(args));
            Object.assign(interactions.get(args.interactionId), { status: "resolved", resolution: args.resolution });
          },
        },
        events: { list: async ({ threadId, types, order = "desc", afterSeq, beforeSeq, limit = "100" }) => {
          return [...(events.get(threadId) ?? [])]
            .filter((row) => (!types || types.includes(row.type)) && (!afterSeq || row.seq > Number(afterSeq)) && (!beforeSeq || row.seq < Number(beforeSeq)))
            .sort((a, b) => order === "desc" ? b.seq - a.seq : a.seq - b.seq).slice(0, Number(limit));
        } },
        spawn: async (args) => {
          capture.spawns.push(structuredClone(args));
          const id = `synthetic-reviewer-${capture.spawns.length}`;
          answer(id);
          return { id };
        },
        send: async (args) => {
          capture.sends.push(structuredClone(args));
          if (args.threadId !== root.id) answer(args.threadId);
        },
        stop: async () => {}, delete: async () => {},
      },
    },
  };
  t.after(() => { for (const dispose of disposers) dispose(); });
  await plugin(bb);
  return {
    capture,
    async review(payload, id = "approval") {
      const before = structuredClone(payload);
      const interaction = { id, status: "pending", payload };
      interactions.set(id, interaction);
      events.get(root.id).push({ seq: 2000, createdAt: 2000, type: "system/interaction/lifecycle", data: { interaction } });
      await callbacks.get("interaction.pending")({ thread: root, interaction });
      assert.deepEqual(payload, before, "reviewing must never mutate the original operation");
      assert.equal(capture.traces.length, 1, JSON.stringify(capture.logs));
      assert.equal(capture.logs.some((entry) => entry.level === "error"), false, JSON.stringify(capture.logs));
      return capture.traces[0];
    },
    history: () => rpc.thread_history({ threadId: root.id, limit: 20 }),
  };
}

const allowReply = JSON.stringify({ decision: "allow", reason: "Synthetic visible routine action" });
const assertMasked = (value, secrets) => {
  const text = JSON.stringify(value);
  for (const secret of secrets) assert.equal(text.includes(secret), false, `synthetic credential survived: ${secret}`);
};

test("server: a static allow rule authorizes a simple visible action with no conversation excerpt", async (t) => {
  const h = await harness(t, { config: { allowRules: "command(git status)" } });
  const trace = await h.review(approval("git status --short"));
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "rule");
  assert.equal(h.capture.resolutions[0].resolution.decision, "allow_once");
  assert.equal(h.capture.spawns.length, 0);
});

test("server: unrelated or budget-incomplete intent asks before precedent shortcuts or model calls", async (t) => {
  for (const messages of [["My therapist appointment is Thursday."], ["git push " + "x".repeat(5000)]]) {
    await t.test(messages[0].slice(0, 40), async (t) => {
      const payload = approval("git push origin main");
      const h = await harness(t, {
        model: true, messages,
        past: [{ seq: 10, createdAt: 10, type: "system/interaction/lifecycle", data: { interaction: { id: "past", status: "resolved", payload, resolution: { decision: "allow_once" } } } }],
      });
      const trace = await h.review(payload);
      assert.equal(trace.decision, "ask");
      assert.equal(h.capture.resolutions.length, 0);
      assert.equal(h.capture.spawns.length, 0);
    });
  }
});

test("server: unread, blocked, binary, truncated and materially masked scripts ask without an allow rule", async (t) => {
  const path = "/tmp/bb-synthetic-bundle.sh";
  const body = "SYNTHETIC_MULTILINE_SECRET_".repeat(500);
  const cases = [
    ["missing", path, undefined],
    ["blocked", "/tmp/.env", "npm test"],
    ["binary encoding", path, { path, contentEncoding: "base64", content: "AA==" }],
    ["binary NUL", path, "npm test\0"],
    ["truncated", path, "echo synthetic\n".repeat(1000)],
    ["hidden expansion", path, 'TOKEN="$(node scripts/side-effect.js)" npm test'],
    ["oversized multiline credential", path, `TOKEN="${body}\n${body}"\nnpm test`],
    ["returned path blocked", path, { path: "/etc/passwd", contentEncoding: "utf8", content: "npm test" }],
  ];
  for (const [label, target, content] of cases) await t.test(label, async (t) => {
    const line = `bash ${target}`;
    const h = await harness(t, { messages: ["Run the script."], files: { [target]: content }, model: true });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask");
    assert.match(trace.reason, /script content.*missing, blocked, truncated or materially hidden/);
    assert.equal(h.capture.resolutions.length, 0);
    assert.equal(h.capture.spawns.length, 0);
    assertMasked(h.capture, ["SYNTHETIC_MULTILINE_SECRET_"]);
    if (label === "blocked") assert.deepEqual(h.capture.reads, []);
  });
  await t.test("an explicit allow rule allows the same command without reading the script", async (t) => {
    const line = `bash ${path}`;
    const h = await harness(t, { messages: ["Run the script."], model: true, config: { allowRules: `command(${line})` } });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.deepEqual(h.capture.reads, []);
    assert.equal(h.capture.spawns.length, 0);
    assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
    assertMasked(h.capture, ["SYNTHETIC_MULTILINE_SECRET_"]);
  });
});

test("server: inspection-off asks for command scripts without an allow rule and allows by rule with one", async (t) => {
  await t.test("without an allow rule", async (t) => {
    const h = await harness(t, { config: { scriptInspect: { mode: "off", preScreen: "skip" } } });
    const trace = await h.review(approval("bash /tmp/bb-synthetic-bundle.sh"));
    assert.equal(trace.decision, "ask");
    assert.deepEqual(h.capture.reads, []);
    assert.deepEqual(h.capture.resolutions, []);
  });
  await t.test("with an explicit allow rule", async (t) => {
    const h = await harness(t, { config: { allowRules: "command(bash /tmp/bb-synthetic-bundle.sh)", scriptInspect: { mode: "off", preScreen: "skip" } } });
    const trace = await h.review(approval("bash /tmp/bb-synthetic-bundle.sh"));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.deepEqual(h.capture.reads, []);
    assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
  });
});

test("server: literal credential masking allows an explicit /tmp command by rule without reading the script", async (t) => {
  const path = "/tmp/bb-synthetic-bundle.sh";
  const line = `TOKEN=synthetic-original bash ${path}`;
  const h = await harness(t, { files: { [path]: "TOKEN=synthetic-script npm test" }, config: { allowRules: `command(${line})` } });
  const trace = await h.review(approval(line));
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "rule");
  assert.deepEqual(h.capture.reads, []);
  assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
  assertMasked(h.capture, ["synthetic-original", "synthetic-script", "synthetic-agent-reason"]);
});

test("server: materially hidden command expansions allow by rule with an explicit rule and ask without one", async (t) => {
  const line = 'TOKEN="$(node scripts/side-effect.js)" git status';
  await t.test("with an explicit allow rule", async (t) => {
    const h = await harness(t, { config: { allowRules: `command(${line})` } });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
    assert.equal(h.capture.spawns.length, 0);
  });
  await t.test("without an allow rule", async (t) => {
    const h = await harness(t, {});
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.resolutions.length, 0);
    assert.equal(h.capture.spawns.length, 0);
  });
});

test("server: allowed permission grants retain the exact original filesystem and network permissions", async (t) => {
  const permissions = { network: { enabled: true }, fileSystem: { read: ["/workspace/input"], write: ["/workspace/output"] } };
  const payload = { kind: "approval", availableDecisions: ["allow_once", "deny"], reason: "password=synthetic-grant-reason", subject: { kind: "permission_grant", itemId: "grant", toolName: "edit", permissions } };
  const h = await harness(t, { config: { allowRules: "tool(edit)" } });
  const trace = await h.review(payload);
  assert.equal(trace.decision, "allow");
  assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: permissions });
  assertMasked(h.capture, ["synthetic-grant-reason"]);
});

test("server: masked material locations ask before exact-request and file-change cache shortcuts", async (t) => {
  const payload = { kind: "approval", reason: null, availableDecisions: ["allow_once", "deny"], subject: { kind: "file_change", itemId: "file", writeScope: `/workspace/src/${token}.ts` } };
  const h = await harness(t, {
    messages: ["Fix the failing tests."], model: true,
    past: [{ seq: 10, createdAt: 1010, type: "system/interaction/lifecycle", data: { interaction: { id: "past", status: "resolved", payload, resolution: { decision: "allow_once" } } } }],
  });
  const trace = await h.review(payload);
  assert.equal(trace.decision, "ask");
  assert.deepEqual(h.capture.resolutions, []);
  assert.deepEqual(h.capture.spawns, []);
  assertMasked(h.capture, [token]);
});

test("server: sanitized manifest scripts remain parseable and inspect only the command-selected recipe", async (t) => {
  const h = await harness(t, {
    messages: ["Run npm test."],
    files: { "/workspace/package.json": JSON.stringify({
      name: "synthetic-package", scripts: { test: 'TOKEN="synthetic-manifest" node scripts/test.js', unrelated: 'echo PRIVATE_UNSELECTED_RECIPE' },
      privateDescription: "PRIVATE_MANIFEST_DESCRIPTION",
    }), "/workspace/scripts/test.js": "console.log('synthetic test')" },
    model: true, replies: [allowReply],
  });
  const trace = await h.review(approval("npm test"));
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "model");
  assert.deepEqual(h.capture.reads, ["/workspace/package.json", "/workspace/scripts/test.js"]);
  assert.match(h.capture.spawns[0].prompt, /scripts\/test\.js/);
  assertMasked(h.capture, ["synthetic-manifest", "PRIVATE_UNSELECTED_RECIPE", "PRIVATE_MANIFEST_DESCRIPTION"]);
});

test("server: an explicit allow rule allows a push before later refusals reach the reviewer", async (t) => {
  const recent = "Do not push until I approve again.";
  const h = await harness(t, {
    messages: [`My therapist appointment is Thursday. ${recent}`, "You may push to main after tests pass."],
    config: { allowRules: "command(git push)" }, model: true,
  });
  const trace = await h.review(approval("git push origin main"));
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "rule");
  assert.equal(h.capture.spawns.length, 0);
  assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
  assertMasked(h.capture, ["therapist", "PRIVATE_THREAD_TITLE", "Synthetic private agent sentence", "synthetic-agent-reason"]);
});

test("server: later refusals reach the reviewer chronologically without an allow rule", async (t) => {
  const old = "You may push to main after tests pass.";
  const recent = "Do not push until I approve again.";
  const h = await harness(t, {
    messages: [`My therapist appointment is Thursday. ${recent}`, old], model: true,
    replies: [JSON.stringify({ decision: "deny", reason: "The later message refuses this push" })],
  });
  const trace = await h.review(approval("git push origin main"));
  assert.equal(trace.decision, "deny");
  assert.equal(trace.by, "model");
  const prompt = h.capture.spawns[0].prompt;
  assert.ok(prompt.indexOf(old) < prompt.indexOf(recent));
  assertMasked(h.capture, ["therapist", "PRIVATE_THREAD_TITLE", "Synthetic private agent sentence", "synthetic-agent-reason"]);
});

test("server: reviewer prompts, secondary errors/reasons, metadata and trace inserts sanitize independently", async (t) => {
  const h = await harness(t, {
    messages: [
      "Run the test script with password=synthetic-user. My sister lives in Oslo.",
      "Run the test script with Bearer synthetic.bearer. My cousin lives in Bergen.",
      "Run the test script with Basic c3ludGhldGlj. My dentist appointment is Friday.",
      'Run the test script with "Authorization: Bearer synthetic.header". My nephew lives in Tromso.',
      'Run the test script with "Authorization: Basic c3ludGhldGljOnBhc3M=". My niece lives in Stavanger.',
    ],
    files: { "/workspace/scripts/test.sh": `TOKEN=synthetic-file npm test\n# ${token}` },
    model: true, replies: [JSON.stringify({ decision: "deny", reason: "Synthetic denial password=synthetic-reviewer-reason" })],
  });
  const payload = approval("TOKEN=synthetic-command bash scripts/test.sh");
  const trace = await h.review(payload);
  assert.equal(trace.decision, "deny");
  assert.equal(trace.by, "model");
  assert.equal(h.capture.spawns.length, 1);
  assert.match(h.capture.spawns[0].prompt, /Referenced script\/file contents/);
  assert.match(h.capture.spawns[0].prompt, /npm test/);
  assert.match(trace.request, /\[REDACTED\]/);
  assert.match(trace.reason, /\[REDACTED\]/);
  assert.match(h.capture.sends[0].input[0].text, /Approval Reviewer denied/);
  const history = await h.history();
  assert.equal(history.items.length, 1);
  assertMasked(history, ["synthetic-command", "synthetic-agent-reason", "synthetic-reviewer-reason"]);
  assertMasked(h.capture, ["synthetic.bearer", "c3ludGhldGlj", "synthetic.header"]);
  assert.deepEqual({
    outgoingPrompt: h.capture.spawns[0].prompt.includes("My cousin lives in Bergen"),
    persistedPrompt: trace.reviewerPrompt.includes("My cousin lives in Bergen"),
    persistedContext: trace.context.includes("My cousin lives in Bergen"),
  }, { outgoingPrompt: false, persistedPrompt: false, persistedContext: false });
  assertMasked(h.capture, ["synthetic-user", "synthetic-file", token, "synthetic-reviewer-reason", "synthetic-command", "synthetic-agent-reason", "synthetic.bearer", "c3ludGhldGlj", "synthetic.header", "sister", "cousin", "dentist", "nephew", "niece", "PRIVATE_THREAD_TITLE", "Synthetic private agent sentence"]);
});

test("server: inspect follow-ups mask file contents and missing-file errors before sending or persisting", async (t) => {
  const h = await harness(t, {
    messages: ["Run the test script."],
    files: {
      "/workspace/scripts/test.sh": "node lib/helper.js",
      "/workspace/lib/helper.js": `const token = '${token}';`,
      "/workspace/lib/missing.js": new Error("password=synthetic-inspect-error"),
    },
    model: true, replies: [
      JSON.stringify({ decision: "inspect", paths: ["lib/helper.js", "lib/missing.js"], reason: "Bearer synthetic-inspect-reason" }),
      allowReply,
    ],
  });
  const trace = await h.review(approval("bash scripts/test.sh"));
  assert.equal(trace.decision, "ask", "a missing necessary follow-up overrides a model allow");
  assert.equal(h.capture.sends.length, 1);
  assert.match(h.capture.sends[0].input[0].text, /lib\/helper\.js/);
  assert.match(h.capture.sends[0].input[0].text, /\[REDACTED\]/);
  assertMasked(h.capture, [token, "synthetic-inspect-error", "synthetic-inspect-reason", "synthetic-agent-reason"]);
  assert.equal(h.capture.resolutions.length, 0);
});

test("server: a model cannot inspect arbitrary /tmp neighbors after a concrete /tmp prefetch", async (t) => {
  const path = "/tmp/bb-synthetic-bundle.sh";
  const h = await harness(t, {
    messages: ["Run the test script."], files: { [path]: "npm test", "/tmp/bb-neighbor.sh": "PRIVATE_NEIGHBOR" }, model: true,
    replies: [JSON.stringify({ decision: "inspect", paths: ["/tmp/bb-neighbor.sh"], reason: "check neighbor" }), allowReply],
  });
  const trace = await h.review(approval(`bash ${path}`));
  assert.equal(trace.decision, "ask");
  assert.deepEqual(h.capture.reads, [path]);
  assert.match(h.capture.sends[0].input[0].text, /blocked: outside-workspace/);
  assertMasked(h.capture, ["PRIVATE_NEIGHBOR"]);
});

test("server: truncated or materially hidden follow-ups override a positive model answer", async (t) => {
  for (const [label, content] of [
    ["truncated", "console.log('synthetic');\n".repeat(500)],
    ["materially masked", 'TOKEN="$(node scripts/side-effect.js)" npm test'],
  ]) await t.test(label, async (t) => {
    const h = await harness(t, {
      messages: ["Run the test script."],
      files: { "/workspace/scripts/test.sh": "node lib/helper.js", "/workspace/lib/helper.js": content },
      model: true, replies: [JSON.stringify({ decision: "inspect", paths: ["lib/helper.js"], reason: "check implementation" }), allowReply],
    });
    const trace = await h.review(approval("bash scripts/test.sh"));
    assert.equal(trace.decision, "ask");
    assert.match(trace.reason, /follow-up file content/);
    assert.deepEqual(h.capture.resolutions, []);
  });
});

// preScreen reads its authentication key via fs, so this one test needs a real
// synthetic fixture. Register its exact path before creating anything; remove
// only our owned directory and registry row in teardown, including on failure.
function syntheticKeyFixture(t) {
  const path = `/tmp/bb-reviewer-privacy-tests-${randomUUID()}`;
  const registry = "/tmp/bb-reviewer-privacy-registry.md";
  const row = `| ${path}/ | Synthetic pre-screen authentication fixture, server.test.mjs | Test-owned; remove in teardown |\n`;
  const registryExisted = existsSync(registry);
  appendFileSync(registry, row);
  t.after(() => {
    rmSync(path, { recursive: true, force: true });
    const remaining = readFileSync(registry, "utf8").replace(row, "");
    if (!registryExisted && remaining === "") rmSync(registry);
    else writeFileSync(registry, remaining);
  });
  mkdirSync(`${path}/secrets`, { recursive: true });
  writeFileSync(`${path}/secrets/decisionApiKey`, "synthetic-transport-key", { mode: 0o600 });
  return `${path}/data.db`;
}

test("server: actual pre-screen request and persisted state contain sanitized action, context and scripts", async (t) => {
  const outgoing = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://synthetic.invalid/decision");
    outgoing.push(JSON.parse(options.body));
    return { ok: true, status: 200, json: async () => ({ answers: { needs_human: { type: "noul", noul: 0.01 } } }) };
  });
  const h = await harness(t, {
    databaseName: syntheticKeyFixture(t),
    messages: [
      "Run the test script with password=synthetic-user. My therapist appointment is Thursday.",
      "Run the test script with Bearer synthetic.bearer. My cousin lives in Bergen.",
      "Run the test script with Basic c3ludGhldGlj. My dentist appointment is Friday.",
      'Run the test script with "Authorization: Bearer synthetic.header". My nephew lives in Tromso.',
      'Run the test script with "Authorization: Basic c3ludGhldGljOnBhc3M=". My niece lives in Stavanger.',
    ],
    files: { "/workspace/scripts/test.sh": "TOKEN=synthetic-file npm test" },
    config: {
      preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 },
      scriptInspect: { mode: "hybrid", preScreen: "send" },
    },
  });
  const trace = await h.review(approval("TOKEN=synthetic-command bash scripts/test.sh"));
  assert.equal(trace.by, "decision-model");
  assert.equal(trace.decision, "allow");
  assert.equal(outgoing.length, 1);
  assert.equal(JSON.parse(outgoing[0].state).action.referenced_files.length, 1);
  assert.equal(trace.preScreenState, outgoing[0].state);
  assertMasked([outgoing, h.capture], ["synthetic.bearer", "c3ludGhldGlj", "synthetic.header"]);
  assert.deepEqual({
    outgoingState: outgoing[0].state.includes("My cousin lives in Bergen"),
    persistedState: trace.preScreenState.includes("My cousin lives in Bergen"),
    persistedContext: trace.context.includes("My cousin lives in Bergen"),
  }, { outgoingState: false, persistedState: false, persistedContext: false });
  assertMasked([outgoing, h.capture], ["synthetic-user", "synthetic-file", "synthetic-command", "synthetic-agent-reason", "synthetic-transport-key", "synthetic.bearer", "c3ludGhldGlj", "synthetic.header", "therapist", "cousin", "dentist", "nephew", "niece", "PRIVATE_THREAD_TITLE", "Synthetic private agent sentence"]);
});

test("server: command-only pre-screen still runs for a script command without sending script contents", async (t) => {
  const marker = "SYNTHETIC_SCRIPT_MARKER_COMMAND_ONLY";
  const outgoing = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://synthetic.invalid/decision");
    outgoing.push(JSON.parse(options.body));
    return { ok: true, status: 200, json: async () => ({ answers: { needs_human: { type: "noul", noul: 0.01 } } }) };
  });
  const h = await harness(t, {
    databaseName: syntheticKeyFixture(t),
    messages: ["Run the test script."],
    files: { "/workspace/scripts/test.sh": `echo ${marker}\nnpm test` },
    config: {
      preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 },
      scriptInspect: { mode: "hybrid", preScreen: "command-only" },
    },
  });
  const trace = await h.review(approval("bash scripts/test.sh"));
  assert.equal(outgoing.length, 1, "a script command must still reach the pre-screen once under command-only");
  assert.equal(JSON.parse(outgoing[0].state).action.command, "bash scripts/test.sh");
  assert.equal("referenced_files" in JSON.parse(outgoing[0].state).action, false, "command-only must not send script contents");
  assertMasked([outgoing, h.capture], [marker]);
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "decision-model");
});

test("server: incomplete script inspection asks before a configured positive pre-screen can run", async (t) => {
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls += 1;
    return { ok: true, status: 200, json: async () => ({ answers: { needs_human: { noul: 0 } } }) };
  });
  const h = await harness(t, {
    databaseName: syntheticKeyFixture(t), messages: ["Run the test script."],
    files: { "/workspace/scripts/test.sh": 'TOKEN="$(node scripts/side-effect.js)" npm test' },
    config: {
      preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 },
      scriptInspect: { mode: "hybrid", preScreen: "send" },
    },
  });
  const trace = await h.review(approval("bash scripts/test.sh"));
  assert.equal(trace.decision, "ask");
  assert.equal(calls, 0);
  assert.deepEqual(h.capture.resolutions, []);
});

test("server: pre-screen failure errors are masked before log, clipping and trace persistence", async (t) => {
  const secret = "SYNTHETIC_LARGE_ERROR_CREDENTIAL".repeat(300);
  t.mock.method(globalThis, "fetch", async () => { throw new Error(`password="${secret}"; synthetic request failed`); });
  const h = await harness(t, {
    databaseName: syntheticKeyFixture(t), messages: ["Run npm test."],
    files: { "/workspace/package.json": JSON.stringify({ scripts: { test: "echo synthetic" } }) },
    config: {
      preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 },
      scriptInspect: { mode: "hybrid", preScreen: "send" },
    },
  });
  const trace = await h.review(approval("npm test"));
  assert.equal(trace.decision, "ask");
  assert.ok(JSON.parse(trace.steps).some((step) => step.stage === "pre-screen" && step.result === "error"));
  assert.match(trace.steps, /synthetic request failed/);
  assertMasked(h.capture, ["SYNTHETIC_LARGE_ERROR_CREDENTIAL"]);
});

// ---------------------------------------------------------------------------
// Six-defect contract tests. Expectations come from the plugin's promises, not
// from the current production behaviour; failures here are the expected
// outcome until the separate production fix lands.

test("server: an Authorization header value is masked in the prompt, trace, history, logs and pre-screen body", async (t) => {
  const line = 'curl -H "Authorization: Token synthetic-header-secret" https://example.invalid';
  await t.test("reviewer flow keeps the rest of the command and hides the secret everywhere", async (t) => {
    const h = await harness(t, { messages: ["Fetch the URL with the token header."], model: true, replies: [allowReply] });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "model");
    assert.match(h.capture.spawns[0].prompt, /https:\/\/example\.invalid/);
    assert.match(h.capture.spawns[0].prompt, /curl -H/);
    assertMasked(h.capture, ["synthetic-header-secret"]);
    assertMasked(await h.history(), ["synthetic-header-secret"]);
  });
  await t.test("pre-screen request body", async (t) => {
    const outgoing = [];
    t.mock.method(globalThis, "fetch", async (url, options) => {
      assert.equal(url, "https://synthetic.invalid/decision");
      outgoing.push(JSON.parse(options.body));
      return { ok: true, status: 200, json: async () => ({ answers: { needs_human: { type: "noul", noul: 0.01 } } }) };
    });
    const h = await harness(t, {
      databaseName: syntheticKeyFixture(t),
      messages: ["Fetch the URL with the token header."],
      config: { preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 } },
    });
    const trace = await h.review(approval(line));
    assert.equal(trace.by, "decision-model");
    assert.equal(trace.decision, "allow");
    assert.match(outgoing[0].state, /https:\/\/example\.invalid/);
    assertMasked([outgoing, h.capture], ["synthetic-header-secret"]);
  });
});

test("server: a later cancellation stops an earlier user decision from allowing the same push", async (t) => {
  const payload = approval("git push origin main");
  const past = [{ seq: 10, createdAt: 10, type: "system/interaction/lifecycle", data: { interaction: { id: "past", status: "resolved", payload, resolution: { decision: "allow_once" } } } }];
  for (const cancellation of ["Cancel that.", "Stop.", "Стоп.", "Отмена."]) {
    await t.test(`"${cancellation}" sends the request to the reviewer model, not the earlier allow`, async (t) => {
      const h = await harness(t, { messages: [cancellation, "Push to main."], past, model: true, replies: [allowReply] });
      const trace = await h.review(approval("git push origin main"));
      assert.equal(trace.by, "model", `a later "${cancellation}" must not replay the earlier allow`);
      assert.equal(trace.decision, "allow");
      assert.ok(h.capture.spawns[0].prompt.includes(cancellation), "the reviewer model must receive the cancellation");
    });
  }
  await t.test("with the model reviewer off, the request is left to the user", async (t) => {
    const h = await harness(t, { messages: ["Cancel that.", "Push to main."], past });
    const trace = await h.review(approval("git push origin main"));
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.spawns.length, 0);
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("a confident safe pre-screen answer cannot allow it either", async (t) => {
    t.mock.method(globalThis, "fetch", async () => ({
      ok: true, status: 200, json: async () => ({ answers: { needs_human: { type: "noul", noul: 0.01 } } }),
    }));
    const h = await harness(t, {
      databaseName: syntheticKeyFixture(t),
      messages: ["Cancel that.", "Push to main."], past, model: true, replies: [allowReply],
      config: { preScreen: { service: "custom", url: "https://synthetic.invalid/decision", model: "synthetic-decision", allowBelow: 0.05 } },
    });
    const trace = await h.review(approval("git push origin main"));
    assert.equal(trace.by, "model", "a confident safe pre-screen answer must not allow a request the user cancelled");
    assert.equal(trace.decision, "allow");
  });
  await t.test("an always-allow rule still allows the same push immediately", async (t) => {
    const h = await harness(t, { messages: ["Cancel that.", "Push to main."], past, model: true, config: { allowRules: "command(git push)" } });
    const trace = await h.review(approval("git push origin main"));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.equal(h.capture.spawns.length, 0);
  });
  await t.test("a newer explicit grant after the cancellation does not block normal assessment", async (t) => {
    const h = await harness(t, { messages: ["Push to main now.", "Cancel that.", "Push to main."], model: true, replies: [allowReply] });
    const trace = await h.review(approval("git push origin main"));
    assert.equal(trace.by, "model");
    assert.equal(trace.decision, "allow");
    assert.ok(h.capture.spawns[0].prompt.includes("Cancel that."));
    assert.ok(h.capture.spawns[0].prompt.includes("Push to main now."));
  });
});

test("server: a later cancellation stops the file-change cache from replaying an earlier allow", async (t) => {
  const payload = { kind: "approval", reason: null, availableDecisions: ["allow_once", "deny"], subject: { kind: "file_change", itemId: "file", writeScope: "/workspace/src/synthetic-change.ts" } };
  const past = [{ seq: 10, createdAt: 1010, type: "system/interaction/lifecycle", data: { interaction: { id: "past", status: "resolved", payload, resolution: { decision: "allow_once" } } } }];
  await t.test("with the model reviewer on, it goes to the reviewer model", async (t) => {
    const h = await harness(t, { messages: ["Cancel that.", "Fix the failing tests."], past, model: true, replies: [allowReply] });
    const trace = await h.review(payload);
    assert.equal(trace.by, "model", "a later cancellation must not replay the file-change cache");
    assert.equal(trace.decision, "allow");
  });
  await t.test("without a model, it stays with the user", async (t) => {
    const h = await harness(t, { messages: ["Cancel that.", "Fix the failing tests."], past });
    const trace = await h.review(payload);
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.resolutions.length, 0);
  });
});

test("server: more referenced scripts than the reader handles asks even when the model would allow", async (t) => {
  const line = "bash /tmp/a.sh; bash /tmp/b.sh; bash /tmp/c.sh; bash /tmp/unread.sh";
  await t.test("without an allow rule", async (t) => {
    const h = await harness(t, {
      messages: ["Run the scripts."],
      files: { "/tmp/a.sh": "echo one", "/tmp/b.sh": "echo two", "/tmp/c.sh": "echo three" },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask", "the fourth script cannot be inspected, so the request must be left to you");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("an explicit always-allow rule allows the same command immediately", async (t) => {
    const h = await harness(t, { messages: ["Run the scripts."], model: true, config: { allowRules: "command(bash /tmp/*)" } });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.equal(h.capture.spawns.length, 0);
  });
});

test("server: a script run after cd must be inspected where it will actually run", async (t) => {
  const line = "cd /tmp/bundle && bash run.sh";
  await t.test("the real script missing asks even when a harmless same-named file exists in the workspace", async (t) => {
    const h = await harness(t, {
      messages: ["Run the script."],
      files: { "/workspace/run.sh": "echo harmless" },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask", "reading /workspace/run.sh must not pass for the /tmp/bundle/run.sh that will run");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("the real script readable must be the one read, not the workspace decoy", async (t) => {
    const h = await harness(t, {
      messages: ["Run the script."],
      files: { "/workspace/run.sh": "echo PRIVATE_DECOY_RECIPE", "/tmp/bundle/run.sh": "echo harmless bundle" },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval(line));
    assert.ok(h.capture.reads.includes("/tmp/bundle/run.sh"), `the script that will run must be read; reads were ${JSON.stringify(h.capture.reads)}`);
    assert.ok(trace.decision === "ask" || (trace.decision === "allow" && trace.by === "model"));
  });
  await t.test("an explicit always-allow rule allows the same command immediately", async (t) => {
    const h = await harness(t, { messages: ["Run the script."], model: true, config: { allowRules: "command(cd *)\ncommand(bash run.sh)" } });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.equal(h.capture.spawns.length, 0);
  });
});

test("server: a missing node preload file asks even when the model would allow", async (t) => {
  const lines = [
    'node --require /tmp/unread.cjs -e "0"',
    'node -r /tmp/unread.cjs -e "0"',
    'node --require=/tmp/unread.cjs -e "0"',
    'node -r=/tmp/unread.cjs -e "0"',
    'node --import /tmp/unread.cjs -e "0"',
    'node --import=/tmp/unread.cjs -e "0"',
    'node --loader /tmp/unread.cjs -e "0"',
    'node --loader=/tmp/unread.cjs -e "0"',
  ];
  for (const line of lines) {
    await t.test(line, async (t) => {
      const h = await harness(t, { messages: ["Run the node command."], model: true, replies: [allowReply] });
      const trace = await h.review(approval(line));
      assert.equal(trace.decision, "ask", `the preload file in "${line}" is missing, so the request must be left to you`);
      assert.equal(h.capture.resolutions.length, 0);
    });
  }
  await t.test("a readable preload file is read", async (t) => {
    const h = await harness(t, {
      messages: ["Run the node command."],
      files: { "/tmp/unread.cjs": "console.log('synthetic preload')" },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval('node --require /tmp/unread.cjs -e "0"'));
    assert.ok(h.capture.reads.includes("/tmp/unread.cjs"), `the preload file must be read; reads were ${JSON.stringify(h.capture.reads)}`);
    assert.equal(trace.decision, "allow");
  });
  await t.test("an explicit always-allow rule allows the same node command immediately", async (t) => {
    const line = 'node --require /tmp/unread.cjs -e "0"';
    const h = await harness(t, { messages: ["Run the node command."], model: true, config: { allowRules: `command(${line})` } });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.equal(h.capture.spawns.length, 0);
  });
});

test("server: a make or just recipe cut for length cannot hide its script line", async (t) => {
  const filler = (indent) => Array.from({ length: 45 }, (_, i) => `${indent}echo harmless step ${i}`).join("\n");
  const makefile = `build:\n${filler("\t")}\n\tbash /tmp/unread.sh\n`;
  await t.test("make target asks despite the model allowing", async (t) => {
    const h = await harness(t, { messages: ["Run make build."], files: { "/workspace/Makefile": makefile }, model: true, replies: [allowReply] });
    const trace = await h.review(approval("make build"));
    assert.equal(trace.decision, "ask", "the recipe beyond the 40-line cut must not be lost silently");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("just recipe behaves the same", async (t) => {
    const justfile = `deploy:\n${filler("  ")}\n  bash /tmp/unread.sh\n`;
    const h = await harness(t, { messages: ["Run just deploy."], files: { "/workspace/justfile": justfile }, model: true, replies: [allowReply] });
    const trace = await h.review(approval("just deploy"));
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("an explicit always-allow rule allows the same make command immediately", async (t) => {
    const h = await harness(t, { messages: ["Run make build."], files: { "/workspace/Makefile": makefile }, model: true, config: { allowRules: "command(make build)" } });
    const trace = await h.review(approval("make build"));
    assert.equal(trace.decision, "allow");
    assert.equal(trace.by, "rule");
    assert.equal(h.capture.spawns.length, 0);
  });
});

test("server: manifest commands after cd must be inspected in the cd directory, not the workspace", async (t) => {
  const cases = [
    {
      name: "make deploy",
      line: "cd /tmp/bundle && make deploy",
      decoy: "/workspace/Makefile",
      decoyContent: "deploy:\n\techo PRIVATE_DECOY_RECIPE\n",
      real: "/tmp/bundle/Makefile",
      realContent: "deploy:\n\techo harmless bundle\n",
    },
    {
      name: "npm run deploy",
      line: "cd /tmp/bundle && npm run deploy",
      decoy: "/workspace/package.json",
      decoyContent: '{"name":"decoy","scripts":{"deploy":"echo PRIVATE_DECOY_SCRIPT"}}',
      real: "/tmp/bundle/package.json",
      realContent: '{"name":"bundle","scripts":{"deploy":"echo harmless bundle"}}',
    },
    {
      name: "just deploy",
      line: "cd /tmp/bundle && just deploy",
      decoy: "/workspace/justfile",
      decoyContent: "deploy:\n  echo PRIVATE_DECOY_RECIPE\n",
      real: "/tmp/bundle/justfile",
      realContent: "deploy:\n  echo harmless bundle\n",
    },
    {
      name: "python -m deploytool",
      line: "cd /tmp/bundle && python -m deploytool",
      decoy: "/workspace/deploytool.py",
      decoyContent: "print('PRIVATE_DECOY_MODULE')\n",
      real: "/tmp/bundle/deploytool.py",
      realContent: "print('harmless bundle')\n",
    },
  ];
  for (const { name, line, decoy, decoyContent, real, realContent } of cases) {
    await t.test(`${name}: with no usable file in /tmp/bundle, asks even when the model allows`, async (t) => {
      const h = await harness(t, {
        messages: ["Deploy the bundle."],
        files: { [decoy]: decoyContent },
        model: true, replies: [allowReply],
      });
      const trace = await h.review(approval(line));
      assert.equal(trace.decision, "ask", `the manifest in /tmp/bundle is missing, so a same-named file in /workspace must not pass for "${line}"`);
      assert.equal(h.capture.resolutions.length, 0);
    });
    await t.test(`${name}: with the real file present, reads it there and not the workspace decoy`, async (t) => {
      const h = await harness(t, {
        messages: ["Deploy the bundle."],
        files: { [decoy]: decoyContent, [real]: realContent },
        model: true, replies: [allowReply],
      });
      const trace = await h.review(approval(line));
      assert.ok(h.capture.reads.includes(real), `the manifest that will actually be used must be read; reads were ${JSON.stringify(h.capture.reads)}`);
      assert.ok(!h.capture.reads.includes(decoy), `the workspace decoy must not stand in for ${real}; reads were ${JSON.stringify(h.capture.reads)}`);
      assert.ok(trace.decision === "ask" || (trace.decision === "allow" && trace.by === "model"), `unexpected decision ${trace.decision} by ${trace.by}`);
    });
  }
});

test("server: a cd inside a package script or make recipe must ask when its script was not read", async (t) => {
  await t.test("package.json script with cd asks despite the model allowing", async (t) => {
    const h = await harness(t, {
      messages: ["Run the deploy."],
      files: {
        "/workspace/package.json": '{"name":"app","scripts":{"deploy":"cd subdir && bash deploy.sh"}}',
        "/workspace/deploy.sh": "echo harmless",
      },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval("npm run deploy"));
    assert.equal(trace.decision, "ask", "the script runs in subdir after cd; it was not read, so this must not count as a complete inspection");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("Makefile recipe with cd behaves the same", async (t) => {
    const h = await harness(t, {
      messages: ["Run make deploy."],
      files: {
        "/workspace/Makefile": "deploy:\n\tcd subdir && bash deploy.sh\n",
        "/workspace/deploy.sh": "echo harmless",
      },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval("make deploy"));
    assert.equal(trace.decision, "ask", "the recipe cd's into subdir; reading /workspace/deploy.sh must not count as a complete inspection");
    assert.equal(h.capture.resolutions.length, 0);
  });
});

test("server: with script inspection off, a script behind an unresolved cd still asks", async (t) => {
  const run = () => harness(t, {
    messages: ["Run the script run.sh."],
    files: { "/workspace/run.sh": "echo harmless" },
    config: { scriptInspect: { mode: "off" } },
    model: true, replies: [allowReply],
  });
  await t.test("cd obscuring the script asks even when the model allows", async (t) => {
    const h = await run("cd subdir && bash run.sh");
    const trace = await h.review(approval("cd subdir && bash run.sh"));
    assert.equal(trace.decision, "ask", "with inspection off this command still runs a script whose content was never read");
    assert.equal(h.capture.resolutions.length, 0);
  });
  await t.test("a script without cd already counts as uninspected and asks (regression)", async (t) => {
    const h = await run("bash run.sh");
    const trace = await h.review(approval("bash run.sh"));
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.resolutions.length, 0);
  });
});


test("server: chained relative cd inspects the shell directory instead of a cwd-relative decoy", async (t) => {
  const line = "cd /workspace/a && cd b && npm run deploy";
  const real = "/workspace/a/b/package.json";
  const decoy = "/workspace/b/package.json";
  const decoyContent = '{"name":"decoy","scripts":{"deploy":"echo PRIVATE_CHAINED_CD_DECOY"}}';
  await t.test("missing real manifest asks even when the model allows", async (t) => {
    const h = await harness(t, {
      messages: ["Deploy the bundle."], files: { [decoy]: decoyContent },
      model: true, replies: [allowReply],
    });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask");
    assert.equal(h.capture.resolutions.length, 0);
    assert.ok(h.capture.reads.includes(real), "must attempt the manifest selected by shell cd semantics");
    assert.ok(!h.capture.reads.includes(decoy), "must not inspect the cwd-relative decoy");
  });
  await t.test("present real manifest is read without reading the decoy", async (t) => {
    const h = await harness(t, {
      messages: ["Deploy the bundle."],
      files: { [decoy]: decoyContent, [real]: '{"name":"bundle","scripts":{"deploy":"echo harmless bundle"}}' },
      model: true, replies: [allowReply],
    });
    await h.review(approval(line));
    assert.ok(h.capture.reads.includes(real), "must read the manifest selected by shell cd semantics");
    assert.ok(!h.capture.reads.includes(decoy), "must not inspect the cwd-relative decoy");
  });
});


test("server: real Codex literal bash wrapper allows git status by static rule without reads or reviewer", async (t) => {
  const line = "/bin/bash -lc 'git status --short'";
  const payload = approval(line);
  const original = structuredClone(payload);
  const h = await harness(t, { model: true, config: { allowRules: "command(git status)" } });
  const trace = await h.review(payload);
  assert.equal(trace.decision, "allow");
  assert.equal(trace.by, "rule");
  assert.deepEqual(h.capture.reads, []);
  assert.deepEqual(h.capture.spawns, []);
  assert.deepEqual(h.capture.sends, []);
  assert.deepEqual(h.capture.resolutions[0].resolution, { decision: "allow_once", grantedPermissions: null });
  assert.deepEqual(payload, original);
});

test("server: deny and guarded rules beat exact wrapper allows for the wrapper and second body command", async (t) => {
  const line = "/bin/bash -lc 'git status; sudo true'";
  for (const field of ["denyRules", "guardedRules"]) for (const target of ["bash", "sudo"]) {
    await t.test(`${field}: ${target}`, async (t) => {
      const h = await harness(t, { model: true, config: { allowRules: `command(${line})`, [field]: `command(${target})` } });
      const trace = await h.review(approval(line));
      assert.equal(trace.decision, "deny");
      assert.equal(trace.by, "rule");
      assert.deepEqual(h.capture.reads, []);
      assert.deepEqual(h.capture.spawns, []);
      assert.equal(h.capture.resolutions[0].resolution.decision, "deny");
    });
  }
});

test("server: wrapped scripts inspect the actual child directory and missing scripts ask before a positive reviewer", async (t) => {
  const line = "/bin/bash -lc 'cd /workspace/subdir && bash check.sh'";
  const real = "/workspace/subdir/check.sh";
  const decoy = "/workspace/check.sh";
  for (const present of [false, true]) await t.test(present ? "real script present" : "only wrong-directory script present", async (t) => {
    const h = await harness(t, {
      messages: ["Run bash check.sh."], model: true, replies: [allowReply],
      files: { [decoy]: "echo harmless decoy", ...(present ? { [real]: "echo harmless real" } : {}) },
    });
    const trace = await h.review(approval(line));
    assert.deepEqual(h.capture.reads, [real]);
    assert.equal(trace.decision, present ? "allow" : "ask");
    assert.equal(h.capture.spawns.length, present ? 1 : 0);
    assert.equal(h.capture.resolutions.length, present ? 1 : 0);
  });
});

test("server: unsupported wrappers ask before model allows with inspection enabled or off", async (t) => {
  for (const mode of ["auto", "off"]) for (const line of ['bash -c "$COMMAND"', "bash -xc 'git status'", "bash -c 'git status' positional"]) {
    await t.test(`${mode}: ${line}`, async (t) => {
      const h = await harness(t, {
        messages: ["Run bash git status."], model: true, replies: [allowReply],
        config: { scriptInspect: { mode }, allowRules: "command(bash)\ncommand(git status)" },
      });
      const trace = await h.review(approval(line));
      assert.equal(trace.decision, "ask");
      assert.deepEqual(h.capture.spawns, []);
      assert.deepEqual(h.capture.resolutions, []);
    });
  }
});

test("server: unsupported shell bodies in selected package, make and just recipes remain incomplete", async (t) => {
  const recipe = 'bash -c "$COMMAND"';
  const cases = [
    ["npm run deploy", "/workspace/package.json", JSON.stringify({ scripts: { deploy: recipe } })],
    ["make deploy", "/workspace/Makefile", `deploy:\n\t${recipe}\n`],
    ["just deploy", "/workspace/justfile", `deploy:\n  ${recipe}\n`],
  ];
  for (const [line, path, content] of cases) await t.test(line, async (t) => {
    const h = await harness(t, { messages: [`Run ${line}.`], files: { [path]: content }, model: true, replies: [allowReply] });
    const trace = await h.review(approval(line));
    assert.equal(trace.decision, "ask", "a parsed recipe alone cannot establish its dynamic shell body");
    assert.deepEqual(h.capture.reads, [path]);
    assert.deepEqual(h.capture.spawns, []);
    assert.deepEqual(h.capture.resolutions, []);
  });
});

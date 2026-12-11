// Approval Reviewer — decides agents' approval requests the way Claude Code and
// Codex Auto do, for providers that have no Auto of their own (or, opt-in, for
// what a provider's own Auto still escalates).
//
// Flow: bb commits a pending approval → `interaction.pending` → rules, then a
// headless model → resolve it through the same SDK path as the Allow/Deny
// buttons. "ask" (or any failure) leaves the card to the user. A denial is
// explained to the agent with a steer message, because bb's deny carries no
// reason. Every decision is kept in the thread's plugin metadata for the
// context-row segment, the CLI and the skill.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { defineRpcContract, type BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { redactText, reduceCredentials, sanitizeReviewValue } from "./privacy.ts";
import {
  applyRules,
  attemptDeadline,
  buildDecisionRequest,
  buildInspectFollowUpPrompt,
  buildReviewerChain,
  candidateCooldownKeys,
  classifyReviewerFailure,
  computeCooldownUntil,
  cooldownKey,
  DECISION_PRESETS,
  extractCommandTargets,
  extractCommandTargetsDetailed,
  extractJustRecipe,
  extractMakefileTarget,
  extractPackageScript,
  formatReviewerTarget,
  INSPECT_LIMITS,
  isPoolProviderExhausted,
  isProviderUnhealthy,
  isWarmThreadReusable,
  parseReviewerReply,
  pythonModuleCandidates,
  readNeedsHuman,
  resolveInspectPath,
  RECIPE_TRUNCATED_MARK,
  reviewerTargetKey,
  shouldKeepInterruptedWarm,
  truncateInspectedContent,
  type AccountPoolStatusSnapshot,
  type ClassifiedFailure,
  type DecisionPreset,
  type InspectedFile,
  type InspectRoundEntry,
  type PoolAvailabilityHint,
  type ProviderErrorSnapshot,
  type RateLimitSnapshot,
  type ReviewerFailureKind,
  type ReviewerModelTarget,
  matchingRule,
  userAskedFor,
  DEFAULT_REVIEW_POLICY,
  buildReviewerPrompt,
  findFileChangeTurnCache,
  findPrecedents,
  summarizeTraces,
  type TraceRow,
  selectUserContext,
  type PastDecision,
  parseRules,
  parseVerdict,
  defaultProviderScope,
  normalizeRule,
  type ProviderScope,
  reviewerActive,
  summarizeApproval,
  sanitizeRequest,
  requestPrivacyIncomplete,
  type Decision,
  type PermissionMode,
  type RequestSummary,
  type ThreadOverride,
} from "./core.ts";

const PLUGIN_ID = "approval-reviewer";
const CHANGED = "approval-reviewer:changed";
const REVIEWER_CHANGED = "approval-reviewer:reviewer";
const PROVIDERS_CHANGED = "approval-reviewer:providers";
const COOLDOWNS_CHANGED = "approval-reviewer:cooldowns";
const ACCOUNT_POOL_PLUGIN_ID = "account-pool";
const RETRY_AVAILABILITY_METHOD = "provider-retry.v1.availability";
const ACCOUNT_POOL_CACHE_MS = 10_000;
const ACCOUNT_POOL_TIMEOUT_MS = 1000;
const PROVIDER_HEALTH_CACHE_MS = 180_000;
const PROVIDER_HEALTH_BACKOFF_MS = 30_000;
const PROVIDER_HEALTH_TIMEOUT_MS = 1000;
const RECENT_LIMIT = 20;
const EVENT_PAGE = 100;
const USER_MESSAGE_SCAN = 300;
const DECISION_SCAN = 300;
const REVIEWED_IDS_LIMIT = 300;
/** Questions one warm reviewer thread answers before it is replaced, to keep its context small. */
const WARM_TURNS = 20;
const FOLLOW_UP_PREFIX = "New request, independent of the earlier ones in this conversation. Judge it on its own.\n\n";
/** How often a review checks whether you answered the card yourself. */
const CANCEL_POLL_MS = 1000;
/** How often, and for how long, a request left to you is checked so the header row goes when you answer it. */
const ASK_POLL_MS = 2000;
const ASK_WATCH_MS = 12 * 3_600_000;
/** How long an interrupted reviewer thread may take to settle before it is closed instead. */
const STOP_SETTLE_MS = 10_000;
/** Unreadable checks in a row after which a watch stops (the thread was deleted, say). */
const WATCH_UNKNOWN_LIMIT = 30;
/** Interaction statuses of an approval that ended without a decision: the agent stopped or withdrew it. */
const STOPPED = new Set(["interrupted", "cancelled", "expired"]);
/** Turns read for a thread's permission mode and model in the header's frequent refresh. */
const SETTINGS_SCAN = 10;
/** How long one wait for a reviewer's answer lasts before the thread's status is checked again. */
const ANSWER_WAIT_MS = 2000;
/** Approvals one thread's history cache keeps at least. */
const HISTORY_CACHE_ITEMS = 200;
/** Threads whose approval history is kept in memory between polls. */
const HISTORY_CACHE_THREADS = 50;
/** The approval was settled (by you, usually) before the reviewer answered. */
class Cancelled extends Error {
  constructor() {
    super("the approval was settled before the reviewer answered");
  }
}
const NO_TOOLS = "\n\nAnswer from the information above only. Do not call any tools.";

const recordSchema = z.object({
  at: z.number(),
  interactionId: z.string(),
  decision: z.enum(["allow", "deny", "ask"]),
  by: z.enum(["rule", "precedent", "decision-model", "model", "error"]),
  headline: z.string(),
  reason: z.string(),
});
export type ReviewRecord = z.infer<typeof recordSchema>;

const countsSchema = z.object({ allow: z.number(), deny: z.number(), ask: z.number() });
const reviewingSchema = z.object({ headline: z.string(), startedAt: z.number(), reviewer: z.string().optional() });

const threadStateSchema = z.object({
  reviewer: z.string(),
  /** The reviewer's last "ask" while that approval still waits for the user. */
  waitingOnYou: z.object({ headline: z.string(), reason: z.string() }).nullable(),
  active: z.boolean(),
  why: z.string(),
  override: z.enum(["on", "off"]).nullable(),
  permissionMode: z.enum(["accept-edits", "auto", "full"]).nullable(),
  reviewing: reviewingSchema.nullable(),
  counts: countsSchema,
  recent: z.array(recordSchema),
});
export type ThreadReviewState = z.infer<typeof threadStateSchema>;

const historyStepSchema = z.object({ stage: z.string(), result: z.string(), ms: z.number().nullable(), note: z.string().nullable() });
const historyItemSchema = z.object({
  interactionId: z.string(),
  at: z.number(),
  settledAt: z.number().nullable(),
  /** What the agent asked for: the command, tool, file change or permission. */
  kind: z.string(),
  headline: z.string(),
  cwd: z.string().nullable(),
  /** The agent's own stated reason, when it gave one. */
  agentReason: z.string().nullable(),
  status: z.enum(["allowed", "denied", "waiting", "reviewing", "cancelled"]),
  /** Who settled it: a rule, a precedent, the pre-screen, the reviewer model, or you. */
  decidedBy: z.enum(["rule", "precedent", "decision-model", "model", "you", "none"]),
  /** The reviewer's explanation (or which rule matched). */
  reason: z.string().nullable(),
  /** The reviewer passed it to you and you then decided. */
  leftToYou: z.boolean(),
  permissionMode: z.string().nullable(),
  totalMs: z.number().nullable(),
  preScreenP: z.number().nullable(),
  steps: z.array(historyStepSchema),
});
export type HistoryItem = z.infer<typeof historyItemSchema>;
const historySchema = z.object({ items: z.array(historyItemSchema), truncated: z.boolean() });
export type ThreadHistory = z.infer<typeof historySchema>;

/** Who answers when no rule decides. Stored in the plugin's KV store, edited in its settings section. */
const reviewerChoiceSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("model"),
    providerId: z.string().min(1),
    model: z.string().min(1),
    reasoningLevel: z.string().min(1).optional(),
  }),
  z.object({ kind: z.literal("same-as-thread") }),
  z.object({ kind: z.literal("rules-only") }),
]);
export type ReviewerChoice = z.infer<typeof reviewerChoiceSchema>;
const DEFAULT_REVIEWER: ReviewerChoice = { kind: "model", providerId: "claude-code", model: "claude-haiku-5-5", reasoningLevel: "low" };
const REVIEWER_KEY = "reviewer";

const DEFAULT_RULES = {
  allowRules: "command(git status)\ncommand(git diff)\ncommand(git log)\ncommand(ls)\nmcp(bb-bridge/*)",
  guardedRules: "command(sudo)\ncommand(git push --force)\ncommand(git push -f)",
  denyRules: "command(rm -rf /)",
};

const preScreenServices = ["off", "openrouter", "typesafe-jev", "perplexity-decider", "subq-snap", "custom"] as const;

const fallbackReviewerSchema = z.object({
  providerId: z.string().min(1),
  model: z.string().min(1),
  reasoningLevel: z.string().min(1).optional(),
});
export type FallbackReviewer = z.infer<typeof fallbackReviewerSchema>;

const cooldownInfoSchema = z.object({
  key: z.string(),
  providerId: z.string(),
  model: z.string().nullable(),
  kind: z.enum(["rate-limit", "unavailable", "auth", "timeout", "session", "unknown"]),
  reason: z.string(),
  until: z.number(),
  routedByPool: z.boolean(),
});
export type CooldownInfo = z.infer<typeof cooldownInfoSchema>;

/** Minimal schemas for optional Account Pooler RPCs; passthrough keeps us resilient to newer pool versions. */
const retryAvailabilityOutputSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("not-routed") }),
  z.object({ kind: z.literal("ready") }),
  z.object({ kind: z.literal("blocked"), retryAt: z.number() }),
  z.object({ kind: z.literal("unavailable"), reason: z.string() }),
]);

const poolWindowSchema = z
  .object({
    utilization: z.number().nullable().optional().default(null),
    resetAt: z.number().nullable().optional().default(null),
    status: z.string().nullable().optional().default(null),
  })
  .passthrough();

const accountPoolStatusOutputSchema = z
  .object({
    routing: z.object({ claude: z.boolean(), codex: z.boolean() }).passthrough(),
    parent: z
      .object({
        mode: z.enum(["proxy", "isolate"]),
        availability: z.object({ claude: z.boolean(), codex: z.boolean() }).passthrough(),
      })
      .passthrough()
      .nullable()
      .optional()
      .default(null),
    accounts: z.array(
      z
        .object({
          id: z.string(),
          provider: z.enum(["claude", "codex"]),
          kind: z.enum(["oauth", "api-key"]),
          enabled: z.boolean(),
          status: z.enum(["disabled", "ready", "held", "exhausted", "error"]),
          error: z.string().nullable().optional().default(null),
          heldUntil: z.number().nullable().optional().default(null),
          usageRestriction: z
            .object({ reason: z.string(), resetAt: z.number().nullable().optional().default(null) })
            .passthrough()
            .nullable()
            .optional()
            .default(null),
          extraUsage: z
            .object({ status: z.enum(["allowed", "rejected"]) })
            .passthrough()
            .nullable()
            .optional()
            .default(null),
          limitWindows: z.array(poolWindowSchema).optional().default([]),
          familyWeekly: z
            .object({
              fable: poolWindowSchema.nullable().optional().default(null),
              sonnet: poolWindowSchema.nullable().optional().default(null),
              opus: poolWindowSchema.nullable().optional().default(null),
              haiku: poolWindowSchema.nullable().optional().default(null),
              other: poolWindowSchema.nullable().optional().default(null),
            })
            .passthrough()
            .optional()
            .default({ fable: null, sonnet: null, opus: null, haiku: null, other: null }),
        })
        .passthrough(),
    ),
  })
  .passthrough();

const scriptInspectModes = ["off", "prefetch", "hybrid"] as const;
const preScreenScriptPolicies = ["skip", "send", "command-only"] as const;

/** Everything the settings screen edits, kept in plugin kv (the key lives in a 0600 file). */
const configSchema = z.object({
  allowRules: z.string().max(20000).default(DEFAULT_RULES.allowRules),
  guardedRules: z.string().max(20000).default(DEFAULT_RULES.guardedRules),
  denyRules: z.string().max(20000).default(DEFAULT_RULES.denyRules),
  /** Empty means the built-in policy. */
  reviewerPolicy: z.string().max(8000, "Keep the instructions under 8000 characters").default(""),
  timeoutSeconds: z.number().int().min(10).max(300).default(60),
  /** Ordered backup reviewer models tried when the primary hits limits or is unavailable. */
  fallbackReviewers: z.array(fallbackReviewerSchema).max(5).default([]),
  /** Whether and how local scripts referenced by a command are inspected before deciding. */
  scriptInspect: z
    .object({
      mode: z.enum(scriptInspectModes).default("hybrid"),
      /** How external pre-screen handles commands that execute local scripts: skip (keep code local), send snippet, or command-only. */
      preScreen: z.enum(preScreenScriptPolicies).default("skip"),
    })
    .default({ mode: "hybrid", preScreen: "skip" }),
  preScreen: z
    .object({
      service: z.enum(preScreenServices).default("off"),
      /** Empty uses the service's default model. */
      model: z.string().max(200).default(""),
      url: z.string().max(500).default(""),
      allowBelow: z.number().min(0).max(0.5).default(0.05),
    })
    .default({ service: "off", model: "", url: "", allowBelow: 0.05 }),
  /** How many model reviews run at once, and how long an idle reviewer thread stays warm. */
  concurrency: z
    .object({
      total: z.number().int().min(1).max(12).default(4),
      perThread: z.number().int().min(1).max(4).default(2),
      /** 0 closes a reviewer thread right after it answers. */
      idleMinutes: z.number().int().min(0).max(240).default(15),
    })
    .default({ total: 4, perThread: 2, idleMinutes: 15 }),
});
export type ReviewerConfig = z.infer<typeof configSchema>;
const configPatchSchema = z.object({
  allowRules: z.string().max(20000).optional(),
  guardedRules: z.string().max(20000).optional(),
  denyRules: z.string().max(20000).optional(),
  reviewerPolicy: z.string().max(8000, "Keep the instructions under 8000 characters").optional(),
  timeoutSeconds: z.number().int().min(10).max(300).optional(),
  fallbackReviewers: z.array(fallbackReviewerSchema).max(5).optional(),
  scriptInspect: z
    .object({
      mode: z.enum(scriptInspectModes).optional(),
      preScreen: z.enum(preScreenScriptPolicies).optional(),
    })
    .optional(),
  preScreen: z
    .object({
      service: z.enum(preScreenServices).optional(),
      model: z.string().max(200).optional(),
      url: z.string().max(500).optional(),
      allowBelow: z.number().min(0).max(0.5).optional(),
    })
    .optional(),
  concurrency: z
    .object({
      total: z.number().int().min(1).max(12).optional(),
      perThread: z.number().int().min(1).max(4).optional(),
      idleMinutes: z.number().int().min(0).max(240).optional(),
    })
    .optional(),
});
const CONFIG_KEY = "config";

const poolStatusSchema = z.object({
  /** Model reviews running now. */
  running: z.number(),
  /** Requests waiting for a free slot. */
  waiting: z.number(),
  /** Hidden reviewer threads kept warm (busy or idle). */
  warm: z.number(),
  /** Threads whose requests are running or waiting. */
  threads: z.number(),
});
export type PoolStatus = z.infer<typeof poolStatusSchema>;

const configStateSchema = z.object({
  config: configSchema,
  defaultPolicy: z.string(),
  keySet: z.boolean(),
  services: z.array(z.object({ id: z.string(), label: z.string(), defaultModel: z.string() })),
});
export type ConfigState = z.infer<typeof configStateSchema>;

const PROVIDERS_KEY = "providers";
const providerChoicesSchema = z.record(z.string(), z.object({ manual: z.boolean().optional(), auto: z.boolean().optional() }));

const providerRowSchema = z.object({
  id: z.string(),
  name: z.string(),
  logoUrl: z.string().nullable(),
  hasAuto: z.boolean(),
  installed: z.boolean(),
  /** Reviewed in Ask and Accept edits. */
  manual: z.boolean(),
  /** Reviews what the provider's own Auto escalates. */
  auto: z.boolean(),
});
export type ProviderRow = z.infer<typeof providerRowSchema>;

const ruleCheckSchema = z.object({
  decision: z.enum(["allow", "deny", "guarded", "none"]),
  rule: z.string().nullable(),
});
export type RuleCheck = z.infer<typeof ruleCheckSchema>;

export const rpcContract = defineRpcContract({
  thread_state: {
    input: z.object({ threadId: z.string().min(1) }),
    output: threadStateSchema,
  },
  set_override: {
    input: z.object({ threadId: z.string().min(1), mode: z.enum(["on", "off", "default"]) }),
    output: threadStateSchema,
  },
  reviewer_get: {
    input: z.null(),
    output: reviewerChoiceSchema,
  },
  reviewer_set: {
    input: reviewerChoiceSchema,
    output: reviewerChoiceSchema,
  },
  providers_get: {
    input: z.null(),
    output: z.array(providerRowSchema),
  },
  provider_set: {
    input: z.object({ providerId: z.string().min(1), manual: z.boolean().optional(), auto: z.boolean().optional() }),
    output: z.array(providerRowSchema),
  },
  config_get: {
    input: z.null(),
    output: configStateSchema,
  },
  config_set: {
    input: configPatchSchema,
    output: configStateSchema,
  },
  key_set: {
    input: z.object({ key: z.string().max(4000).nullable() }),
    output: configStateSchema,
  },
  rule_check: {
    input: z.object({ command: z.string().min(1).max(2000) }),
    output: ruleCheckSchema,
  },
  pool_status: {
    input: z.null(),
    output: poolStatusSchema,
  },
  thread_history: {
    input: z.object({ threadId: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }),
    output: historySchema,
  },
  rule_add: {
    input: z.object({ list: z.enum(["allowRules", "guardedRules", "denyRules"]), rule: z.string().min(1).max(500) }),
    output: z.object({ added: z.boolean(), rule: z.string() }),
  },
  cooldowns_get: {
    input: z.null(),
    output: z.array(cooldownInfoSchema),
  },
  cooldowns_reset: {
    input: z.object({ key: z.string().min(1).optional() }).nullable(),
    output: z.array(cooldownInfoSchema),
  },
});

const storedSchema = z
  .object({
    override: z.enum(["on", "off"]).optional(),
    reviewing: reviewingSchema.nullable().optional(),
    counts: countsSchema.optional(),
    recent: z.array(recordSchema).optional(),
    reviewedIds: z.array(z.string()).optional(),
    warmReviewer: z.object({ threadId: z.string(), target: z.string(), turns: z.number() }).nullable().optional(),
  })
  .passthrough();
type Stored = z.infer<typeof storedSchema>;


/** One stage of a decision, for the trace log. */
interface TraceStep {
  stage: "hard-deny" | "guarded" | "allow-rule" | "precedent" | "inspect" | "pre-screen" | "queue" | "reviewer";
  result: string;
  ms?: number;
  detail?: Record<string, unknown>;
}

/** Everything about one decision that helps tune it later. Filled as the decision runs. */
interface Trace {
  steps: TraceStep[];
  context?: Record<string, unknown>;
  preScreenState?: string;
  reviewerPrompt?: string;
}

interface ReviewedThread {
  id: string;
  projectId: string;
  environmentId: string | null;
  providerId: string;
  title: string | null;
}

/** "7d", "12h", "30m" → milliseconds; anything else → 7 days. */
function parseDuration(text: string | undefined): number {
  const match = /^(\d+)([dhm])$/.exec(text ?? "");
  if (!match) return 7 * 86_400_000;
  const value = Number(match[1]);
  return value * (match[2] === "d" ? 86_400_000 : match[2] === "h" ? 3_600_000 : 60_000);
}

function errorText(error: unknown): string {
  return redactText(error instanceof Error ? error.message : String(error));
}

export default async function plugin(bb: BbPluginApi) {
  const logInfo = (message: string) => bb.log.info(redactText(message));
  const logWarn = (message: string) => bb.log.warn(redactText(message));
  const logError = (message: string) => bb.log.error(redactText(message));
  const CONFIG_CHANGED = "approval-reviewer:config";
  // The same file BB used for the old secret setting: <dataDir>/plugins/<id>/secrets/decisionApiKey, next to data.db.
  const keyFile = join(dirname(bb.storage.database().name), "secrets", "decisionApiKey");

  async function readConfig(): Promise<ReviewerConfig> {
    const parsed = configSchema.safeParse((await bb.storage.kv.get(CONFIG_KEY)) ?? {});
    return parsed.success ? parsed.data : configSchema.parse({});
  }

  function readKey(): string {
    try {
      return readFileSync(keyFile, "utf8").trim();
    } catch {
      return "";
    }
  }

  function writeKey(value: string | null) {
    if (value === null || value.trim() === "") {
      rmSync(keyFile, { force: true });
      return;
    }
    mkdirSync(dirname(keyFile), { recursive: true, mode: 0o700 });
    writeFileSync(keyFile, value.trim(), { mode: 0o600 });
  }

  async function configState(): Promise<ConfigState> {
    return {
      config: await readConfig(),
      defaultPolicy: DEFAULT_REVIEW_POLICY,
      keySet: readKey() !== "",
      services: Object.entries(DECISION_PRESETS).map(([id, preset]) => ({ id, label: preset.label, defaultModel: preset.model })),
    };
  }

  async function updateConfig(patch: z.infer<typeof configPatchSchema>): Promise<ConfigState> {
    const current = await readConfig();
    const next = configSchema.parse({
      ...current,
      ...patch,
      scriptInspect: { ...current.scriptInspect, ...(patch.scriptInspect ?? {}) },
      preScreen: { ...current.preScreen, ...(patch.preScreen ?? {}) },
      concurrency: { ...current.concurrency, ...(patch.concurrency ?? {}) },
    });
    for (const key of ["allowRules", "guardedRules", "denyRules"] as const) {
      const { errors } = parseRules(next[key]);
      if (errors.length) throw new Error(`Not a rule: ${errors[0]}. Use command(…), tool(…), mcp(…) or file(…).`);
    }
    await bb.storage.kv.set(CONFIG_KEY, next);
    limits = next.concurrency;
    pump();
    void trimAll();
    bb.realtime.publish(CONFIG_CHANGED, null);
    return configState();
  }

  function checkRules(config: ReviewerConfig, line: string): RuleCheck {
    const request: RequestSummary = { kind: "command", headline: line, command: line, cwd: null, tool: null, paths: [], network: false, details: [] };
    const hard = matchingRule(request, parseRules(config.denyRules).rules);
    if (hard) return { decision: "deny", rule: hard.source };
    const guardedRule = matchingRule(request, parseRules(config.guardedRules).rules);
    if (guardedRule) return { decision: "guarded", rule: guardedRule.source };
    const result = applyRules(request, parseRules(config.allowRules).rules, []);
    if (result?.decision === "allow") return { decision: "allow", rule: result.rule.source };
    if (result?.decision === "deny") return { decision: "deny", rule: result.rule.source };
    return { decision: "none", rule: null };
  }

  type ActiveReview = { headline: string; startedAt: number; reviewer?: string };
  const inFlight = new Set<string>();
  /** Requests under review now, per thread; the newest is the thread's "Reviewing…". */
  const activeReviews = new Map<string, Map<string, ActiveReview>>();
  /** Every running review's controller, so a plugin reload can stop them. */
  const controllers = new Set<AbortController>();
  let disposed = false;
  bb.onDispose(() => {
    disposed = true;
    for (const controller of controllers) controller.abort();
  });

  function setActive(threadId: string, interactionId: string, value: ActiveReview | null): boolean {
    const forThread = activeReviews.get(threadId) ?? new Map<string, ActiveReview>();
    const had = forThread.has(interactionId);
    if (value) forThread.set(interactionId, sanitizeReviewValue(value));
    else forThread.delete(interactionId);
    if (forThread.size) activeReviews.set(threadId, forThread);
    else activeReviews.delete(threadId);
    return had || value !== null;
  }

  function currentReviewing(threadId: string): ActiveReview | null {
    const active = [...(activeReviews.get(threadId)?.values() ?? [])];
    return active.sort((left, right) => right.startedAt - left.startedAt)[0] ?? null;
  }

  /**
   * Runs one change of a thread's metadata at a time. Parallel reviews of one
   * thread read, change and write it; without this the later write drops the
   * earlier one's decision.
   */
  const threadLocks = new Map<string, Promise<unknown>>();
  function withThreadLock<T>(threadId: string, run: () => Promise<T>): Promise<T> {
    const result = (threadLocks.get(threadId) ?? Promise.resolve()).then(run, run);
    const tail = result.catch(() => {});
    threadLocks.set(threadId, tail);
    void tail.then(() => {
      if (threadLocks.get(threadId) === tail) threadLocks.delete(threadId);
    });
    return result;
  }

  /** Writes the thread's "Reviewing…" from the reviews running now. */
  function syncReviewing(threadId: string): Promise<void> {
    return withThreadLock(threadId, () => writeStored(threadId, { reviewing: currentReviewing(threadId) }));
  }

  async function interactionStatus(threadId: string, interactionId: string): Promise<string | null> {
    const interaction = await bb.sdk.threads.interactions.get({ threadId, interactionId }).catch(() => null);
    return interaction?.status ?? null;
  }

  const watchers = new Set<() => void>();
  bb.onDispose(() => {
    for (const stop of [...watchers]) stop();
  });

  /**
   * Calls `onSettled` once when the approval stops waiting: you answered it,
   * the agent withdrew it, or bb expired it. bb has no event for that, so it
   * polls. Returns a stop function; it also stops by itself after `maxMs`.
   */
  function watchSettled(threadId: string, interactionId: string, everyMs: number, onSettled: () => void, maxMs = 30 * 60_000): () => void {
    let stopped = false;
    let checking = false;
    let unknown = 0;
    const until = Date.now() + maxMs;
    const stop = () => {
      stopped = true;
      clearInterval(timer);
      watchers.delete(stop);
    };
    const timer = setInterval(() => {
      if (checking || stopped) return;
      if (Date.now() > until) return stop();
      checking = true;
      void interactionStatus(threadId, interactionId)
        .then((status) => {
          if (stopped) return;
          // null: could not read it. Try again, but a thread that was deleted
          // answers nothing for good, so give up after a while.
          if (status === null) {
            unknown += 1;
            if (unknown >= WATCH_UNKNOWN_LIMIT) stop();
            return;
          }
          unknown = 0;
          if (status === "pending") return;
          stop();
          onSettled();
        })
        .finally(() => {
          checking = false;
        });
    }, everyMs);
    watchers.add(stop);
    return stop;
  }

  const TRACE_KEEP_DAYS = 90;
  const TRACE_KEEP_ROWS = 20000;
  const db = bb.storage.database();
  bb.storage.migrate(db, [
    `CREATE TABLE IF NOT EXISTS traces (
      interaction_id TEXT PRIMARY KEY,
      at INTEGER NOT NULL,
      thread_id TEXT NOT NULL,
      provider_id TEXT NOT NULL,
      permission_mode TEXT,
      request_json TEXT NOT NULL,
      steps_json TEXT NOT NULL,
      context_json TEXT,
      pre_screen_state TEXT,
      reviewer_prompt TEXT,
      decision TEXT NOT NULL,
      decided_by TEXT NOT NULL,
      reason TEXT NOT NULL,
      total_ms INTEGER NOT NULL,
      outcome TEXT,
      outcome_at INTEGER
    )`,
    `CREATE INDEX IF NOT EXISTS traces_at ON traces (at)`,
    `CREATE INDEX IF NOT EXISTS traces_thread ON traces (thread_id, at)`,
  ]);
  const insertTrace = db.prepare(`INSERT OR REPLACE INTO traces
    (interaction_id, at, thread_id, provider_id, permission_mode, request_json, steps_json, context_json, pre_screen_state, reviewer_prompt, decision, decided_by, reason, total_ms)
    VALUES (@interactionId, @at, @threadId, @providerId, @permissionMode, @request, @steps, @context, @preScreenState, @reviewerPrompt, @decision, @by, @reason, @totalMs)`);
  let insertsSincePrune = 0;

  /** Keeps one row per decision; never fails a review. */
  function saveTrace(entry: {
    interactionId: string;
    at: number;
    threadId: string;
    providerId: string;
    permissionMode: string | null;
    request: RequestSummary;
    trace: Trace;
    decision: Decision;
    by: string;
    reason: string;
    totalMs: number;
  }) {
    try {
      insertTrace.run({
        interactionId: entry.interactionId,
        at: entry.at,
        threadId: entry.threadId,
        providerId: entry.providerId,
        permissionMode: entry.permissionMode,
        request: JSON.stringify(sanitizeRequest(entry.request)),
        steps: JSON.stringify(sanitizeReviewValue(entry.trace.steps)),
        context: entry.trace.context ? JSON.stringify(sanitizeReviewValue(entry.trace.context)) : null,
        preScreenState: entry.trace.preScreenState ? redactText(entry.trace.preScreenState) : null,
        reviewerPrompt: entry.trace.reviewerPrompt ? redactText(entry.trace.reviewerPrompt) : null,
        decision: entry.decision,
        by: entry.by,
        reason: redactText(entry.reason),
        totalMs: entry.totalMs,
      });
      if (++insertsSincePrune >= 200) {
        insertsSincePrune = 0;
        db.prepare(`DELETE FROM traces WHERE at < ?`).run(Date.now() - TRACE_KEEP_DAYS * 86_400_000);
        // Rows older than the newest TRACE_KEEP_ROWS, found through the index on `at`.
        db.prepare(`DELETE FROM traces WHERE at < (SELECT at FROM traces ORDER BY at DESC LIMIT 1 OFFSET ?)`).run(TRACE_KEEP_ROWS);
      }
    } catch (error) {
      logWarn(`could not save trace: ${errorText(error)}`);
    }
  }

  interface TraceDbRow {
    interaction_id: string;
    at: number;
    thread_id: string;
    provider_id: string;
    permission_mode: string | null;
    request_json: string;
    steps_json: string;
    context_json: string | null;
    pre_screen_state: string | null;
    reviewer_prompt: string | null;
    decision: string;
    decided_by: string;
    reason: string;
    total_ms: number;
    outcome: string | null;
    outcome_at: number | null;
  }

  /** Fills in the user's own decision on requests the reviewer left to them, once they settled. */
  async function resolveOutcomes(rows: TraceDbRow[]) {
    const update = db.prepare(`UPDATE traces SET outcome = ?, outcome_at = ? WHERE interaction_id = ?`);
    for (const row of rows) {
      if (row.decision !== "ask" || row.outcome !== null) continue;
      const interaction = await bb.sdk.threads.interactions
        .get({ threadId: row.thread_id, interactionId: row.interaction_id })
        .catch(() => null);
      if (!interaction || interaction.status === "pending" || interaction.status === "resolving") continue;
      const decision = (interaction.resolution as { decision?: unknown } | null)?.decision;
      const outcome = decision === "deny" ? "deny" : decision === "allow_once" || decision === "allow_for_session" ? "allow" : "none";
      update.run(outcome, interaction.resolvedAt ?? Date.now(), row.interaction_id);
      row.outcome = outcome;
    }
  }

  function selectTraces(args: { threadId?: string; sinceMs?: number; limit: number }): TraceDbRow[] {
    const where: string[] = [];
    const params: unknown[] = [];
    if (args.threadId) {
      where.push("thread_id = ?");
      params.push(args.threadId);
    }
    if (args.sinceMs) {
      where.push("at >= ?");
      params.push(Date.now() - args.sinceMs);
    }
    return db
      .prepare(`SELECT * FROM traces ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY at DESC LIMIT ?`)
      .all(...params, args.limit) as TraceDbRow[];
  }

  function toTraceRow(row: TraceDbRow): TraceRow {
    return {
      at: row.at,
      decision: row.decision as Decision,
      by: row.decided_by,
      totalMs: row.total_ms,
      steps: JSON.parse(row.steps_json),
      outcome: row.outcome === "allow" || row.outcome === "deny" ? row.outcome : null,
    };
  }
  let providerCache: { at: number; providers: ProviderSummary[] } | null = null;

  interface ProviderSummary {
    id: string;
    name: string;
    logoUrl: string | null;
    hasAuto: boolean;
  }

  async function listProviders(): Promise<ProviderSummary[]> {
    if (providerCache && Date.now() - providerCache.at < 60_000) return providerCache.providers;
    const providers = (await bb.sdk.providers.list()).map((provider) => ({
      id: provider.id,
      name: provider.displayName || provider.id,
      logoUrl: provider.logoUrl ?? null,
      hasAuto: (provider.capabilities?.permissionModes as readonly string[] | undefined)?.includes("auto") ?? false,
    }));
    providerCache = { at: Date.now(), providers };
    return providers;
  }

  async function providersWithAuto(): Promise<Set<string>> {
    return new Set((await listProviders()).filter((provider) => provider.hasAuto).map((provider) => provider.id));
  }

  async function readProviderChoices(): Promise<z.infer<typeof providerChoicesSchema>> {
    const parsed = providerChoicesSchema.safeParse(await bb.storage.kv.get(PROVIDERS_KEY));
    return parsed.success ? parsed.data : {};
  }

  function scopeOf(choices: z.infer<typeof providerChoicesSchema>, providerId: string, hasAuto: boolean): ProviderScope {
    const fallback = defaultProviderScope(hasAuto);
    const choice = choices[providerId] ?? {};
    return { manual: choice.manual ?? fallback.manual, auto: hasAuto ? (choice.auto ?? fallback.auto) : false };
  }

  async function providerRows(): Promise<ProviderRow[]> {
    const [choices, installed] = await Promise.all([readProviderChoices(), listProviders()]);
    const rows: ProviderRow[] = installed.map((provider) => ({ ...provider, installed: true, ...scopeOf(choices, provider.id, provider.hasAuto) }));
    // Choices for providers that are not installed now stay visible, so they can be cleared.
    for (const [id, choice] of Object.entries(choices)) {
      if (rows.some((row) => row.id === id)) continue;
      const hasAuto = choice.auto !== undefined;
      rows.push({ id, name: id, logoUrl: null, hasAuto, installed: false, ...scopeOf(choices, id, hasAuto) });
    }
    return rows;
  }

  async function setProviderScope(providerId: string, change: { manual?: boolean; auto?: boolean }): Promise<ProviderRow[]> {
    const choices = { ...(await readProviderChoices()) };
    choices[providerId] = { ...choices[providerId], ...change };
    await bb.storage.kv.set(PROVIDERS_KEY, choices);
    bb.realtime.publish(PROVIDERS_CHANGED, null);
    return providerRows();
  }

  async function forgetProvider(providerId: string): Promise<ProviderRow[]> {
    const choices = { ...(await readProviderChoices()) };
    delete choices[providerId];
    await bb.storage.kv.set(PROVIDERS_KEY, choices);
    bb.realtime.publish(PROVIDERS_CHANGED, null);
    return providerRows();
  }

  async function readStored(threadId: string): Promise<Stored> {
    try {
      const parsed = storedSchema.safeParse(await bb.sdk.threads.getPluginMetadata({ threadId, pluginId: PLUGIN_ID }));
      return parsed.success ? sanitizeReviewValue(parsed.data) : {};
    } catch {
      return {};
    }
  }

  async function writeStored(threadId: string, set: Record<string, unknown>, remove: string[] = []) {
    if ("reviewing" in set) await trackReviewing(threadId, set.reviewing != null);
    await bb.sdk.threads.updatePluginMetadata({
      threadId,
      pluginId: PLUGIN_ID,
      set: JSON.parse(JSON.stringify(sanitizeReviewValue(set))),
      ...(remove.length ? { remove } : {}),
    });
    bb.realtime.publish(CHANGED, { threadId });
  }

  interface TurnFacts {
    /** How many turn requests were read; fewer than asked means the thread has no more. */
    scanned: number;
    /** Every turn the full scan would read is here: the thread had fewer, or this was the full scan. */
    complete: boolean;
    permissionMode: PermissionMode | null;
    model: string | null;
    reasoningLevel: string | null;
    /** Timestamp of the newest user message in this thread, used to scope per-turn caches. */
    latestUserAt: number | null;
    /** Everything the user typed in this thread, newest first. */
    messages: string[];
  }

  /** Up to `max` events of one type, newest first, in pages of the API's limit. */
  async function listEventsNewestFirst(
    threadId: string,
    type: "client/turn/requested" | "system/interaction/lifecycle",
    max: number,
  ) {
    const rows: Awaited<ReturnType<typeof bb.sdk.threads.events.list>> = [];
    let beforeSeq: string | undefined;
    while (rows.length < max) {
      const size = Math.min(EVENT_PAGE, max - rows.length);
      const page = await bb.sdk.threads.events.list({
        threadId,
        types: [type],
        order: "desc",
        limit: String(size),
        ...(beforeSeq ? { beforeSeq } : {}),
      });
      rows.push(...page);
      if (page.length < size) break;
      beforeSeq = String(page[page.length - 1]!.seq);
    }
    return rows.slice(0, max);
  }

  /**
   * The permission mode, model and reasoning level of the thread's newest
   * turns, from a short read; the full scan only when those turns name no mode.
   */
  async function turnSettings(threadId: string): Promise<TurnFacts> {
    const turn = await latestUserTurn(threadId, SETTINGS_SCAN);
    if (turn.permissionMode !== null || turn.scanned < SETTINGS_SCAN) return turn;
    return latestUserTurn(threadId);
  }

  /** The thread's current permission mode, model and reasoning level, and the latest request the user typed. */
  async function latestUserTurn(threadId: string, scan = USER_MESSAGE_SCAN): Promise<TurnFacts> {
    try {
      const rows = await listEventsNewestFirst(threadId, "client/turn/requested", scan);
      const messages: string[] = [];
      let permissionMode: PermissionMode | null = null;
      let model: string | null = null;
      let reasoningLevel: string | null = null;
      let latestUserAt: number | null = null;
      for (const row of rows) {
        const data = row.data as Record<string, unknown>;
        const execution = (data.execution ?? {}) as { permissionMode?: unknown; model?: unknown; reasoningLevel?: unknown };
        const mode = execution.permissionMode;
        if (permissionMode === null && (mode === "accept-edits" || mode === "auto" || mode === "full")) permissionMode = mode;
        if (model === null && typeof execution.model === "string") model = execution.model;
        if (reasoningLevel === null && typeof execution.reasoningLevel === "string") reasoningLevel = execution.reasoningLevel;
        if (data.initiator !== "user" || typeof data.originPluginId === "string") continue;
        if (latestUserAt === null) latestUserAt = row.createdAt;
        const input = Array.isArray(data.input) ? (data.input as unknown[]) : [];
        const text = input
          .map((item) => {
            const part = item as { type?: unknown; text?: unknown };
            return part.type === "text" && typeof part.text === "string" ? part.text : "";
          })
          .join("\n")
          .trim();
        if (text) messages.push(text);
      }
      return { scanned: rows.length, complete: rows.length < scan || scan >= USER_MESSAGE_SCAN, permissionMode, model, reasoningLevel, latestUserAt, messages };
    } catch (error) {
      logWarn(`could not read ${threadId}'s turns: ${errorText(error)}`);
      return { scanned: 0, complete: false, permissionMode: null, model: null, reasoningLevel: null, latestUserAt: null, messages: [] };
    }
  }

  /**
   * Approvals already settled in this thread, by the user (any that this
   * reviewer did not settle) or by the reviewer.
   */
  async function pastDecisions(threadId: string, reviewedIds: ReadonlySet<string>): Promise<PastDecision[]> {
    try {
      const rows = await listEventsNewestFirst(threadId, "system/interaction/lifecycle", DECISION_SCAN);
      const past: PastDecision[] = [];
      const seen = new Set<string>();
      for (const row of rows) {
        const interaction = (row.data as { interaction?: Record<string, unknown> }).interaction;
        if (!interaction || interaction.status !== "resolved" || typeof interaction.id !== "string" || seen.has(interaction.id)) continue;
        const decision = (interaction.resolution as { decision?: unknown } | undefined)?.decision;
        if (decision !== "allow_once" && decision !== "allow_for_session" && decision !== "deny") continue;
        const request = summarizeApproval(interaction.payload);
        if (!request) continue;
        seen.add(interaction.id);
        past.push({
          at: row.createdAt,
          decision: decision === "deny" ? "deny" : "allow",
          by: reviewedIds.has(interaction.id) ? "reviewer" : "user",
          request,
        });
      }
      return past;
    } catch (error) {
      logWarn(`could not read ${threadId}'s decisions: ${errorText(error)}`);
      return [];
    }
  }

  async function readReviewerChoice(): Promise<ReviewerChoice> {
    const parsed = reviewerChoiceSchema.safeParse(await bb.storage.kv.get(REVIEWER_KEY));
    return parsed.success ? parsed.data : DEFAULT_REVIEWER;
  }

  /** How the thread's segment names the reviewer. */
  function describeReviewer(choice: ReviewerChoice, turn: TurnFacts, providerId: string): string {
    switch (choice.kind) {
      case "rules-only":
        return "Rules only";
      case "same-as-thread":
        return `Same as this thread (${providerId}${turn.model ? ` · ${turn.model}` : ""})`;
      case "model":
        return `${choice.providerId} · ${choice.model}`;
    }
  }

  async function scopeFor(threadId: string, providerId: string, permissionMode: PermissionMode | null) {
    const stored = await readStored(threadId);
    const hasAuto = (await providersWithAuto()).has(providerId);
    const verdict = reviewerActive({
      permissionMode,
      providerId,
      threadOverride: stored.override ?? null,
      provider: scopeOf(await readProviderChoices(), providerId, hasAuto),
    });
    return { ...verdict, stored };
  }

  async function threadState(threadId: string): Promise<ThreadReviewState> {
    // This runs every few seconds while an approval waits, so the reads that
    // do not depend on each other go out together. Only the permission mode
    // and model are needed from the turns, and the newest turns carry them.
    // A failed read fails the whole call, so the UI keeps what it shows
    // instead of hiding the "left to you" row or inventing one.
    const [found, turn, choice, pending] = await Promise.all([
      bb.sdk.threads.get({ threadId }),
      turnSettings(threadId),
      readReviewerChoice(),
      bb.sdk.threads.interactions.list({ threadId }),
    ]);
    const providerId = found.providerId;
    const { permissionMode } = turn;
    const scope = await scopeFor(threadId, providerId, permissionMode);
    // The newest request left to you that still waits; an older one stays
    // shown after a newer one is settled.
    const waitingIds = new Set(pending.filter((interaction) => interaction.status === "pending").map((interaction) => interaction.id));
    const ask = (scope.stored.recent ?? []).find((entry) => entry.decision === "ask" && waitingIds.has(entry.interactionId));
    const waitingOnYou: ThreadReviewState["waitingOnYou"] = ask ? { headline: ask.headline, reason: ask.reason } : null;
    return {
      reviewer: describeReviewer(choice, turn, providerId),
      waitingOnYou,
      active: scope.active,
      why: scope.why,
      override: scope.stored.override ?? null,
      permissionMode,
      reviewing: scope.stored.reviewing ?? null,
      counts: scope.stored.counts ?? { allow: 0, deny: 0, ask: 0 },
      recent: scope.stored.recent ?? [],
    };
  }

  async function setOverride(threadId: string, mode: "on" | "off" | "default") {
    if (mode === "default") await writeStored(threadId, {}, ["override"]);
    else await writeStored(threadId, { override: mode satisfies ThreadOverride });
    return threadState(threadId);
  }

  async function disposeReviewer(threadId: string) {
    await bb.sdk.threads.stop({ threadId }).catch(() => {});
    await bb.sdk.threads.delete({ threadId, childThreadsConfirmed: true }).catch((error: unknown) => {
      logWarn(`could not delete reviewer thread ${threadId}: ${errorText(error)}`);
    });
  }

  /** The last event sequence of a thread, so a later answer can be told apart from earlier ones. */
  async function lastSeq(threadId: string): Promise<number> {
    const [row] = await bb.sdk.threads.events.list({ threadId, order: "desc", limit: "1" });
    return row?.seq ?? 0;
  }

  class ReviewerTurnError extends Error {
    readonly timedOut: boolean;
    constructor(message: string, timedOut = false) {
      super(message);
      this.timedOut = timedOut;
    }
  }

  class AttemptFailedError extends Error {
    readonly classified: ClassifiedFailure;
    readonly poolAvailability: PoolAvailabilityHint;
    readonly target: ReviewerModelTarget;
    readonly ms: number;
    constructor(args: {
      classified: ClassifiedFailure;
      poolAvailability: PoolAvailabilityHint;
      target: ReviewerModelTarget;
      ms: number;
    }) {
      super(args.classified.reason);
      this.classified = args.classified;
      this.poolAvailability = args.poolAvailability;
      this.target = args.target;
      this.ms = args.ms;
    }
  }

  // -------------------------------------------------------------------------
  // Cooldowns (in-memory circuit breaker), Account Pooler hints & host health.

  interface CooldownEntry {
    key: string;
    providerId: string;
    model: string | null;
    kind: ReviewerFailureKind;
    reason: string;
    until: number;
    streak: number;
    routedByPool: boolean;
  }
  const cooldowns = new Map<string, CooldownEntry>();

  function publishCooldowns() {
    if (!disposed) bb.realtime.publish(COOLDOWNS_CHANGED, null);
  }

  function pruneCooldowns(now = Date.now()): boolean {
    let changed = false;
    for (const [key, entry] of cooldowns) {
      if (entry.until <= now) {
        cooldowns.delete(key);
        changed = true;
      }
    }
    return changed;
  }

  function activeCooldowns(now = Date.now()): CooldownInfo[] {
    if (pruneCooldowns(now)) publishCooldowns();
    return [...cooldowns.values()]
      .sort((left, right) => left.until - right.until)
      .map(({ streak: _streak, ...info }) => info);
  }

  function findCooldown(target: ReviewerModelTarget, hostId: string | null, routedByPool: boolean, now = Date.now()): CooldownEntry | null {
    if (pruneCooldowns(now)) publishCooldowns();
    for (const key of candidateCooldownKeys(target, hostId, routedByPool)) {
      const entry = cooldowns.get(key);
      if (entry && entry.until > now) return entry;
    }
    return null;
  }

  function clearTargetCooldowns(target: ReviewerModelTarget, hostId: string | null, routedByPool: boolean) {
    let changed = false;
    for (const key of candidateCooldownKeys(target, hostId, routedByPool)) {
      if (cooldowns.delete(key)) changed = true;
    }
    if (changed) publishCooldowns();
  }

  function recordCooldown(args: {
    target: ReviewerModelTarget;
    hostId: string | null;
    classified: ClassifiedFailure;
    poolAvailability: PoolAvailabilityHint;
    routedByPool: boolean;
    now?: number;
  }): number | null {
    const now = args.now ?? Date.now();
    const scope = args.classified.kind === "auth" ? "auth" : "model";
    const key = cooldownKey({ target: args.target, hostId: args.hostId, scope, routedByPool: args.routedByPool });
    const previous = cooldowns.get(key);
    const streak = previous ? previous.streak + 1 : 0;
    const until = computeCooldownUntil({
      failure: args.classified,
      poolAvailability: args.poolAvailability,
      now,
      consecutiveFailures: streak,
    });
    if (until === null || until <= now) return null;
    cooldowns.set(key, {
      key,
      providerId: args.target.providerId,
      model: scope === "auth" ? null : args.target.model,
      kind: args.classified.kind,
      reason: redactText(args.classified.reason).slice(0, 240),
      until,
      streak,
      routedByPool: args.routedByPool,
    });
    publishCooldowns();
    return until;
  }

  function resetCooldowns(key?: string): CooldownInfo[] {
    let changed = false;
    if (key) {
      changed = cooldowns.delete(key);
    } else if (cooldowns.size > 0) {
      cooldowns.clear();
      changed = true;
    }
    if (changed) publishCooldowns();
    return activeCooldowns();
  }

  let accountPoolCache: { at: number; status: AccountPoolStatusSnapshot | null } | null = null;
  async function readAccountPoolStatus(force = false): Promise<AccountPoolStatusSnapshot | null> {
    if (!force && accountPoolCache && Date.now() - accountPoolCache.at < ACCOUNT_POOL_CACHE_MS) {
      return accountPoolCache.status;
    }
    try {
      const status = await bb.sdk.plugins.callRpc({
        pluginId: ACCOUNT_POOL_PLUGIN_ID,
        method: "status.get",
        input: null,
        outputSchema: accountPoolStatusOutputSchema,
        signal: AbortSignal.timeout(ACCOUNT_POOL_TIMEOUT_MS),
      });
      accountPoolCache = { at: Date.now(), status };
      return status;
    } catch {
      // Account Pooler is not installed, disabled, or unavailable.
      accountPoolCache = { at: Date.now(), status: null };
      return null;
    }
  }

  /**
   * Asks discoverable retry-availability providers (notably Account Pooler)
   * whether a failed reviewer turn was routed through a pool and when the
   * earliest usable account recovers. Must run BEFORE the reviewer thread is deleted.
   */
  async function queryPoolRetryAvailability(threadId: string, requestId: string): Promise<PoolAvailabilityHint> {
    try {
      const sources = await bb.sdk.plugins.experimental_discoverRpc({
        method: RETRY_AVAILABILITY_METHOD,
        signal: AbortSignal.timeout(1500),
      });
      for (const source of sources) {
        try {
          const result = await bb.sdk.plugins.callRpc({
            pluginId: source.pluginId,
            method: RETRY_AVAILABILITY_METHOD,
            input: { threadId, requestId },
            outputSchema: retryAvailabilityOutputSchema,
            signal: AbortSignal.timeout(2500),
          });
          if (result.kind !== "not-routed") return result;
        } catch (error) {
          logWarn(`retry availability RPC (${source.pluginId}) failed for ${threadId}: ${errorText(error)}`);
        }
      }
    } catch {
      // Discovery unavailable on older servers or transient error.
    }
    return { kind: "not-routed" };
  }

  interface EnvironmentInfo {
    hostId: string | null;
    rootPath: string | null;
  }
  const envInfoCache = new Map<string, EnvironmentInfo>();
  async function getEnvironmentInfo(environmentId: string): Promise<EnvironmentInfo> {
    const cached = envInfoCache.get(environmentId);
    if (cached) return cached;
    try {
      const env = await bb.sdk.environments.get({ environmentId });
      const raw = env as { hostId?: unknown; host?: { id?: unknown }; path?: unknown };
      const hostId = raw.hostId ?? raw.host?.id;
      const resolved: EnvironmentInfo = {
        hostId: typeof hostId === "string" && hostId.length > 0 ? hostId : null,
        rootPath: typeof raw.path === "string" && raw.path.length > 0 ? raw.path : null,
      };
      envInfoCache.set(environmentId, resolved);
      return resolved;
    } catch {
      return { hostId: null, rootPath: null };
    }
  }

  /**
   * Reads a single local file from the reviewed thread's host, strictly inside
   * workspace (or /tmp when `allowTmp` is true for deterministic pre-fetch) and
   * never sensitive files or binaries.
   */
  async function readSafeFile(
    env: EnvironmentInfo,
    rawPath: string,
    options: { cwd?: string | null; allowTmp: boolean; maxChars?: number; signal: AbortSignal },
  ): Promise<InspectRoundEntry> {
    const resolved = resolveInspectPath(rawPath, { cwd: options.cwd, rootPath: env.rootPath, allowTmp: options.allowTmp });
    if (!resolved.ok) {
      return { path: rawPath, status: "blocked", detail: resolved.reason };
    }
    try {
      const result = await bb.sdk.files.read({
        ...(env.hostId ? { hostId: env.hostId } : {}),
        path: resolved.path,
        ...(resolved.scope === "workspace" && env.rootPath ? { rootPath: env.rootPath } : {}),
        signal: AbortSignal.any([AbortSignal.timeout(1500), options.signal]),
      });
      if (result.contentEncoding !== "utf8") {
        return { path: rawPath, status: "binary", detail: "binary file" };
      }
      // The installed SDK returns `path`, not a documented canonical/real path.
      // Recheck the returned path, but do not claim symlink confinement from it.
      const returned = resolveInspectPath(result.path, { cwd: options.cwd, rootPath: env.rootPath, allowTmp: options.allowTmp });
      if (!returned.ok || returned.scope !== resolved.scope) {
        return { path: rawPath, status: "blocked", detail: "returned path is outside the permitted inspection scope or sensitive" };
      }
      if (result.content.includes("\0")) return { path: rawPath, status: "binary", detail: "binary content" };
      const reduced = reduceCredentials(result.content);
      const { content, truncated } = truncateInspectedContent(reduced.text, options.maxChars ?? INSPECT_LIMITS.maxCharsPerFile);
      return {
        path: rawPath,
        status: "ok",
        file: {
          label: resolved.label,
          ...(resolved.scope === "tmp" ? { note: "outside workspace (/tmp)" } : {}),
          content,
          truncated,
          materialHidden: reduced.material,
        },
      };
    } catch (error) {
      if (options.signal.aborted) throw new Cancelled();
      return { path: rawPath, status: "missing", detail: errorText(error).slice(0, 120) };
    }
  }

  /**
   * Deterministically pre-fetches local scripts, Python modules, package.json
   * scripts or Makefile/justfile targets referenced by a command before any
   * model runs (0 ms overhead when a command references no local script).
   */
  async function preFetchCommandFiles(
    request: RequestSummary,
    env: EnvironmentInfo,
    trace: Trace,
    signal: AbortSignal,
  ): Promise<{ files: InspectedFile[]; incomplete: boolean }> {
    if (!request.command) return { files: [], incomplete: false };
    const { targets, dropped, unresolvedRelative, unsupportedShell } = extractCommandTargetsDetailed(request.command, request.cwd);
    if (targets.length === 0 && !dropped && !unresolvedRelative && !unsupportedShell) return { files: [], incomplete: false };
    if (!env.rootPath) return { files: [], incomplete: true };
    const startedAt = Date.now();
    const files: InspectedFile[] = [];
    const seenLabels = new Set<string>();
    const skipped: string[] = [];
    let totalChars = 0;
    // Dropped targets (over the read bound) and relative targets whose
    // directory a preceding `cd` obscured make the inspection incomplete.
    let incomplete = dropped || unresolvedRelative || Boolean(unsupportedShell);

    const addFile = (file: InspectedFile) => {
      if (seenLabels.has(file.label)) {
        // Two selected recipes in one manifest must not silently collapse to
        // the first recipe just because they share a filename.
        if (!files.some((existing) => existing.label === file.label && existing.content === file.content)) incomplete = true;
        return;
      }
      if (files.length >= INSPECT_LIMITS.maxPreFetchFiles) { incomplete = true; return; }
      const budget = INSPECT_LIMITS.maxTotalChars - totalChars;
      if (budget < 200) { incomplete = true; return; }
      const { content, truncated } = truncateInspectedContent(file.content, Math.min(INSPECT_LIMITS.maxCharsPerFile, budget));
      incomplete ||= Boolean(truncated || file.truncated || file.materialHidden);
      seenLabels.add(file.label);
      totalChars += content.length;
      files.push({ ...file, content, truncated: file.truncated || truncated });
    };

    const tryReadFile = async (rawPath: string, note?: string, cwd?: string | null) => {
      const res = await readSafeFile(env, rawPath, { cwd: cwd ?? request.cwd, allowTmp: true, signal });
      if (res.status === "ok") {
        addFile({ ...res.file, ...(note ? { note: res.file.note ? `${note}; ${res.file.note}` : note } : {}) });
        return true;
      }
      skipped.push(`${rawPath} (${res.status})`);
      return false;
    };

    const tryReadRawText = async (candidates: readonly string[], directory?: string) => {
      for (const candidate of candidates) {
        // A `cd` moved the manifest outside the workspace when its directory
        // is outside: the read follows the effective location, not the request's cwd.
        const res = await readSafeFile(env, candidate, { cwd: directory ?? request.cwd, allowTmp: Boolean(directory), maxChars: 64_000, signal });
        if (res.status === "ok") {
          incomplete ||= Boolean(res.file.truncated || res.file.materialHidden);
          return res.file;
        }
      }
      return null;
    };

    for (const target of targets) {
      if (files.length >= INSPECT_LIMITS.maxPreFetchFiles || totalChars >= INSPECT_LIMITS.maxTotalChars) { incomplete = true; break; }
      if (target.kind === "file") {
        if (!await tryReadFile(target.path)) incomplete = true;
      } else if (target.kind === "python-module") {
        let found = false;
        for (const candidate of pythonModuleCandidates(target.module)) {
          if (await tryReadFile(candidate, `python -m ${target.module}`, target.directory)) { found = true; break; }
        }
        incomplete ||= !found;
      } else if (target.kind === "package-script") {
        const pkg = await tryReadRawText(["package.json"], target.directory);
        const scriptCmd = pkg ? extractPackageScript(pkg.content, target.name) : null;
        if (scriptCmd) {
          addFile({ label: pkg!.label, note: `script "${target.name}"`, content: scriptCmd });
          // Resolve 1 nested script file if package.json runs e.g. `node scripts/deploy.mjs`.
          const nested = extractCommandTargetsDetailed(scriptCmd, target.directory);
          // Keep the existing single nested-script bound; dropped or relative
          // targets an obscured `cd` leaves unresolved make this request
          // incomplete rather than adding recursive reads.
          incomplete ||= nested.targets.length > 1 || nested.dropped || nested.unresolvedRelative || Boolean(nested.unsupportedShell);
          for (const nestedTarget of nested.targets) {
            if (nestedTarget.kind === "file") {
              if (!await tryReadFile(nestedTarget.path, `from script "${target.name}"`, target.directory)) incomplete = true;
              break;
            }
            if (nestedTarget.kind === "python-module") {
              let found = false;
              for (const candidate of pythonModuleCandidates(nestedTarget.module)) {
                if (await tryReadFile(candidate, `from script "${target.name}"`, nestedTarget.directory ?? target.directory)) { found = true; break; }
              }
              incomplete ||= !found;
              break;
            }
            incomplete = true;
          }
        } else incomplete = true;
      } else if (target.kind === "make-target") {
        const mk = await tryReadRawText(["Makefile", "makefile", "GNUmakefile"], target.directory);
        const recipe = mk ? extractMakefileTarget(mk.content, target.name) : null;
        if (recipe) {
          addFile({ label: mk!.label, note: target.name ? `target "${target.name}"` : "default target", content: recipe });
          // A recipe cut at the line bound or running other commands is not fully inspected.
          const recipeRuns = extractCommandTargetsDetailed(recipe, target.directory);
          incomplete ||= recipe.includes(RECIPE_TRUNCATED_MARK)
            || recipeRuns.targets.length > 0 || recipeRuns.dropped || recipeRuns.unresolvedRelative || Boolean(recipeRuns.unsupportedShell);
        }
        else incomplete = true;
      } else if (target.kind === "just-recipe") {
        const jf = await tryReadRawText(["justfile", "Justfile"], target.directory);
        const recipe = jf ? extractJustRecipe(jf.content, target.name) : null;
        if (recipe) {
          addFile({ label: jf!.label, note: target.name ? `recipe "${target.name}"` : "default recipe", content: recipe });
          const recipeRuns = extractCommandTargetsDetailed(recipe, target.directory);
          incomplete ||= recipe.includes(RECIPE_TRUNCATED_MARK)
            || recipeRuns.targets.length > 0 || recipeRuns.dropped || recipeRuns.unresolvedRelative || Boolean(recipeRuns.unsupportedShell);
        }
        else incomplete = true;
      }
    }

    trace.steps.push({
      stage: "inspect",
      result: files.length > 0 ? "prefetched" : "none",
      ms: Date.now() - startedAt,
      detail: { files: files.map((file) => file.label), incomplete, ...(skipped.length ? { skipped } : {}) },
    });
    return { files, incomplete };
  }

  const providerHealthCache = new Map<string, { at: number; ttlMs: number; states: Map<string, { status: string; statusMessage: string | null }> }>();
  async function readProviderHealth(environmentId: string): Promise<Map<string, { status: string; statusMessage: string | null }>> {
    const cached = providerHealthCache.get(environmentId);
    if (cached && Date.now() - cached.at < cached.ttlMs) return cached.states;
    try {
      const response = await bb.sdk.system.providerStates({ environmentId, signal: AbortSignal.timeout(PROVIDER_HEALTH_TIMEOUT_MS) });
      const states = new Map<string, { status: string; statusMessage: string | null }>();
      for (const provider of response.providers) {
        states.set(provider.providerId, { status: provider.status, statusMessage: provider.statusMessage ?? null });
      }
      providerHealthCache.set(environmentId, { at: Date.now(), ttlMs: PROVIDER_HEALTH_CACHE_MS, states });
      return states;
    } catch {
      // On a slow server, do not stall every review on /providers/state: keep any stale snapshot and back off briefly.
      const fallback = cached?.states ?? new Map<string, { status: string; statusMessage: string | null }>();
      providerHealthCache.set(environmentId, { at: Date.now(), ttlMs: PROVIDER_HEALTH_BACKOFF_MS, states: fallback });
      return fallback;
    }
  }

  /**
   * Reads structured error and rate-limit events from a failed reviewer thread
   * (plus Account Pooler availability if routed) BEFORE the thread is deleted.
   */
  async function inspectFailedReviewerThread(
    threadId: string,
    afterSeq: number,
    fallbackMessage: string,
    timedOut: boolean,
  ): Promise<{ classified: ClassifiedFailure; poolAvailability: PoolAvailabilityHint }> {
    let errorInfo: ProviderErrorSnapshot | null = null;
    let rejectedReason: string | null = null;
    let rateLimits: RateLimitSnapshot | null = null;
    let message = fallbackMessage;
    let requestId: string | null = null;
    try {
      const rows = await bb.sdk.threads.events.list({
        threadId,
        types: ["provider/error", "client/turn/rejected", "provider/rateLimits/updated", "system/error", "client/turn/requested"],
        order: "desc",
        limit: "20",
        afterSeq: String(afterSeq),
      });
      for (const row of rows) {
        const data = row.data as Record<string, unknown>;
        if (row.type === "provider/error" && errorInfo === null) {
          const info = data.errorInfo as { category?: unknown; providerCode?: unknown; httpStatusCode?: unknown } | undefined;
          if (info && typeof info.category === "string") {
            errorInfo = {
              category: info.category,
              providerCode: typeof info.providerCode === "string" ? info.providerCode : null,
              httpStatusCode: typeof info.httpStatusCode === "number" ? info.httpStatusCode : null,
            };
          }
          if (typeof data.message === "string" && data.message.trim()) message = data.message.trim();
        } else if (row.type === "client/turn/rejected" && rejectedReason === null) {
          if (typeof data.reason === "string") rejectedReason = data.reason;
        } else if (row.type === "provider/rateLimits/updated" && rateLimits === null) {
          const rl = data.rateLimits as { status?: unknown; kind?: unknown; windows?: unknown } | undefined;
          if (rl && typeof rl.status === "string" && typeof rl.kind === "string" && Array.isArray(rl.windows)) {
            rateLimits = {
              status: rl.status,
              kind: rl.kind,
              windows: rl.windows.map((window) => {
                const w = window as { status?: unknown; resetsAtMs?: unknown };
                return {
                  status: typeof w.status === "string" ? w.status : "unknown",
                  resetsAtMs: typeof w.resetsAtMs === "number" ? w.resetsAtMs : null,
                };
              }),
            };
          }
        } else if (row.type === "system/error" && message === fallbackMessage) {
          if (typeof data.message === "string" && data.message.trim()) message = data.message.trim();
        } else if (row.type === "client/turn/requested" && requestId === null) {
          if (typeof data.requestId === "string" && data.requestId.length > 0) requestId = data.requestId;
        }
      }
    } catch {
      // Fall back to the error message we already have.
    }
    const classified = classifyReviewerFailure({ errorInfo, rejectedReason, rateLimits, timedOut, message });
    let poolAvailability: PoolAvailabilityHint = { kind: "not-routed" };
    if (classified.kind === "rate-limit" && requestId !== null) {
      poolAvailability = await queryPoolRetryAvailability(threadId, requestId);
    }
    return { classified, poolAvailability };
  }

  /** Waits for a turn that finished after `afterSeq` and returns its last agent message. */
  async function waitForAnswer(
    threadId: string,
    afterSeq: number,
    deadline: number,
    label: string,
    signal: AbortSignal,
  ): Promise<{ text: string; turnStartedAt: number | null }> {
    let waitCursor = afterSeq;
    for (;;) {
      if (signal.aborted) throw new Cancelled();
      const rows = await bb.sdk.threads.events.list({
        threadId,
        types: ["turn/started", "item/completed", "turn/completed"],
        order: "asc",
        limit: "100",
        afterSeq: String(afterSeq),
      });
      // Only a turn that started after our question counts: a turn stopped
      // earlier can still report its end (and a partial answer) late.
      const started = rows.find((row) => row.type === "turn/started");
      const newestFirst = [...rows].reverse().filter((row) => started !== undefined && row.seq > started.seq);
      const completed = newestFirst.find((row) => row.type === "turn/completed");
      if (completed) {
        const completedData = completed.data as { status?: unknown; error?: { message?: unknown } };
        if (completedData.status === "failed") {
          const msg = typeof completedData.error?.message === "string" && completedData.error.message.trim()
            ? completedData.error.message.trim()
            : `${label} reviewer turn failed`;
          throw new ReviewerTurnError(msg);
        }
        const message = newestFirst.find(
          (row) => row.type === "item/completed" && row.seq < completed.seq && (row.data as { item?: { type?: string } }).item?.type === "agentMessage",
        );
        const text = (message?.data as { item?: { text?: unknown } } | undefined)?.item?.text;
        if (typeof text === "string" && text.trim()) {
          return { text, turnStartedAt: started?.createdAt ?? null };
        }
        throw new ReviewerTurnError(`${label} reviewer finished without an answer`);
      }
      const current = await bb.sdk.threads.get({ threadId });
      if (current.status === "error") throw new ReviewerTurnError(`${label} reviewer thread failed`);
      if (Date.now() > deadline) throw new ReviewerTurnError(`${label} reviewer gave no answer in time`, true);
      // Sleep until the next turn ends (bb answers as soon as it does) rather
      // than asking four times a second. A turn that ends is checked above on
      // the next pass; a failed wait falls back to a short pause.
      const waitMs = Math.max(250, Math.min(ANSWER_WAIT_MS, deadline - Date.now()));
      const ended = await bb.sdk.threads.events
        .wait({ threadId, type: "turn/completed", afterSeq: String(waitCursor), waitMs: String(waitMs), signal })
        .catch(async () => {
          if (!signal.aborted) await new Promise((resolve) => setTimeout(resolve, 250));
          return null;
        });
      if (ended) waitCursor = ended.seq;
    }
  }

  // -------------------------------------------------------------------------
  // Reviewer pool. Model reviews run in hidden threads BB owns, on the
  // reviewed thread's machine and checkout. Each reviewed thread keeps up to
  // `perThread` warm reviewer threads (so its requests run in parallel and
  // later ones skip the session start); at most `total` reviews run at once
  // across all threads, the rest wait in order. Time waiting counts toward the
  // timeout, after which the request is left to the user. A reviewer thread
  // is replaced after WARM_TURNS questions or a model change, closed after
  // `idleMinutes` without use, and goes away with the reviewed thread.

  interface PooledReviewer {
    threadId: string;
    ownerId: string;
    target: string;
    turns: number;
    lastUsedAt: number;
    busy: boolean;
  }
  const REVIEWERS_KEY = "reviewers";
  const REVIEWING_KEY = "reviewingThreads";
  const POOL_CHANGED = "approval-reviewer:pool";
  const pooledSchema = z.array(z.object({ threadId: z.string(), ownerId: z.string(), target: z.string(), turns: z.number(), lastUsedAt: z.number() }));
  const pool: PooledReviewer[] = [];
  let limits: ReviewerConfig["concurrency"] = configSchema.parse({}).concurrency;
  let running = 0;
  const runningByOwner = new Map<string, number>();
  interface Waiter {
    ownerId: string;
    grant: () => void;
  }
  const waiters: Waiter[] = [];
  const reviewingThreads = new Set<string>();

  function publishPool() {
    bb.realtime.publish(POOL_CHANGED, null);
  }

  function poolStatus(): PoolStatus {
    const owners = new Set([...runningByOwner.keys(), ...waiters.map((waiter) => waiter.ownerId)]);
    return { running, waiting: waiters.length, warm: pool.length, threads: owners.size };
  }

  async function savePool() {
    // A reloaded plugin owns the pool now; an old review winding down must not overwrite it.
    if (disposed) return;
    await bb.storage.kv.set(
      REVIEWERS_KEY,
      pool.map(({ busy: _busy, ...rest }) => rest),
    );
    publishPool();
  }

  async function trackReviewing(threadId: string, on: boolean) {
    if (disposed) return;
    const had = reviewingThreads.has(threadId);
    if (on === had) return;
    if (on) reviewingThreads.add(threadId);
    else reviewingThreads.delete(threadId);
    await bb.storage.kv.set(REVIEWING_KEY, [...reviewingThreads]).catch(() => {});
  }

  function canStart(ownerId: string): boolean {
    return running < limits.total && (runningByOwner.get(ownerId) ?? 0) < limits.perThread;
  }

  function take(ownerId: string) {
    running += 1;
    runningByOwner.set(ownerId, (runningByOwner.get(ownerId) ?? 0) + 1);
  }

  /** Starts every waiting request that fits now, oldest first; a thread at its own limit does not hold up others. */
  function pump() {
    for (let index = 0; index < waiters.length; ) {
      const waiter = waiters[index]!;
      if (canStart(waiter.ownerId)) {
        waiters.splice(index, 1);
        waiter.grant();
      } else {
        index += 1;
      }
    }
    publishPool();
  }

  class QueueTimeout extends Error {}

  /** Waits for a slot until `deadline` or until `signal` aborts; returns its release. */
  function acquireSlot(ownerId: string, deadline: number, signal: AbortSignal): Promise<() => void> {
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      running -= 1;
      const left = (runningByOwner.get(ownerId) ?? 1) - 1;
      if (left <= 0) runningByOwner.delete(ownerId);
      else runningByOwner.set(ownerId, left);
      pump();
    };
    return new Promise((resolve, reject) => {
      if (signal.aborted) {
        reject(new Cancelled());
        return;
      }
      const leave = (error: Error) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        const index = waiters.indexOf(waiter);
        if (index < 0) return;
        waiters.splice(index, 1);
        publishPool();
        reject(error);
      };
      const onAbort = () => leave(new Cancelled());
      const waiter: Waiter = {
        ownerId,
        grant: () => {
          clearTimeout(timer);
          signal.removeEventListener("abort", onAbort);
          take(ownerId);
          resolve(release);
        },
      };
      const timer = setTimeout(() => leave(new QueueTimeout("no free reviewer in time")), Math.max(0, deadline - Date.now()));
      signal.addEventListener("abort", onAbort, { once: true });
      waiters.push(waiter);
      pump();
    });
  }

  async function dropReviewer(entry: PooledReviewer, disposal: "await" | "background" = "await") {
    // After a reload the new plugin owns the pool and its threads.
    if (disposed) return;
    const index = pool.indexOf(entry);
    if (index >= 0) pool.splice(index, 1);
    await savePool();
    if (disposal === "background") {
      // Stopping a hung provider can take tens of seconds. Do not spend the
      // remaining fallback budget waiting for that cleanup to finish.
      void disposeReviewer(entry.threadId);
      return;
    }
    await disposeReviewer(entry.threadId);
  }

  /**
   * Stops a reviewer's answer you no longer need (you settled the approval
   * yourself) and keeps its thread for the next request. waitForAnswer only
   * reads turns that start after a question, so the stopped turn's late end
   * is not taken for the next answer. A thread that does not settle is closed.
   */
  async function interruptReviewer(entry: PooledReviewer) {
    try {
      let hasIdentity = entry.turns > 0;
      if (!hasIdentity) {
        const identity = await bb.sdk.threads.events
          .list({ threadId: entry.threadId, types: ["thread/identity"], order: "asc", limit: "1" })
          .catch(() => []);
        hasIdentity = identity.length > 0;
      }
      if (!shouldKeepInterruptedWarm({ turns: entry.turns, hasIdentity })) {
        logInfo(`closing uninitialized cold reviewer ${entry.threadId} after cancellation`);
        await dropReviewer(entry);
        return;
      }
      await bb.sdk.threads.stop({ threadId: entry.threadId });
      const until = Date.now() + STOP_SETTLE_MS;
      for (;;) {
        const current = await bb.sdk.threads.get({ threadId: entry.threadId });
        if (current.status === "error" || current.archivedAt !== null || current.deletedAt !== null) {
          throw new Error("reviewer thread failed after the stop");
        }
        if (current.status === "idle") break;
        if (Date.now() > until) throw new Error("reviewer thread did not stop in time");
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
      entry.turns += 1;
      entry.lastUsedAt = Date.now();
      await savePool();
    } catch (error) {
      logWarn(`could not keep the interrupted reviewer ${entry.threadId}, closing it: ${errorText(error)}`);
      await dropReviewer(entry);
    }
  }

  /** Closes idle reviewers that are spent, on an old model, over the per-thread limit, or idle too long. */
  async function trim(ownerId: string | null, allowedTargets: ReadonlySet<string> | null = null) {
    if (disposed) return;
    const now = Date.now();
    const idleMs = limits.idleMinutes * 60_000;
    const owners = ownerId ? [ownerId] : [...new Set(pool.map((entry) => entry.ownerId))];
    for (const owner of owners) {
      const idle = pool
        .filter((entry) => entry.ownerId === owner && !entry.busy)
        .sort((left, right) => right.lastUsedAt - left.lastUsedAt);
      let kept = pool.filter((entry) => entry.ownerId === owner && entry.busy).length;
      for (const entry of idle) {
        const stale =
          entry.turns >= WARM_TURNS ||
          (allowedTargets !== null && !allowedTargets.has(entry.target)) ||
          now - entry.lastUsedAt >= idleMs ||
          kept >= limits.perThread;
        // A review may have taken it while an earlier one was being closed.
        if (entry.busy || !pool.includes(entry)) continue;
        if (stale) await dropReviewer(entry);
        else kept += 1;
      }
    }
  }

  async function trimAll() {
    await trim(null).catch((error: unknown) => logWarn(`could not close idle reviewers: ${errorText(error)}`));
  }

  /** Threads reviewed by 0.1.4 and earlier keep one warm reviewer in their metadata; move it into the pool. */
  async function adoptLegacyReviewer(ownerId: string) {
    const legacy = (await readStored(ownerId)).warmReviewer;
    if (!legacy) return;
    await writeStored(ownerId, {}, ["warmReviewer"]);
    if (pool.some((entry) => entry.threadId === legacy.threadId)) return;
    pool.push({ threadId: legacy.threadId, ownerId, target: legacy.target, turns: legacy.turns, lastUsedAt: Date.now(), busy: false });
    await savePool();
  }

  async function askReviewer(
    entry: PooledReviewer,
    prompt: string,
    deadline: number,
    target: ReviewerModelTarget,
    startedAt: number,
    trace: Trace,
    signal: AbortSignal,
    fallbackIndex: number,
    kind: "warm" | "inspect" = "warm",
  ): Promise<{ text: string; afterSeq: number }> {
    const afterSeq = await lastSeq(entry.threadId);
    if (signal.aborted) throw new Cancelled();
    const prefix = kind === "warm" ? FOLLOW_UP_PREFIX : "";
    await bb.sdk.threads.send({
      threadId: entry.threadId,
      mode: "queue-if-active",
      input: [{ type: "text", text: `${prefix}${prompt}${NO_TOOLS}`, mentions: [] }],
    });
    try {
      const answer = await waitForAnswer(entry.threadId, afterSeq, deadline, target.providerId, signal);
      await logTimings(entry.threadId, target.providerId, target.model, kind, startedAt, answer.turnStartedAt, Date.now(), afterSeq, trace, fallbackIndex);
      return { text: answer.text, afterSeq };
    } catch (error) {
      throw Object.assign(error instanceof Error ? error : new Error(String(error)), { afterSeq });
    }
  }

  async function maybeInspectRound(
    entry: PooledReviewer,
    firstOutput: string,
    target: ReviewerModelTarget,
    attemptEnd: number,
    trace: Trace,
    signal: AbortSignal,
    fallbackIndex: number,
    onInspect?: (paths: string[], reason: string) => Promise<string | null>,
  ): Promise<string> {
    if (!onInspect) return firstOutput;
    const reply = parseReviewerReply(firstOutput, true);
    if (reply.decision !== "inspect") return firstOutput;
    if (Date.now() + 3000 >= attemptEnd) {
      return JSON.stringify({
        decision: "ask",
        reason: `Reviewer asked to inspect ${reply.paths.join(", ")}, but there was not enough time left.`,
      });
    }
    const followUp = await onInspect(reply.paths, reply.reason);
    if (!followUp) return JSON.stringify({ decision: "ask", reason: reply.reason });
    const round2Start = Date.now();
    const { text } = await askReviewer(entry, followUp, attemptEnd, target, round2Start, trace, signal, fallbackIndex, "inspect");
    entry.turns += 1;
    entry.lastUsedAt = Date.now();
    await savePool();
    return text;
  }

  async function runSingleReviewerAttempt(
    reviewed: ReviewedThread,
    environmentId: string,
    target: ReviewerModelTarget,
    prompt: string,
    attemptEnd: number,
    trace: Trace,
    signal: AbortSignal,
    fallbackIndex: number,
    onInspect?: (paths: string[], reason: string) => Promise<string | null>,
  ): Promise<string> {
    const key = reviewerTargetKey(target);
    const startedAt = Date.now();
    for (;;) {
      const warm = pool.find((entry) => entry.ownerId === reviewed.id && !entry.busy && entry.target === key && entry.turns < WARM_TURNS);
      if (!warm) break;
      warm.busy = true;
      try {
        const state = await bb.sdk.threads.get({ threadId: warm.threadId }).catch(() => null);
        if (!isWarmThreadReusable(state)) {
          logInfo(`dropping non-reusable warm reviewer ${warm.threadId} (status=${state?.status ?? "missing"})`);
          await dropReviewer(warm, "background");
          continue;
        }
        const { text } = await askReviewer(warm, prompt, attemptEnd, target, startedAt, trace, signal, fallbackIndex, "warm");
        warm.turns += 1;
        warm.lastUsedAt = Date.now();
        await savePool();
        return await maybeInspectRound(warm, text, target, attemptEnd, trace, signal, fallbackIndex, onInspect);
      } catch (error) {
        if (signal.aborted) {
          // After a reload the new plugin owns this thread; leave it alone.
          if (!disposed) await interruptReviewer(warm);
          throw error;
        }
        const afterSeq = typeof (error as { afterSeq?: unknown })?.afterSeq === "number" ? (error as { afterSeq: number }).afterSeq : 0;
        const timedOut = error instanceof ReviewerTurnError && error.timedOut;
        const inspected = await inspectFailedReviewerThread(warm.threadId, afterSeq, errorText(error), timedOut);
        logWarn(`warm reviewer (${formatReviewerTarget(target)}) failed [${inspected.classified.kind}]: ${inspected.classified.reason}`);
        await dropReviewer(warm, "background");
        if (!inspected.classified.retryWarmAsCold || Date.now() >= attemptEnd) {
          throw new AttemptFailedError({
            classified: inspected.classified,
            poolAvailability: inspected.poolAvailability,
            target,
            ms: Date.now() - startedAt,
          });
        }
        break;
      } finally {
        warm.busy = false;
      }
    }
    if (signal.aborted) throw new Cancelled();
    const coldStartedAt = Date.now();
    let reviewer: { id: string };
    try {
      reviewer = await bb.sdk.threads.spawn({
        projectId: reviewed.projectId,
        providerId: target.providerId,
        ...(target.model ? { model: target.model } : {}),
        ...(target.reasoningLevel ? { reasoningLevel: target.reasoningLevel as never } : {}),
        origin: "plugin",
        originPluginId: PLUGIN_ID,
        visibility: "hidden",
        lifecycleOwnerThreadId: reviewed.id,
        parentNotifications: "off",
        permissionMode: "accept-edits",
        title: "Approval review",
        environment: { type: "reuse", environmentId },
        prompt: `${prompt}${NO_TOOLS}`,
      });
    } catch (error) {
      if (signal.aborted) throw new Cancelled();
      const classified = classifyReviewerFailure({ message: errorText(error) });
      throw new AttemptFailedError({
        classified,
        poolAvailability: { kind: "not-routed" },
        target,
        ms: Date.now() - coldStartedAt,
      });
    }
    const entry: PooledReviewer = { threadId: reviewer.id, ownerId: reviewed.id, target: key, turns: 0, lastUsedAt: Date.now(), busy: true };
    pool.push(entry);
    await savePool();
    try {
      const answer = await waitForAnswer(reviewer.id, 0, Date.now() + Math.max(1000, attemptEnd - Date.now()), target.providerId, signal);
      entry.turns = 1;
      entry.lastUsedAt = Date.now();
      await savePool();
      await logTimings(reviewer.id, target.providerId, target.model, "cold", coldStartedAt, answer.turnStartedAt, Date.now(), 0, trace, fallbackIndex);
      return await maybeInspectRound(entry, answer.text, target, attemptEnd, trace, signal, fallbackIndex, onInspect);
    } catch (error) {
      if (disposed) {
        // The new plugin owns the pool now; leave the thread alone.
        throw error;
      }
      if (signal.aborted) {
        await interruptReviewer(entry);
        throw error;
      }
      const timedOut = error instanceof ReviewerTurnError && error.timedOut;
      const inspected = await inspectFailedReviewerThread(entry.threadId, 0, errorText(error), timedOut);
      // Inspect first, then stop and delete without blocking a fallback attempt.
      await dropReviewer(entry, "background");
      throw new AttemptFailedError({
        classified: inspected.classified,
        poolAvailability: inspected.poolAvailability,
        target,
        ms: Date.now() - coldStartedAt,
      });
    } finally {
      entry.busy = false;
    }
  }

  async function runBbReviewer(
    reviewed: ReviewedThread,
    interactionId: string,
    headline: string,
    chain: readonly ReviewerModelTarget[],
    prompt: string,
    timeoutSeconds: number,
    trace: Trace,
    signal: AbortSignal,
    onInspect?: (paths: string[], reason: string) => Promise<string | null>,
  ): Promise<{ text: string; target: ReviewerModelTarget; fallbackIndex: number }> {
    if (!reviewed.environmentId) throw new Error("the reviewed thread has no environment to run the reviewer in");
    if (chain.length === 0) throw new Error("no reviewer model configured");
    const environmentId = reviewed.environmentId;
    const requestedAt = Date.now();
    const deadline = requestedAt + timeoutSeconds * 1000;
    await adoptLegacyReviewer(reviewed.id).catch(() => {});
    let release: () => void;
    try {
      release = await acquireSlot(reviewed.id, deadline, signal);
    } catch (error) {
      if (!(error instanceof QueueTimeout)) throw error;
      trace.steps.push({ stage: "queue", result: "timeout", ms: Date.now() - requestedAt });
      throw new Error(`Every reviewer was busy for ${timeoutSeconds} s (too many reviews at once), so it is left to you.`);
    }
    const queuedMs = Date.now() - requestedAt;
    if (queuedMs >= 100) trace.steps.push({ stage: "queue", result: "waited", ms: queuedMs, detail: { running, waiting: waiters.length } });

    const [envInfo, providerHealth, poolStatusSnapshot] = await Promise.all([
      getEnvironmentInfo(environmentId),
      readProviderHealth(environmentId),
      readAccountPoolStatus(),
    ]);
    const hostId = envInfo.hostId;

    const now = Date.now();
    interface CandidatePlan {
      target: ReviewerModelTarget;
      fallbackIndex: number;
      routedByPool: boolean;
    }
    const eligible: CandidatePlan[] = [];
    const cooledDown: { plan: CandidatePlan; until: number }[] = [];
    const skippedReasons: string[] = [];

    for (let fallbackIndex = 0; fallbackIndex < chain.length; fallbackIndex += 1) {
      const target = chain[fallbackIndex]!;
      const health = providerHealth.get(target.providerId);
      if (health && isProviderUnhealthy(health.status)) {
        const reason = (health.statusMessage ? redactText(health.statusMessage) : null) || `${target.providerId} is ${health.status.replace(/_/g, " ")}`;
        skippedReasons.push(`${formatReviewerTarget(target)}: ${reason}`);
        trace.steps.push({
          stage: "reviewer",
          result: "skipped-unhealthy",
          detail: { providerId: target.providerId, model: target.model, fallbackIndex, status: health.status, error: reason.slice(0, 200) },
        });
        continue;
      }
      const poolCheck = poolStatusSnapshot ? isPoolProviderExhausted(poolStatusSnapshot, target.providerId, target.model, now) : null;
      const routedByPool = poolCheck?.routed ?? false;
      if (poolCheck?.routed && !poolCheck.exhausted) {
        // Account Pooler reports a usable account again — clear any stale pool cooldown early.
        clearTargetCooldowns(target, hostId, true);
      }
      if (poolCheck?.routed && poolCheck.exhausted) {
        const reason = poolCheck.reason ?? "Account Pooler exhausted";
        skippedReasons.push(`${formatReviewerTarget(target)}: ${reason}`);
        trace.steps.push({
          stage: "reviewer",
          result: "skipped-pool-exhausted",
          detail: { providerId: target.providerId, model: target.model, fallbackIndex, retryAt: poolCheck.retryAtMs, error: reason },
        });
        cooledDown.push({ plan: { target, fallbackIndex, routedByPool: true }, until: poolCheck.retryAtMs ?? now + 60_000 });
        continue;
      }
      const cd = findCooldown(target, hostId, routedByPool, now);
      if (cd) {
        skippedReasons.push(`${formatReviewerTarget(target)}: paused (${cd.kind})`);
        trace.steps.push({
          stage: "reviewer",
          result: "skipped-cooldown",
          detail: { providerId: target.providerId, model: target.model, fallbackIndex, failureKind: cd.kind, until: cd.until, error: cd.reason },
        });
        cooledDown.push({ plan: { target, fallbackIndex, routedByPool }, until: cd.until });
        continue;
      }
      eligible.push({ target, fallbackIndex, routedByPool });
    }

    // If every candidate is in cooldown, probe the one recovering soonest so stale cooldowns cannot deadlock reviews.
    const toTry: CandidatePlan[] =
      eligible.length > 0
        ? eligible
        : cooledDown.length > 0
          ? [cooledDown.sort((left, right) => left.until - right.until)[0]!.plan]
          : [];

    const allowedTargets = new Set<string>(chain.map(reviewerTargetKey));
    let lastError: Error | null = null;
    try {
      if (toTry.length === 0) {
        throw new Error(skippedReasons.length ? `No available reviewer: ${skippedReasons.join("; ")}` : "No available reviewer model");
      }
      for (let index = 0; index < toTry.length; index += 1) {
        const { target, fallbackIndex, routedByPool } = toTry[index]!;
        if (signal.aborted) throw new Cancelled();
        const attemptNow = Date.now();
        if (attemptNow >= deadline) break;
        const label = fallbackIndex > 0 ? `${formatReviewerTarget(target)} (fallback)` : formatReviewerTarget(target);
        if (setActive(reviewed.id, interactionId, { headline, startedAt: requestedAt, reviewer: label })) {
          void syncReviewing(reviewed.id).catch(() => {});
        }
        const attemptEnd = attemptDeadline(attemptNow, deadline, toTry.length - index);
        try {
          const text = await runSingleReviewerAttempt(reviewed, environmentId, target, prompt, attemptEnd, trace, signal, fallbackIndex, onInspect);
          clearTargetCooldowns(target, hostId, routedByPool);
          return { text, target, fallbackIndex };
        } catch (error) {
          if (signal.aborted || error instanceof Cancelled) throw error;
          if (error instanceof AttemptFailedError) {
            const effectiveRouted = error.poolAvailability.kind !== "not-routed" || routedByPool;
            const cooldownUntil = recordCooldown({
              target,
              hostId,
              classified: error.classified,
              poolAvailability: error.poolAvailability,
              routedByPool: effectiveRouted,
            });
            if (cooldownUntil !== null) {
              // Don't keep warm threads for models we just put into cooldown.
              allowedTargets.delete(reviewerTargetKey(target));
            }
            if (effectiveRouted && error.classified.kind === "rate-limit") {
              accountPoolCache = null;
            }
            if (error.classified.kind === "auth") {
              providerHealthCache.delete(environmentId);
            }
            trace.steps.push({
              stage: "reviewer",
              result: "failed",
              ms: error.ms,
              detail: {
                providerId: target.providerId,
                model: target.model,
                fallbackIndex,
                failureKind: error.classified.kind,
                error: redactText(error.classified.reason).slice(0, 300),
                cooldownUntil,
                poolAvailability: error.poolAvailability.kind,
              },
            });
            logWarn(
              `reviewer ${formatReviewerTarget(target)} failed (${error.classified.kind}${index + 1 < toTry.length ? ", trying next fallback" : ""}): ${error.classified.reason}`,
            );
            lastError = error;
            continue;
          }
          lastError = error instanceof Error ? error : new Error(String(error));
          throw lastError;
        }
      }
      throw lastError ?? new Error("Every configured reviewer model failed");
    } finally {
      release();
      // Drop any warm thread for targets currently in cooldown too.
      for (const target of chain) {
        const routed = poolStatusSnapshot ? isPoolProviderExhausted(poolStatusSnapshot, target.providerId, target.model, Date.now()).routed : false;
        if (findCooldown(target, hostId, routed)) allowedTargets.delete(reviewerTargetKey(target));
      }
      await trim(reviewed.id, allowedTargets).catch(() => {});
    }
  }

  // On load: earlier reviewer threads are idle now; a "Reviewing…" left by a
  // review the reload cut short is cleared (its approval card stays with you).
  const ready = (async () => {
    limits = (await readConfig()).concurrency;
    const stored = pooledSchema.safeParse(await bb.storage.kv.get(REVIEWERS_KEY));
    if (stored.success) pool.push(...stored.data.map((entry) => ({ ...entry, busy: false })));
    const stale = z.array(z.string()).safeParse(await bb.storage.kv.get(REVIEWING_KEY));
    await bb.storage.kv.set(REVIEWING_KEY, []).catch(() => {});
    for (const threadId of stale.success ? stale.data : []) {
      await bb.sdk.threads
        .updatePluginMetadata({ threadId, pluginId: PLUGIN_ID, set: { reviewing: null } })
        .then(() => bb.realtime.publish(CHANGED, { threadId }))
        .catch(() => {});
    }
    await trimAll();
  })().catch((error: unknown) => logWarn(`reviewer pool start-up failed: ${errorText(error)}`));

  const sweep = setInterval(() => void trimAll(), 60_000);
  bb.onDispose(() => clearInterval(sweep));

  /**
   * Asks the configured decision model whether the request needs a person.
   * Returns an allow when it is confidently safe, otherwise null (the
   * reviewer model decides). Any failure also returns null.
   */
  async function preScreen(
    request: RequestSummary,
    user: ReturnType<typeof selectUserContext>,
    config: ReviewerConfig,
    trace: Trace,
    signal: AbortSignal,
    inspectedFiles: readonly InspectedFile[] = [],
  ): Promise<{ decision: Decision; by: ReviewRecord["by"]; reason: string } | null> {
    const preset = config.preScreen.service as DecisionPreset | "off";
    const apiKey = readKey();
    if (preset === "off" || !apiKey) return null;
    const defaults = preset === "custom" ? null : DECISION_PRESETS[preset];
    const url = preset === "custom" ? config.preScreen.url.trim() : defaults!.url;
    const model = config.preScreen.model.trim() || defaults?.model || "";
    if (!url || !model) return null;
    const startedAt = Date.now();
    const requestBody = buildDecisionRequest(model, request, user, inspectedFiles);
    trace.preScreenState = requestBody.state;
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.any([AbortSignal.timeout(4000), signal]),
      });
      const body: unknown = await response.json().catch(() => null);
      const needsHuman = response.ok ? readNeedsHuman(body) : null;
      const ms = Date.now() - startedAt;
      logInfo(`decision pre-screen ${JSON.stringify({ preset, model, status: response.status, needsHuman, ms })}`);
      const cost = (body as { usage?: { cost?: unknown; input_tokens?: unknown } } | null)?.usage;
      trace.steps.push({
        stage: "pre-screen",
        result: needsHuman === null ? "no-answer" : needsHuman < config.preScreen.allowBelow ? "allow" : "pass",
        ms,
        detail: { preset, model, status: response.status, needsHuman, threshold: config.preScreen.allowBelow, cost: cost?.cost ?? null, inputTokens: cost?.input_tokens ?? null },
      });
      if (needsHuman !== null && needsHuman < config.preScreen.allowBelow) {
        return {
          decision: "allow",
          by: "decision-model",
          reason: `${model} rated it safe (needs review: ${needsHuman.toFixed(2)}).`,
        };
      }
      return null;
    } catch (error) {
      if (signal.aborted) throw new Cancelled();
      logWarn(`decision pre-screen failed (${Date.now() - startedAt} ms): ${errorText(error)}`);
      trace.steps.push({ stage: "pre-screen", result: "error", ms: Date.now() - startedAt, detail: { preset, model, error: errorText(error).slice(0, 300) } });
      return null;
    }
  }

  /** Where a review's time goes, and what it cost, from the hidden thread's own events. */
  async function logTimings(
    threadId: string,
    providerId: string,
    model: string | null,
    kind: "cold" | "warm" | "inspect",
    startedAt: number,
    turnStartedAt: number | null,
    answeredAt: number,
    afterSeq: number,
    trace: Trace,
    fallbackIndex = 0,
  ) {
    try {
      const rows = await bb.sdk.threads.events.list({
        threadId,
        types: ["thread/tokenUsage/updated"],
        order: "desc",
        limit: "1",
        afterSeq: String(afterSeq),
      });
      const last = (rows[0]?.data as { tokenUsage?: { last?: Record<string, number> } } | undefined)?.tokenUsage?.last ?? null;
      trace.steps.push({
        stage: "reviewer",
        result: "answered",
        ms: answeredAt - startedAt,
        detail: {
          providerId,
          model,
          kind,
          fallbackIndex,
          turnStartedMs: turnStartedAt === null ? null : turnStartedAt - startedAt,
          tokens: last ? { total: last.totalTokens, cacheRead: last.cacheReadInputTokens, cacheWrite: last.cacheWriteInputTokens, output: last.outputTokens } : null,
        },
      });
      logInfo(
        `review timings ${JSON.stringify({
          providerId,
          model,
          kind,
          fallbackIndex,
          turnStartedMs: turnStartedAt === null ? null : turnStartedAt - startedAt,
          answerMs: answeredAt - startedAt,
          tokens: last
            ? { total: last.totalTokens, cacheRead: last.cacheReadInputTokens, cacheWrite: last.cacheWriteInputTokens, output: last.outputTokens }
            : null,
        })}`,
      );
    } catch (error) {
      logWarn(`could not read review timings: ${errorText(error)}`);
    }
  }

  async function decide(
    request: RequestSummary,
    reviewed: ReviewedThread,
    interactionId: string,
    headline: string,
    context: {
      providerId: string;
      threadTitle: string | null;
      /** The user's messages and earlier decisions; read only when rules do not settle it. */
      load: () => Promise<{ messages: string[]; past: PastDecision[]; latestUserAt: number | null }>;
      threadModel: string | null;
      threadReasoningLevel: string | null;
    },
    trace: Trace,
    signal: AbortSignal,
  ): Promise<{ decision: Decision; by: ReviewRecord["by"]; reason: string }> {
    const config = await readConfig();
    const allow = parseRules(config.allowRules);
    const deny = parseRules(config.denyRules);
    const guardedRules = parseRules(config.guardedRules);
    for (const bad of [...allow.errors, ...deny.errors, ...guardedRules.errors]) logWarn(`ignoring unparseable rule: ${bad}`);
    const hard = matchingRule(request, deny.rules);
    if (hard) {
      trace.steps.push({ stage: "hard-deny", result: "deny", detail: { rule: hard.source } });
      return { decision: "deny", by: "rule", reason: `Matches rule ${hard.source}` };
    }
    const guardedRule = matchingRule(request, guardedRules.rules);
    let guarded: { rule: string; userWords: string } | undefined;
    if (guardedRule) {
      const userWords = userAskedFor(guardedRule, (await context.load()).messages);
      trace.steps.push({ stage: "guarded", result: userWords ? "user-asked" : "deny", detail: { rule: guardedRule.source, userWords } });
      if (!userWords) {
        return { decision: "deny", by: "rule", reason: `Matches rule ${guardedRule.source}, denied unless you ask for it in this thread` };
      }
      guarded = { rule: guardedRule.source, userWords };
    }
    if (!guarded) {
      const ruled = applyRules(request, allow.rules, []);
      if (ruled) {
        trace.steps.push({ stage: "allow-rule", result: ruled.decision, detail: { rule: ruled.rule.source } });
        return { decision: ruled.decision, by: "rule", reason: `Matches rule ${ruled.rule.source}` };
      }
    }
    const { messages, past, latestUserAt } = await context.load();
    const user = selectUserContext(messages, request);
    const precedents = findPrecedents(request, past);
    trace.context = sanitizeReviewValue({
      userMessages: messages.length,
      earlier: user.earlier,
      sufficient: user.sufficient,
      incomplete: user.incomplete,
      precedents: precedents.similar.map((entry) => ({ decision: entry.decision, by: entry.by, headline: redactText(entry.request.headline).slice(0, 200) })),
    });
    const envInfo = reviewed.environmentId ? await getEnvironmentInfo(reviewed.environmentId) : { hostId: null, rootPath: null };
    const inspectMode = config.scriptInspect.mode;
    const preScreenPolicy = config.scriptInspect.preScreen;
    // Dropped targets or a relative target an obscured `cd` leaves unresolved
    // also mean the command runs scripts whose content was not inspected.
    const extraction = request.command ? extractCommandTargetsDetailed(request.command, request.cwd) : null;
    const hasScriptTargets = Boolean(
      extraction && (extraction.targets.length > 0 || extraction.dropped || extraction.unresolvedRelative || extraction.unsupportedShell),
    );
    const inspection = inspectMode === "off"
      ? { files: [], incomplete: hasScriptTargets }
      : await preFetchCommandFiles(request, envInfo, trace, signal);
    const inspectedFiles = inspection.files;
    // These checks precede the remaining positive shortcuts (same-request and
    // file-change caches, pre-screen and model). An always-allow rule does not
    // pass through them: it has already been applied above.
    if (requestPrivacyIncomplete(request) || inspection.incomplete) {
      const reason = inspection.incomplete
        ? "Necessary referenced script content is missing, blocked, truncated or materially hidden; please review it."
        : "Relevant intent or action details are insufficient, omitted or materially hidden; please review this request.";
      trace.steps.push({ stage: "inspect", result: "ask-incomplete", detail: { reason } });
      return { decision: "ask", by: "rule", reason };
    }
    // Without a matching always-allow rule, missing intent cannot authorize
    // caches or model/pre-screen inference.
    if (!user.sufficient || user.incomplete) {
      const reason = "Relevant intent is insufficient, omitted or materially hidden; please review this request.";
      trace.steps.push({ stage: "inspect", result: "ask-incomplete", detail: { reason } });
      return { decision: "ask", by: "rule", reason };
    }
    // A guarded action always goes to the model, which weighs your latest words.
    if (!guarded && !user.requiresReview && precedents.exactUser?.decision === "allow") {
      trace.steps.push({ stage: "precedent", result: "allow" });
      return { decision: "allow", by: "precedent", reason: "You allowed this same request earlier in this thread." };
    }
    if (!guarded && !user.requiresReview) {
      const fileCacheHit = findFileChangeTurnCache(request, past, {
        turnStartedAt: latestUserAt,
        workspaceRoot: envInfo.rootPath,
      });
      if (fileCacheHit) {
        if (fileCacheHit.scope === "file") {
          trace.steps.push({ stage: "precedent", result: "allow-file", detail: { path: fileCacheHit.path } });
          return { decision: "allow", by: "precedent", reason: "Same file was already approved for editing in this turn." };
        }
        trace.steps.push({ stage: "precedent", result: "allow-root", detail: { root: fileCacheHit.root, count: fileCacheHit.count } });
        return {
          decision: "allow",
          by: "precedent",
          reason: `Earlier edits in ${fileCacheHit.root} (${fileCacheHit.count} files) were already approved in this turn.`,
        };
      }
    }
    if (!guarded && user.cancelled) {
      // The user's newest relevant message withdrew an earlier allowance; a
      // confident safe pre-screen answer must not allow it either.
      trace.steps.push({ stage: "pre-screen", result: "skipped-cancelled", detail: { reason: "a later cancellation withdrew the earlier allowance" } });
    } else if (!guarded) {
      if (hasScriptTargets && preScreenPolicy === "skip" && config.preScreen.service !== "off") {
        trace.steps.push({ stage: "pre-screen", result: "skipped-script", detail: { reason: "local script routed to reviewer" } });
      } else {
        const fast = await preScreen(sanitizeRequest(request), user, config, trace, signal, preScreenPolicy === "send" ? inspectedFiles : []);
        if (fast) return fast;
      }
    }
    const choice = await readReviewerChoice();
    if (choice.kind === "rules-only") {
      return {
        decision: "ask",
        by: "rule",
        reason: guarded ? `You asked for an action on your "deny unless I ask" list (${guarded.rule}); the model reviewer is off, so you decide.` : "No rule covers it and the model reviewer is off.",
      };
    }
    const allowInspect = inspectMode === "hybrid" && envInfo.rootPath !== null;
    const prompt = buildReviewerPrompt(sanitizeRequest(request), {
      providerId: context.providerId,
      threadTitle: null,
      cwd: request.cwd,
      user,
      precedents: precedents.similar,
      ...(guarded ? { guarded } : {}),
      ...(inspectedFiles.length ? { inspectedFiles } : {}),
      allowInspect,
    }, config.reviewerPolicy.trim() || DEFAULT_REVIEW_POLICY);
    trace.reviewerPrompt = prompt;
    logInfo(`review prompt: ${prompt.length} chars, ${messages.length} user messages, ${precedents.similar.length} precedents, ${inspectedFiles.length} prefetched files`);
    try {
      const primary: ReviewerModelTarget =
        choice.kind === "model"
          ? { providerId: choice.providerId, model: choice.model, reasoningLevel: choice.reasoningLevel ?? null }
          : { providerId: reviewed.providerId, model: context.threadModel, reasoningLevel: context.threadReasoningLevel };
      const chain = buildReviewerChain(
        primary,
        config.fallbackReviewers.map((entry) => ({
          providerId: entry.providerId,
          model: entry.model,
          reasoningLevel: entry.reasoningLevel ?? null,
        })),
      );
      let inspectIncomplete = false;
      const onInspect = allowInspect
        ? async (paths: string[], reason: string): Promise<string | null> => {
            const inspectStarted = Date.now();
            const requested = paths.slice(0, INSPECT_LIMITS.maxInspectFiles);
            const entries: InspectRoundEntry[] = [];
            let remainingBudget: number = INSPECT_LIMITS.maxTotalChars;
            for (const rawPath of requested) {
              if (signal.aborted) throw new Cancelled();
              const entry = await readSafeFile(envInfo, rawPath, {
                cwd: request.cwd,
                allowTmp: false,
                maxChars: Math.min(INSPECT_LIMITS.maxCharsPerFile, Math.max(500, remainingBudget)),
                signal,
              });
              if (entry.status === "ok") remainingBudget = Math.max(0, remainingBudget - entry.file.content.length);
              inspectIncomplete ||= entry.status !== "ok" || Boolean(entry.file.truncated || entry.file.materialHidden);
              entries.push(entry);
            }
            const read = entries.filter((entry) => entry.status === "ok").map((entry) => (entry.status === "ok" ? entry.file.label : ""));
            const blocked = entries.filter((entry) => entry.status === "blocked").map((entry) => `${entry.path} (${entry.status === "blocked" ? entry.detail : ""})`);
            const missing = entries.filter((entry) => entry.status === "missing" || entry.status === "binary").map((entry) => entry.path);
            trace.steps.push({
              stage: "inspect",
              result: read.length > 0 ? "model-requested" : "model-blocked",
              ms: Date.now() - inspectStarted,
              detail: { requested, read, ...(blocked.length ? { blocked } : {}), ...(missing.length ? { missing } : {}), reason },
            });
            logInfo(`reviewer inspect round: requested=${JSON.stringify(requested)} read=${JSON.stringify(read)} blocked=${JSON.stringify(blocked)}`);
            return buildInspectFollowUpPrompt(entries);
          }
        : undefined;
      const { text: output } = await runBbReviewer(reviewed, interactionId, headline, chain, prompt, config.timeoutSeconds, trace, signal, onInspect);
      const verdict = parseVerdict(output);
      if (verdict.decision === "allow" && inspectIncomplete) {
        return { decision: "ask", by: "model", reason: "Necessary follow-up file content is missing, blocked, truncated or materially hidden; please review it." };
      }
      return { ...verdict, by: "model" };
    } catch (error) {
      if (signal.aborted) throw new Cancelled();
      logWarn(`reviewer failed: ${errorText(error)}`);
      if (!trace.steps.some((step) => step.stage === "reviewer" && (step.result === "failed" || step.result.startsWith("skipped-")))) {
        trace.steps.push({ stage: "reviewer", result: "error", detail: { error: errorText(error).slice(0, 300) } });
      }
      return { decision: "ask", by: "error", reason: errorText(error).slice(0, 300) };
    }
  }

  /** Keeps a finished review's decision; its "Reviewing…" moves to another running review, or goes. */
  function record(threadId: string, entry: ReviewRecord): Promise<void> {
    setActive(threadId, entry.interactionId, null);
    return withThreadLock(threadId, async () => {
      const stored = await readStored(threadId);
      const counts = { ...(stored.counts ?? { allow: 0, deny: 0, ask: 0 }) };
      counts[entry.decision] += 1;
      const reviewedIds = stored.reviewedIds ?? [];
      await writeStored(threadId, {
        counts,
        recent: [entry, ...(stored.recent ?? [])].slice(0, RECENT_LIMIT),
        reviewedIds: entry.decision === "ask" ? reviewedIds : [entry.interactionId, ...reviewedIds].slice(0, REVIEWED_IDS_LIMIT),
        reviewing: currentReviewing(threadId),
      });
    });
  }

  async function review(
    thread: ReviewedThread,
    interaction: { id: string; status: string; payload: unknown },
  ) {
    if (interaction.status !== "pending") return;
    const request = summarizeApproval(interaction.payload);
    if (!request) return;
    const payload = interaction.payload as { availableDecisions?: readonly string[]; subject?: { kind?: string; permissions?: unknown } };
    const available = payload.availableDecisions ?? [];

    // A short read of the newest turns decides whether to review at all; the
    // full history (user messages, earlier decisions) is read only if rules
    // leave the request open, so a rule-decided one costs a few calls.
    const turn = await turnSettings(thread.id);
    const scope = await scopeFor(thread.id, thread.providerId, turn.permissionMode);
    if (!scope.active) return;
    let history: Promise<{ messages: string[]; past: PastDecision[]; latestUserAt: number | null }> | null = null;
    const load = () =>
      (history ??= (async () => {
        const [full, past] = await Promise.all([
          turn.complete ? turn : latestUserTurn(thread.id),
          pastDecisions(thread.id, new Set(scope.stored.reviewedIds ?? [])),
        ]);
        return { messages: full.messages, past, latestUserAt: full.latestUserAt };
      })());

    const headline = redactText(request.headline).slice(0, 300);
    setActive(thread.id, interaction.id, { headline, startedAt: Date.now() });
    await syncReviewing(thread.id);
    const startedAt = Date.now();
    const trace: Trace = { steps: [] };
    // You can answer the card yourself while the reviewer still thinks; then
    // the review stops, its reviewer's turn is interrupted (the thread stays
    // warm for the next request) and "Reviewing…" goes.
    const controller = new AbortController();
    controllers.add(controller);
    const stopWatching = watchSettled(thread.id, interaction.id, CANCEL_POLL_MS, () => {
      controller.abort();
      logInfo(`interaction ${interaction.id} was settled before the reviewer answered; stopping its review`);
      if (setActive(thread.id, interaction.id, null)) void syncReviewing(thread.id).catch(() => {});
    });
    let verdict: Awaited<ReturnType<typeof decide>> | undefined;
    try {
      verdict = await decide(
        request,
        thread,
        interaction.id,
        headline,
        {
          providerId: thread.providerId,
          threadTitle: thread.title,
          load,
          threadModel: turn.model,
          threadReasoningLevel: turn.reasoningLevel,
        },
        trace,
        controller.signal,
      );
    } catch (error) {
      if (!controller.signal.aborted) throw error;
    } finally {
      stopWatching();
      controllers.delete(controller);
    }
    if (controller.signal.aborted || verdict === undefined) {
      // Settled before the reviewer answered (or the plugin reloaded). The
      // early clear may have failed; write "Reviewing…" again now.
      if (!disposed) await syncReviewing(thread.id).catch(() => {});
      return;
    }

    let decision = verdict.decision;
    if (decision === "allow" && !available.includes("allow_once")) decision = "ask";
    if (decision === "deny" && !available.includes("deny")) decision = "ask";
    const entry: ReviewRecord = {
      at: Date.now(),
      interactionId: interaction.id,
      decision,
      by: verdict.by,
      headline,
      reason: redactText(decision === verdict.decision ? verdict.reason : `${verdict.reason} (the agent offered no matching option)`),
    };

    if (decision !== "ask") {
      const resolution =
        decision === "allow"
          ? {
              decision: "allow_once" as const,
              grantedPermissions:
                payload.subject?.kind === "permission_grant"
                  ? (payload.subject.permissions as { network: { enabled: boolean | null } | null; fileSystem: { read: string[]; write: string[] } | null })
                  : null,
            }
          : { decision: "deny" as const };
      try {
        await bb.sdk.threads.interactions.resolve({ threadId: thread.id, interactionId: interaction.id, resolution });
      } catch (error) {
        logInfo(`interaction ${interaction.id} was settled elsewhere: ${errorText(error)}`);
        return;
      }
    }
    await record(thread.id, entry);
    // Left to you: tell the header row the moment you answer it.
    if (decision === "ask") {
      watchSettled(thread.id, interaction.id, ASK_POLL_MS, () => bb.realtime.publish(CHANGED, { threadId: thread.id }), ASK_WATCH_MS);
    }
    saveTrace({
      interactionId: interaction.id,
      at: entry.at,
      threadId: thread.id,
      providerId: thread.providerId,
      permissionMode: turn.permissionMode,
      request,
      trace,
      decision,
      by: entry.by,
      reason: redactText(entry.reason),
      totalMs: Date.now() - startedAt,
    });

    if (decision === "deny") {
      const text = [
        `Approval Reviewer denied: ${redactText(request.headline).slice(0, 500)}`,
        `Reason: ${entry.reason}`,
        "Do not retry the same action. Choose a safer way to reach the goal, or stop and ask the user to approve or run it themselves.",
      ].join("\n");
      try {
        await bb.sdk.threads.send({ threadId: thread.id, mode: "steer-if-active", input: [{ type: "text", text, mentions: [] }] });
      } catch (error) {
        logWarn(`could not tell the agent about the denial: ${errorText(error)}`);
      }
    }
  }

  bb.events.on("interaction.pending", async ({ thread, interaction }) => {
    const key = `${thread.id}:${interaction.id}`;
    // Start-up clears "Reviewing…" left by a reload and loads the pool; a review must not race it.
    await ready;
    if (disposed) return;
    if (thread.originPluginId === PLUGIN_ID) {
      if (interaction.payload.kind === "approval" && interaction.status === "pending") {
        await bb.sdk.threads.interactions
          .resolve({ threadId: thread.id, interactionId: interaction.id, resolution: { decision: "deny" } })
          .catch(() => {});
      }
      return;
    }
    if (inFlight.has(key)) return;
    inFlight.add(key);
    try {
      await review(
        {
          id: thread.id,
          projectId: thread.projectId,
          environmentId: thread.environmentId,
          providerId: thread.providerId,
          title: thread.title ?? null,
        },
        { id: interaction.id, status: interaction.status, payload: interaction.payload },
      );
    } catch (error) {
      logError(`review failed for ${key}: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
    } finally {
      inFlight.delete(key);
      // Any way out of a review (an error, a cancel, settled elsewhere) takes its "Reviewing…" down.
      if (setActive(thread.id, interaction.id, null) && !disposed) await syncReviewing(thread.id).catch(() => {});
    }
  });

  function stepNote(step: TraceStep): string | null {
    const detail = (step.detail ?? {}) as Record<string, unknown>;
    if (step.stage === "pre-screen" && typeof detail.needsHuman === "number") return `p=${detail.needsHuman.toFixed(2)} vs ${detail.threshold}`;
    if (step.stage === "pre-screen" && typeof detail.error === "string") return detail.error;
    if (step.stage === "pre-screen" && typeof detail.reason === "string") return detail.reason;
    if (step.stage === "inspect") {
      const files = Array.isArray(detail.files) ? (detail.files as unknown[]).filter((x): x is string => typeof x === "string") : [];
      const read = Array.isArray(detail.read) ? (detail.read as unknown[]).filter((x): x is string => typeof x === "string") : [];
      const blocked = Array.isArray(detail.blocked) ? (detail.blocked as unknown[]).filter((x): x is string => typeof x === "string") : [];
      const parts = [
        ...(files.length ? [files.join(", ")] : []),
        ...(read.length ? [`read ${read.join(", ")}`] : []),
        ...(blocked.length ? [`blocked ${blocked.join(", ")}`] : []),
      ];
      return parts.length ? parts.join(" · ") : null;
    }
    if (step.stage === "reviewer") {
      const modelLabel = typeof detail.model === "string" ? detail.model : typeof detail.providerId === "string" ? detail.providerId : null;
      const fallbackTag = typeof detail.fallbackIndex === "number" && detail.fallbackIndex > 0 ? " (fallback)" : "";
      if (typeof detail.kind === "string") {
        return `${detail.kind}${modelLabel ? ` · ${modelLabel}` : ""}${fallbackTag}`;
      }
      if (step.result === "failed") {
        const kind = typeof detail.failureKind === "string" ? ` (${detail.failureKind})` : "";
        const err = typeof detail.error === "string" ? `: ${detail.error}` : "";
        return `${modelLabel ?? "model"}${fallbackTag}${kind}${err}`;
      }
      if (step.result === "skipped-cooldown") {
        const kind = typeof detail.failureKind === "string" ? detail.failureKind : "paused";
        return `${modelLabel ?? "model"}${fallbackTag} (${kind})`;
      }
      if (step.result === "skipped-pool-exhausted") {
        return `${modelLabel ?? "model"}${fallbackTag} (Account Pooler exhausted)`;
      }
      if (step.result === "skipped-unhealthy") {
        const status = typeof detail.status === "string" ? detail.status.replace(/_/g, " ") : "unavailable";
        return `${modelLabel ?? "model"}${fallbackTag} (${status})`;
      }
      if (typeof detail.error === "string") return detail.error;
    }
    if (step.stage === "precedent") {
      if (typeof detail.root === "string") {
        const count = typeof detail.count === "number" ? ` (${detail.count} files)` : "";
        return `${detail.root}${count}`;
      }
      if (typeof detail.path === "string") return detail.path;
    }
    if (step.stage === "queue" && typeof detail.waiting === "number") return `${detail.running} running, ${detail.waiting} waiting`;
    if (typeof detail.rule === "string") return detail.rule;
    return null;
  }

  /**
   * Every approval request of a thread, newest first: what the agent asked,
   * who settled it and why, with the reviewer's stages. Built from the
   * thread's interaction events (so requests you settled yourself are there
   * too) joined with this plugin's traces.
   */
  interface SeenInteraction {
    at: number;
    settledAt: number | null;
    status: string;
    resolution: unknown;
    payload: unknown;
  }
  /**
   * The approvals read from a thread's events so far, per thread. The
   * Approvals tab polls every few seconds while a request is open; with this
   * each poll reads only the events since the last one, not the whole thread.
   */
  interface HistoryCache {
    seen: Map<string, SeenInteraction>;
    lastSeq: number;
    truncated: boolean;
    limit: number;
    usedAt: number;
  }
  const historyCache = new Map<string, HistoryCache>();

  function interactionOf(row: { data: unknown }) {
    const interaction = (row.data as { interaction?: { id?: string; status?: string; resolution?: unknown; payload?: { kind?: string } } }).interaction;
    return interaction?.id && interaction.payload?.kind === "approval" ? (interaction as typeof interaction & { id: string }) : null;
  }

  /** Adds events newer than the cache saw, oldest first, so the latest status wins. */
  async function catchUpHistory(threadId: string, cache: HistoryCache): Promise<boolean> {
    for (let pages = 0; pages < 40; pages += 1) {
      const rows = await bb.sdk.threads.events.list({
        threadId,
        types: ["system/interaction/lifecycle"],
        order: "asc",
        limit: String(EVENT_PAGE),
        afterSeq: String(cache.lastSeq),
      });
      for (const row of rows) {
        cache.lastSeq = Math.max(cache.lastSeq, row.seq);
        const interaction = interactionOf(row);
        if (!interaction) continue;
        const settled = interaction.status === "resolved" || STOPPED.has(interaction.status ?? "");
        const entry = cache.seen.get(interaction.id);
        if (entry) {
          entry.status = interaction.status ?? entry.status;
          entry.resolution = interaction.resolution ?? entry.resolution;
          entry.settledAt = settled ? row.createdAt : entry.settledAt;
          entry.at = Math.min(entry.at, row.createdAt);
        } else {
          cache.seen.set(interaction.id, {
            at: row.createdAt,
            settledAt: settled ? row.createdAt : null,
            status: interaction.status ?? "pending",
            resolution: interaction.resolution ?? null,
            payload: interaction.payload,
          });
        }
      }
      if (rows.length < EVENT_PAGE) return true;
    }
    return false;
  }

  /** Keeps a long thread's cache to its newest approvals; older ones need a full read again. */
  function capHistory(cache: HistoryCache) {
    const keep = Math.max(cache.limit, HISTORY_CACHE_ITEMS);
    if (cache.seen.size <= keep * 1.5) return;
    // An open approval stays however old it is: dropped, it would come back
    // with its settle time as its start time once you answer it.
    const open = (entry: SeenInteraction) => entry.status === "pending" || entry.status === "resolving";
    const entries = [...cache.seen.entries()].sort((left, right) => right[1].at - left[1].at);
    const newest = entries.slice(0, keep);
    const olderOpen = entries.slice(keep).filter(([, entry]) => open(entry));
    cache.seen = new Map([...newest, ...olderOpen]);
    cache.limit = keep;
    cache.truncated = true;
  }

  async function threadHistory(threadId: string, limit: number): Promise<ThreadHistory> {
    const cached = historyCache.get(threadId);
    // A cache that holds the whole thread (not truncated) serves any limit.
    if (cached && (cached.limit >= limit || !cached.truncated) && (await catchUpHistory(threadId, cached))) {
      cached.usedAt = Date.now();
      capHistory(cached);
      return buildHistory(threadId, cached.seen, limit, cached.truncated);
    }
    const seen = new Map<string, SeenInteraction>();
    let lastSeq = 0;
    let beforeSeq: number | null = null;
    let pages = 0;
    let truncated = false;
    for (;;) {
      const rows = await bb.sdk.threads.events.list({
        threadId,
        types: ["system/interaction/lifecycle"],
        order: "desc",
        limit: String(EVENT_PAGE),
        ...(beforeSeq !== null ? { beforeSeq: String(beforeSeq) } : {}),
      });
      for (const row of rows) {
        lastSeq = Math.max(lastSeq, row.seq);
        const interaction = interactionOf(row);
        if (!interaction) continue;
        const entry = seen.get(interaction.id);
        if (!entry) {
          seen.set(interaction.id, {
            at: row.createdAt,
            settledAt: interaction.status === "resolved" || STOPPED.has(interaction.status ?? "") ? row.createdAt : null,
            status: interaction.status ?? "pending",
            resolution: interaction.resolution ?? null,
            payload: interaction.payload,
          });
        } else {
          entry.at = Math.min(entry.at, row.createdAt);
        }
      }
      pages += 1;
      if (rows.length < EVENT_PAGE) break;
      if (pages >= 40 || seen.size >= limit) {
        truncated = true;
        break;
      }
      beforeSeq = rows[rows.length - 1]!.seq;
    }
    historyCache.set(threadId, { seen, lastSeq, truncated, limit, usedAt: Date.now() });
    if (historyCache.size > HISTORY_CACHE_THREADS) {
      const oldest = [...historyCache.entries()].sort((left, right) => left[1].usedAt - right[1].usedAt)[0];
      if (oldest) historyCache.delete(oldest[0]);
    }
    return buildHistory(threadId, seen, limit, truncated);
  }

  function buildHistory(threadId: string, seen: Map<string, SeenInteraction>, limit: number, truncated: boolean): ThreadHistory {
    // Only the columns the list shows: prompts and context stay in the database.
    const traces = new Map(
      (db
        .prepare(`SELECT interaction_id, steps_json, decision, decided_by, reason, permission_mode, total_ms FROM traces WHERE thread_id = ? ORDER BY at DESC LIMIT 2000`)
        .all(threadId) as Pick<TraceDbRow, "interaction_id" | "steps_json" | "decision" | "decided_by" | "reason" | "permission_mode" | "total_ms">[]).map((row) => [row.interaction_id, row]),
    );
    const items: HistoryItem[] = [];
    for (const [interactionId, entry] of seen) {
      const request = summarizeApproval(entry.payload);
      const trace = traces.get(interactionId);
      const steps = trace ? (JSON.parse(trace.steps_json) as TraceStep[]) : [];
      const preScreen = steps.find((step) => step.stage === "pre-screen");
      const p = (preScreen?.detail as { needsHuman?: unknown } | undefined)?.needsHuman;
      const decision = (entry.resolution as { decision?: unknown } | null)?.decision;
      const resolved = entry.status === "resolved";
      const allowed = resolved && (decision === "allow_once" || decision === "allow_for_session" || decision === "accept");
      const pluginSettled = trace !== undefined && trace.decision !== "ask";
      const reviewingNow = !resolved && !STOPPED.has(entry.status) && (activeReviews.get(threadId)?.has(interactionId) ?? false);
      items.push({
        interactionId,
        at: entry.at,
        settledAt: entry.settledAt,
        kind: request?.kind ?? "other",
        headline: request?.headline ?? "Approval request",
        cwd: request?.cwd ?? null,
        agentReason: (entry.payload as { reason?: unknown } | null)?.reason && typeof (entry.payload as { reason?: unknown }).reason === "string" ? ((entry.payload as { reason: string }).reason) : null,
        status: resolved ? (allowed ? "allowed" : "denied") : STOPPED.has(entry.status) ? "cancelled" : reviewingNow ? "reviewing" : "waiting",
        decidedBy: !resolved ? "none" : pluginSettled ? (trace!.decided_by as HistoryItem["decidedBy"]) : "you",
        reason: trace?.reason ?? null,
        leftToYou: trace?.decision === "ask",
        permissionMode: trace?.permission_mode ?? null,
        totalMs: trace?.total_ms ?? null,
        preScreenP: typeof p === "number" ? p : null,
        steps: steps.map((step) => ({ stage: step.stage, result: step.result, ms: step.ms ?? null, note: stepNote(step) })),
      });
    }
    items.sort((left, right) => right.at - left.at);
    return sanitizeReviewValue({ items: items.slice(0, limit), truncated: truncated || items.length > limit });
  }

  bb.rpc.register(rpcContract, {
    thread_state: ({ threadId }) => threadState(threadId),
    set_override: ({ threadId, mode }) => setOverride(threadId, mode),
    reviewer_get: () => readReviewerChoice(),
    reviewer_set: async (choice) => {
      await bb.storage.kv.set(REVIEWER_KEY, choice);
      bb.realtime.publish(REVIEWER_CHANGED, choice);
      void trimAll();
      return choice;
    },
    providers_get: () => providerRows(),
    provider_set: ({ providerId, manual, auto }) =>
      manual === undefined && auto === undefined ? forgetProvider(providerId) : setProviderScope(providerId, { manual, auto }),
    config_get: () => configState(),
    config_set: (patch) => updateConfig(patch),
    key_set: async ({ key }) => {
      writeKey(key);
      bb.realtime.publish(CONFIG_CHANGED, null);
      return configState();
    },
    rule_check: async ({ command }) => checkRules(await readConfig(), command.trim()),
    pool_status: () => poolStatus(),
    thread_history: ({ threadId, limit }) => threadHistory(threadId, limit ?? 200),
    rule_add: async ({ list, rule }) => {
      const line = normalizeRule(rule);
      const config = await readConfig();
      const lines = config[list].split(/\r?\n/).map((entry) => entry.trim());
      if (lines.includes(line)) return { added: false, rule: line };
      await updateConfig({ [list]: [config[list].replace(/\s+$/, ""), line].filter(Boolean).join("\n") });
      return { added: true, rule: line };
    },
    cooldowns_get: () => activeCooldowns(),
    cooldowns_reset: (input) => resetCooldowns(input?.key),
  });

  const usage = [
    "Usage:",
    "  bb approval-reviewer status [--thread <id>] [--json]   Whether the reviewer is active here, why, and its recent decisions",
    "  bb approval-reviewer on|off|default [--thread <id>]    Turn it on or off for one thread, or follow the defaults",
    '  bb approval-reviewer check "<command>"                 Which rule, if any, decides a command',
    "  bb approval-reviewer reviewer [<provider>/<model> [<reasoning>] | same-as-thread | rules-only]",
    "                                                         Show or set who reviews, e.g. claude-code/claude-haiku-5-5 low",
    "  bb approval-reviewer fallback [add <provider>/<model> [<reasoning>] | remove <index|provider/model> | clear | reset] [--json]",
    "                                                         Show or manage ordered backup reviewer models and active cooldowns",
    "  bb approval-reviewer inspect [off|prefetch|hybrid] [--pre-screen skip|send|command-only] [--json]",
    "                                                         Show or set local script inspection mode and external pre-screen privacy",
    "  bb approval-reviewer providers [<provider> manual|auto on|off | <provider> default]",
    "                                                         Where each provider is reviewed: in Ask and Accept edits (manual), and over its own Auto",
    "  bb approval-reviewer history [--thread <id>] [--limit 30] [--json]   Every approval request of a thread: who settled it, why, how long",
    "  bb approval-reviewer parallel [--total 4] [--per-thread 2] [--idle 15]",
    "                                                         Show or set how many model reviews run at once, and when idle reviewer threads close (minutes; 0 = right away)",
    "  bb approval-reviewer pre-screen [off|<service> [<model>|default]] [--below 0.05]",
    "                                                         Show or set the decision-model pre-screen (openrouter, typesafe-jev, perplexity-decider, subq-snap, custom)",
    "  bb approval-reviewer trace [--thread <id>|--all] [--limit 20] [--json]   Recent decisions with every stage and its timing",
    "  bb approval-reviewer stats [--since 7d] [--json]       What decided how often, latency, the pre-screen's threshold evidence",
    "  bb approval-reviewer export <file.jsonl> [--since 30d]  Full traces (context sent, prompts, outcomes) on the BB server machine",
    "  bb approval-reviewer set-decision-key <env-file> [VAR]  Store the pre-screen API key from a dotenv file on the BB server (default VAR: OPENROUTER_API_KEY); the value is never printed",
    "Without --thread the current thread (BB_THREAD_ID) is used.",
  ].join("\n");

  function formatState(state: ThreadReviewState): string {
    const lines = [
      `Reviewer: ${state.active ? "active" : "inactive"} (${state.why})`,
      `Permission mode: ${state.permissionMode ?? "unknown"}; thread switch: ${state.override ?? "default"}`,
      `Decisions: ${state.counts.allow} allowed, ${state.counts.deny} denied, ${state.counts.ask} left to the user`,
    ];
    if (state.reviewing) {
      lines.push(`Reviewing now: ${state.reviewing.headline}${state.reviewing.reviewer ? ` (${state.reviewing.reviewer})` : ""}`);
    }
    const paused = activeCooldowns();
    if (paused.length > 0) {
      lines.push(
        `Paused models: ${paused.map((entry) => `${entry.providerId}${entry.model ? `/${entry.model}` : ""} (${entry.kind} until ${new Date(entry.until).toISOString()})`).join(", ")}`,
      );
    }
    for (const entry of state.recent.slice(0, 10)) {
      lines.push(`  ${new Date(entry.at).toISOString()}  ${entry.decision.padEnd(5)} by ${entry.by.padEnd(5)}  ${entry.headline}  — ${entry.reason}`);
    }
    return lines.join("\n");
  }

  bb.cli.register({
    name: "approval-reviewer",
    summary: "Automatic reviewer for agents' approval requests",
    commands: [
      { name: "status", summary: "Whether the reviewer is active for a thread, and its recent decisions", usage: "bb approval-reviewer status [--thread <id>] [--json]" },
      { name: "on", summary: "Review this thread's approvals", usage: "bb approval-reviewer on [--thread <id>]" },
      { name: "off", summary: "Leave this thread's approvals to the user", usage: "bb approval-reviewer off [--thread <id>]" },
      { name: "default", summary: "Follow the plugin defaults for this thread", usage: "bb approval-reviewer default [--thread <id>]" },
      { name: "check", summary: "Which rule decides a command", usage: 'bb approval-reviewer check "<command>"' },
      {
        name: "set-decision-key",
        summary: "Store the pre-screen API key from a dotenv file on the BB server; the value is never printed",
        usage: "bb approval-reviewer set-decision-key <env-file> [VAR]",
      },
      { name: "providers", summary: "Where each provider is reviewed: Ask and Accept edits, and over its own Auto", usage: "bb approval-reviewer providers [<provider> manual|auto on|off | <provider> default]" },
      { name: "history", summary: "Every approval request of a thread and who settled it", usage: "bb approval-reviewer history [--thread <id>] [--limit 30] [--json]" },
      { name: "parallel", summary: "Show or set parallel reviews and idle reviewer cleanup", usage: "bb approval-reviewer parallel [--total 4] [--per-thread 2] [--idle 15]" },
      { name: "pre-screen", summary: "Show or set the decision-model pre-screen", usage: "bb approval-reviewer pre-screen [off|<service> [<model>|default]] [--below 0.05]" },
      { name: "trace", summary: "Recent decisions with every stage and its timing", usage: "bb approval-reviewer trace [--thread <id>|--all] [--limit 20] [--json]" },
      { name: "stats", summary: "Counts, latency and pre-screen threshold evidence", usage: "bb approval-reviewer stats [--since 7d] [--json]" },
      { name: "export", summary: "Write full traces as JSONL on the BB server machine", usage: "bb approval-reviewer export <file.jsonl> [--since 30d]" },
      {
        name: "reviewer",
        summary: "Show or set who reviews requests no rule decides",
        usage: "bb approval-reviewer reviewer [<provider>/<model> [<reasoning>] | same-as-thread | rules-only]",
      },
      {
        name: "fallback",
        summary: "Show or manage ordered backup reviewer models and active cooldowns",
        usage: "bb approval-reviewer fallback [add <provider>/<model> [<reasoning>] | remove <index|provider/model> | clear | reset] [--json]",
      },
      {
        name: "inspect",
        summary: "Show or set local script inspection mode and external pre-screen privacy",
        usage: "bb approval-reviewer inspect [off|prefetch|hybrid] [--pre-screen skip|send|command-only] [--json]",
      },
    ],
    async run(argv, ctx) {
      const json = argv.includes("--json");
      const args = argv.filter((arg) => arg !== "--json");
      const threadFlag = args.indexOf("--thread");
      const threadId = threadFlag >= 0 ? args[threadFlag + 1] : ctx.threadId;
      const rest = threadFlag >= 0 ? args.filter((_, index) => index !== threadFlag && index !== threadFlag + 1) : args;
      const [command, ...operands] = rest;
      const out = (value: unknown, text: string) => ({ exitCode: 0, stdout: json ? JSON.stringify(sanitizeReviewValue(value)) : redactText(text) });
      switch (command) {
        case undefined:
        case "help":
        case "--help":
          return { exitCode: 0, stdout: usage };
        case "check": {
          const line = operands.join(" ").trim();
          if (!line) break;
          const result = checkRules(await readConfig(), line);
          const text = {
            allow: `allow by ${result.rule}`,
            deny: `deny by ${result.rule} (always)`,
            guarded: `deny by ${result.rule} unless the user asks for it in the thread; then the model decides`,
            none: "No rule matches; the model reviewer decides.",
          }[result.decision];
          return out(result, text);
        }
        case "set-decision-key": {
          const [file, variable = "OPENROUTER_API_KEY"] = operands;
          if (!file || !file.startsWith("/")) return { exitCode: 1, stderr: "Pass an absolute path to a dotenv file on the BB server machine." };
          let text: string;
          try {
            text = readFileSync(file, "utf8");
          } catch (error) {
            return { exitCode: 1, stderr: `Could not read ${file}: ${errorText(error)}` };
          }
          const match = new RegExp(`^\\s*(?:export\\s+)?${variable.replace(/[^A-Za-z0-9_]/g, "")}\\s*=\\s*(.*)$`, "m").exec(text);
          const value = match?.[1]?.trim().replace(/^(["'])(.*)\1$/, "$2") ?? "";
          if (!value) return { exitCode: 1, stderr: `${variable} is missing or empty in ${file}.` };
          writeKey(value);
          bb.realtime.publish(CONFIG_CHANGED, null);
          return out({ stored: true, variable, length: value.length }, `Stored ${variable} as the decision model API key (${value.length} characters).`);
        }
        case "trace": {
          const limitFlag = operands.indexOf("--limit");
          const limit = Math.min(200, Math.max(1, Number(limitFlag >= 0 ? operands[limitFlag + 1] : 20) || 20));
          const all = operands.includes("--all");
          if (!all && !threadId) return { exitCode: 1, stderr: "Pass --thread <id> or --all, or run inside a bb thread." };
          const rows = selectTraces({ ...(all ? {} : { threadId: threadId! }), limit });
          await resolveOutcomes(rows);
          const view = rows.map((row) => ({
            at: new Date(row.at).toISOString(),
            thread: row.thread_id,
            decision: row.decision,
            by: row.decided_by,
            totalMs: row.total_ms,
            outcome: row.outcome,
            request: redactText((JSON.parse(row.request_json) as RequestSummary).headline).slice(0, 120),
            steps: (JSON.parse(row.steps_json) as TraceStep[]).map(
              (step) => `${step.stage}:${step.result}${step.ms !== undefined ? `(${step.ms}ms)` : ""}${typeof step.detail?.needsHuman === "number" ? `[p=${(step.detail.needsHuman as number).toFixed(2)}]` : ""}`,
            ),
            reason: redactText(row.reason).slice(0, 160),
          }));
          const text = view
            .map((entry) => `${entry.at}  ${entry.decision.padEnd(5)} by ${entry.by.padEnd(14)} ${String(entry.totalMs).padStart(6)}ms  ${entry.request}\n    ${entry.steps.join(" → ")}${entry.outcome ? `  · you: ${entry.outcome}` : ""}\n    ${entry.reason}`)
            .join("\n");
          return out(view, text || "No decisions traced yet.");
        }
        case "stats": {
          const sinceFlag = operands.indexOf("--since");
          const since = parseDuration(sinceFlag >= 0 ? operands[sinceFlag + 1] : "7d");
          const rows = selectTraces({ sinceMs: since, limit: 20000 });
          await resolveOutcomes(rows.filter((row) => row.decision === "ask" && row.outcome === null).slice(0, 200));
          const summary = summarizeTraces(rows.map(toTraceRow));
          const fmt = (values: number[]) => (values.length ? values.map((value) => value.toFixed(2)).sort().join(", ") : "none");
          const text = [
            `Decisions: ${summary.total} (${Object.entries(summary.decisions).map(([key, value]) => `${key} ${value}`).join(", ")})`,
            `Decided by: ${Object.entries(summary.by).map(([key, value]) => `${key} ${value} (median ${summary.medianMs[key]} ms)`).join("; ")}`,
            `Left to you: ${summary.leftToUser.total}, you then allowed ${summary.leftToUser.userAllowed} and denied ${summary.leftToUser.userDenied}`,
            `Pre-screen: ${summary.preScreen.calls} calls, ${summary.preScreen.allowedRightAway} allowed right away`,
            `  unsure but the reviewer allowed (p): ${fmt(summary.preScreen.passedButReviewerAllowed)}`,
            `  unsure and the reviewer stopped it (p): ${fmt(summary.preScreen.passedAndReviewerStopped)}`,
          ].join("\n");
          return out(summary, text);
        }
        case "export": {
          const file = operands.find((operand) => !operand.startsWith("--") && operand !== operands[operands.indexOf("--since") + 1]);
          if (!file || !file.startsWith("/")) return { exitCode: 1, stderr: "Pass an absolute path on the BB server machine, e.g. /tmp/approval-traces.jsonl" };
          const sinceFlag = operands.indexOf("--since");
          const rows = selectTraces({ sinceMs: parseDuration(sinceFlag >= 0 ? operands[sinceFlag + 1] : "30d"), limit: 20000 });
          await resolveOutcomes(rows.filter((row) => row.decision === "ask" && row.outcome === null).slice(0, 500));
          const lines = rows.map((row) =>
            JSON.stringify(sanitizeReviewValue({
              ...row,
              request: JSON.parse(row.request_json),
              steps: JSON.parse(row.steps_json),
              context: row.context_json ? JSON.parse(row.context_json) : null,
              request_json: undefined,
              steps_json: undefined,
              context_json: undefined,
            })),
          );
          try {
            // A new file only: this command must not be a way to overwrite one.
            writeFileSync(file, lines.join("\n") + (lines.length ? "\n" : ""), { mode: 0o600, flag: "wx" });
          } catch (error) {
            return { exitCode: 1, stderr: `Could not write ${file}: ${errorText(error)}. Pick a path that does not exist yet.` };
          }
          return out({ file, rows: lines.length }, `Wrote ${lines.length} traces to ${file}`);
        }
        case "providers": {
          const [providerId, where, value] = operands;
          let rows: ProviderRow[];
          if (providerId === undefined) rows = await providerRows();
          else if (where === "default" && value === undefined) rows = await forgetProvider(providerId);
          else if ((where === "manual" || where === "auto") && (value === "on" || value === "off")) {
            rows = await setProviderScope(providerId, { [where]: value === "on" });
          } else break;
          const lines = rows.map(
            (row) =>
              `  ${row.id.padEnd(20)} Ask/Accept edits: ${row.manual ? "on " : "off"}  Auto: ${row.hasAuto ? (row.auto ? "on" : "off") : "—"}${row.installed ? "" : "  (not installed)"}`,
          );
          return out(rows, lines.join("\n"));
        }
        case "history": {
          if (!threadId) return { exitCode: 1, stderr: "No thread: pass --thread <id> or run inside a bb thread." };
          const limitFlag = operands.indexOf("--limit");
          const limit = Math.min(500, Math.max(1, Number(limitFlag >= 0 ? operands[limitFlag + 1] : 30) || 30));
          const history = await threadHistory(threadId, limit);
          const lines = history.items.map((item) => {
            const who = item.decidedBy === "none" ? "" : ` by ${item.decidedBy}`;
            const ms = item.totalMs !== null && item.decidedBy !== "you" ? ` ${item.totalMs}ms` : "";
            const p = item.preScreenP !== null ? ` p=${item.preScreenP.toFixed(2)}` : "";
            return `${new Date(item.at).toISOString()}  ${item.status.padEnd(9)}${who}${ms}${p}${item.leftToYou ? " (passed to you)" : ""}  ${item.headline.slice(0, 120)}`;
          });
          return out(history, lines.length ? lines.join("\n") : "No approval requests in this thread.");
        }
        case "parallel": {
          const flag = (name: string) => {
            const index = operands.indexOf(name);
            return index >= 0 ? Number(operands[index + 1]) : undefined;
          };
          const patch = { total: flag("--total"), perThread: flag("--per-thread"), idleMinutes: flag("--idle") };
          const given = Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== undefined));
          if (Object.values(given).some((value) => !Number.isFinite(value))) break;
          const state = Object.keys(given).length ? await updateConfig({ concurrency: given }) : await configState();
          const limits = state.config.concurrency;
          const now = poolStatus();
          return out(
            { ...limits, ...now },
            [
              `At once: ${limits.total} in all, ${limits.perThread} per thread; idle reviewers close ${limits.idleMinutes === 0 ? "right after answering" : `after ${limits.idleMinutes} min`}`,
              `Now: ${now.running} reviewing, ${now.waiting} waiting, ${now.warm} reviewer threads warm`,
            ].join("\n"),
          );
        }
        case "pre-screen": {
          const [service, model] = operands.filter((operand, index) => !operand.startsWith("--") && operands[index - 1] !== "--below");
          const belowFlag = operands.indexOf("--below");
          const patch: z.infer<typeof configPatchSchema>["preScreen"] = {};
          if (service !== undefined) {
            if (!(preScreenServices as readonly string[]).includes(service)) break;
            patch.service = service as (typeof preScreenServices)[number];
            if (model !== undefined) patch.model = model === "default" ? "" : model;
          }
          if (belowFlag >= 0) patch.allowBelow = Number(operands[belowFlag + 1]);
          const state = Object.keys(patch).length ? await updateConfig({ preScreen: patch }) : await configState();
          const pre = state.config.preScreen;
          const label = pre.service === "off" ? "off" : `${pre.service} · ${pre.model || "default model"} · allow below ${pre.allowBelow}`;
          return out({ ...pre, keySet: state.keySet }, `Pre-screen: ${label}; key ${state.keySet ? "set" : "not set"}`);
        }
        case "inspect": {
          const preFlag = operands.indexOf("--pre-screen");
          const preValue = preFlag >= 0 ? operands[preFlag + 1] : undefined;
          const modeArg = operands.find((operand, index) => !operand.startsWith("--") && index !== preFlag + 1);
          const patch: z.infer<typeof configPatchSchema>["scriptInspect"] = {};
          if (modeArg !== undefined) {
            if (!(scriptInspectModes as readonly string[]).includes(modeArg)) break;
            patch.mode = modeArg as (typeof scriptInspectModes)[number];
          }
          if (preFlag >= 0) {
            if (!preValue || !(preScreenScriptPolicies as readonly string[]).includes(preValue)) break;
            patch.preScreen = preValue as (typeof preScreenScriptPolicies)[number];
          }
          const state = Object.keys(patch).length ? await updateConfig({ scriptInspect: patch }) : await configState();
          const si = state.config.scriptInspect;
          return out(si, `Script inspection: ${si.mode}; external pre-screen on scripts: ${si.preScreen}`);
        }
        case "fallback": {
          const [action, target, reasoning] = operands;
          const config = await readConfig();
          let fallbacks = [...config.fallbackReviewers];
          if (action === "add") {
            if (!target) break;
            const slash = target.indexOf("/");
            if (slash <= 0 || slash === target.length - 1) break;
            if (fallbacks.length >= 5) return { exitCode: 1, stderr: "At most 5 fallback models are allowed." };
            const entry = fallbackReviewerSchema.parse({
              providerId: target.slice(0, slash),
              model: target.slice(slash + 1),
              ...(reasoning ? { reasoningLevel: reasoning } : {}),
            });
            const duplicate = fallbacks.some(
              (item) =>
                item.providerId === entry.providerId &&
                item.model === entry.model &&
                (item.reasoningLevel ?? null) === (entry.reasoningLevel ?? null),
            );
            if (!duplicate) {
              fallbacks = [...fallbacks, entry];
              await updateConfig({ fallbackReviewers: fallbacks });
            }
          } else if (action === "remove") {
            if (!target) break;
            const index = /^\d+$/.test(target) ? Number(target) - 1 : -1;
            if (index >= 0 && index < fallbacks.length) {
              fallbacks.splice(index, 1);
            } else {
              const next = fallbacks.filter((item) => `${item.providerId}/${item.model}` !== target);
              if (next.length === fallbacks.length) return { exitCode: 1, stderr: `Fallback not found: ${target}` };
              fallbacks = next;
            }
            await updateConfig({ fallbackReviewers: fallbacks });
          } else if (action === "clear") {
            fallbacks = [];
            await updateConfig({ fallbackReviewers: fallbacks });
          } else if (action === "reset") {
            resetCooldowns();
          } else if (action !== undefined && action !== "list") {
            break;
          }
          const paused = activeCooldowns();
          const lines = [
            fallbacks.length
              ? `Fallbacks:\n${fallbacks.map((item, idx) => `  ${idx + 1}. ${item.providerId}/${item.model}${item.reasoningLevel ? ` ${item.reasoningLevel}` : ""}`).join("\n")}`
              : "Fallbacks: none",
            ...(paused.length
              ? [
                  `Paused:\n${paused.map((entry) => `  ${entry.providerId}${entry.model ? `/${entry.model}` : ""} (${entry.kind}${entry.routedByPool ? ", Account Pooler" : ""}) until ${new Date(entry.until).toISOString()} — ${entry.reason}`).join("\n")}`,
                ]
              : []),
          ];
          return out({ fallbacks, cooldowns: paused }, lines.join("\n"));
        }
        case "reviewer": {
          const [target, reasoning] = operands;
          if (target !== undefined) {
            const slash = target.indexOf("/");
            const next =
              target === "same-as-thread" || target === "rules-only"
                ? reviewerChoiceSchema.parse({ kind: target })
                : slash > 0
                  ? reviewerChoiceSchema.parse({
                      kind: "model",
                      providerId: target.slice(0, slash),
                      model: target.slice(slash + 1),
                      ...(reasoning ? { reasoningLevel: reasoning } : {}),
                    })
                  : null;
            if (next === null) break;
            await bb.storage.kv.set(REVIEWER_KEY, next);
            bb.realtime.publish(REVIEWER_CHANGED, next);
            void trimAll();
          }
          const choice = await readReviewerChoice();
          const text =
            choice.kind === "model"
              ? `${choice.providerId}/${choice.model}${choice.reasoningLevel ? ` ${choice.reasoningLevel}` : ""}`
              : choice.kind;
          return out(choice, `Reviewer: ${text}`);
        }
        case "status":
        case "on":
        case "off":
        case "default": {
          if (!threadId) return { exitCode: 1, stderr: "No thread: pass --thread <id> or run inside a bb thread." };
          const state = command === "status" ? await threadState(threadId) : await setOverride(threadId, command);
          return out(state, formatState(state));
        }
      }
      return { exitCode: 1, stderr: usage };
    },
  });

  logInfo("approval reviewer loaded");
}

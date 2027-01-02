import * as Schema from "effect/Schema";

import { ChatAttachment } from "./chatAttachment.ts";
import { OrchestrationMessageContext } from "./composerContext.ts";

export const PrivacyMode = Schema.Literals(["off", "monitor", "warn", "block"]);
export type PrivacyMode = typeof PrivacyMode.Type;

export const PrivacyFinding = Schema.Struct({
  category: Schema.String,
  label: Schema.String,
  /** Masked by the gate; the value itself never leaves it. */
  sample: Schema.String,
  source: Schema.String,
  redactable: Schema.Boolean,
  /** `approved` is a warning the person already accepted. */
  mode: Schema.Literals(["monitor", "approved", "warn", "block"]),
});
export type PrivacyFinding = typeof PrivacyFinding.Type;

export const PrivacyCheckItem = Schema.Struct({
  kind: Schema.Literals(["message", "context", "attachment"]),
  name: Schema.String,
  findings: Schema.Array(PrivacyFinding),
  /** Why the check could not finish, which blocks the send. */
  error: Schema.NullOr(Schema.String),
});
export type PrivacyCheckItem = typeof PrivacyCheckItem.Type;

export const PrivacyCheckInput = Schema.Struct({
  text: Schema.String,
  context: Schema.optional(OrchestrationMessageContext),
  attachments: Schema.Array(ChatAttachment),
  /** Also build the version with every finding replaced. */
  redact: Schema.optional(Schema.Boolean),
  /** The person accepted the warning. Blocked data stays blocked. */
  approve: Schema.optional(Schema.Boolean),
});
export type PrivacyCheckInput = typeof PrivacyCheckInput.Type;

export const PrivacyCheckResult = Schema.Struct({
  allowed: Schema.Boolean,
  organization: Schema.String,
  /** Only what stopped the send. */
  items: Schema.Array(PrivacyCheckItem),
  redactable: Schema.Boolean,
  /** Everything here is only warned about, so the person may send it anyway. */
  approvable: Schema.Boolean,
  /** Private data goes out and is recorded for the administrator. */
  monitored: Schema.Boolean,
  redacted: Schema.optional(
    Schema.Struct({ text: Schema.String, attachments: Schema.Array(ChatAttachment) }),
  ),
});
export type PrivacyCheckResult = typeof PrivacyCheckResult.Type;

export const PrivacyPolicy = Schema.Struct({
  organization: Schema.String,
  /** A category that is not listed is blocked. */
  modes: Schema.Record(Schema.String, PrivacyMode),
  exceptions: Schema.Array(Schema.Struct({ who: Schema.Array(Schema.String), mode: PrivacyMode })),
  trustedSites: Schema.Array(Schema.String),
  /** Used by the laptop agent; the app only keeps them when it saves. */
  accounts: Schema.Record(Schema.String, Schema.Array(Schema.String)),
  bypassSites: Schema.Array(Schema.String),
  bypassApps: Schema.Array(Schema.String),
  siteRules: Schema.Array(Schema.Struct({ site: Schema.String, mode: PrivacyMode })),
  categories: Schema.Record(Schema.String, Schema.Array(Schema.String)),
  malwareScan: Schema.Boolean,
  inspectAll: Schema.Boolean,
  otherAi: PrivacyMode,
  blockDirect: Schema.Boolean,
  appVersions: Schema.Array(Schema.String),
  blockPage: Schema.Struct({ heading: Schema.String, message: Schema.String }),
  anonymize: Schema.Boolean,
  terms: Schema.Array(Schema.String),
  patterns: Schema.Array(Schema.Struct({ name: Schema.String, regex: Schema.String })),
  allowed: Schema.Array(Schema.String),
  ai: Schema.Struct({
    enabled: Schema.Boolean,
    url: Schema.String,
    model: Schema.String,
    instructions: Schema.String,
    /** The model may be shown scans and pictures. */
    vision: Schema.Boolean,
    sampleLong: Schema.optionalKey(Schema.Boolean),
    key: Schema.String,
  }),
  extraHosts: Schema.Array(Schema.String),
});
export type PrivacyPolicy = typeof PrivacyPolicy.Type;

export const PrivacyState = Schema.Struct({
  policy: PrivacyPolicy,
  /** Set by an administrator for this computer, so the app may not change it. */
  managed: Schema.Boolean,
  path: Schema.String,
  categories: Schema.Array(Schema.Struct({ id: Schema.String, label: Schema.String })),
  model: Schema.Struct({
    state: Schema.Literals(["off", "ready", "offline"]),
    models: Schema.optional(Schema.Array(Schema.String)),
    error: Schema.optional(Schema.String),
  }),
  inspected: Schema.Record(Schema.String, Schema.Number),
  activity: Schema.Array(
    Schema.Struct({
      at: Schema.Number,
      place: Schema.String,
      action: Schema.String,
      findings: Schema.Array(Schema.Struct({ label: Schema.String, sample: Schema.String })),
      detail: Schema.NullOr(Schema.String),
    }),
  ),
});
export type PrivacyState = typeof PrivacyState.Type;

export class PrivacyGateError extends Schema.TaggedError<PrivacyGateError>()("PrivacyGateError", {
  message: Schema.String,
  cause: Schema.optional(Schema.Defect()),
}) {}

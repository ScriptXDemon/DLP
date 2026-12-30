import type { PrivacyCheckInput, PrivacyCheckResult } from "@t3tools/contracts/privacy";
import { WS_METHODS } from "@t3tools/contracts/rpc";
import { remapComposerContextAttachments } from "@t3tools/shared/composerContextReferences";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { msg } from "gt-i18n";

import { MarkedText, translatableMessage } from "./errors/translatable.ts";
import { request } from "./rpc/client.ts";

export class PrivacyReviewDeclinedError extends Schema.TaggedError<PrivacyReviewDeclinedError>()(
  "PrivacyReviewDeclinedError",
  { message: Schema.String, i18nMessage: MarkedText },
) {}

/** Shows what was found and returns what the person chose. */
export type PrivacyReviewer = (
  result: PrivacyCheckResult,
) => Promise<"redact" | "approve" | "edit">;

/** Tells the person that what they send is recorded. */
export type PrivacyNotifier = () => void;

let reviewer: PrivacyReviewer | undefined;
let notifier: PrivacyNotifier | undefined;

export function setPrivacyReviewer(next: PrivacyReviewer, notify: PrivacyNotifier) {
  reviewer = next;
  notifier = notify;
}

/** Offers a redacted copy before the send. The server refuses flagged messages either way. */
export const reviewOutgoing = Effect.fn("EnvironmentCommands.reviewOutgoing")(function* (
  outgoing: Pick<PrivacyCheckInput, "text" | "context" | "attachments">,
) {
  const ask = reviewer;
  if (ask === undefined) return outgoing;
  const result = yield* request(WS_METHODS.privacyCheck, outgoing);
  if (result.allowed) {
    if (result.monitored) notifier?.();
    return outgoing;
  }
  const choice = yield* Effect.promise(() => ask(result));
  if (choice === "approve") {
    const approved = yield* request(WS_METHODS.privacyCheck, { ...outgoing, approve: true });
    if (approved.allowed) return outgoing;
  }
  if (choice === "redact") {
    const { redacted } = yield* request(WS_METHODS.privacyCheck, { ...outgoing, redact: true });
    if (redacted !== undefined) {
      return {
        ...redacted,
        context: remapComposerContextAttachments(
          outgoing.context,
          outgoing.attachments,
          redacted.attachments,
        ),
      };
    }
  }
  return yield* new PrivacyReviewDeclinedError(
    translatableMessage(msg("Nothing was sent. Your message is still in the box.")),
  );
});

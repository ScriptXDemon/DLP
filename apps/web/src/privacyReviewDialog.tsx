import { setPrivacyReviewer } from "@t3tools/client-runtime/privacy-review";
import type { PrivacyCheckItem, PrivacyCheckResult } from "@t3tools/contracts/privacy";
import { T, useGT } from "gt-react";

import { Checkbox } from "./components/ui/checkbox";
import { toastManager } from "./components/ui/toast";
import { requestConfirmDialog } from "./confirmDialog";

function ItemFindings({ item }: { readonly item: PrivacyCheckItem }) {
  const gt = useGT();
  const seen = new Map(
    item.findings.map((finding) => [`${finding.label}|${finding.sample}`, finding]),
  );
  return (
    <section className="space-y-1.5">
      <h3 className="truncate text-sm font-medium" dir="auto">
        {item.kind === "message"
          ? gt`Your message`
          : item.kind === "context"
            ? gt`Attached context`
            : item.name}
      </h3>
      {item.error === null ? null : (
        <p className="text-sm text-muted-foreground" dir="auto">
          {item.error}
        </p>
      )}
      {seen.size === 0 ? null : (
        <ul className="divide-y divide-border rounded-md border border-border">
          {[...seen].map(([key, finding]) => (
            <li key={key} className="flex items-baseline justify-between gap-4 px-3 py-2 text-sm">
              <span>{finding.label}</span>
              <code className="min-w-0 truncate text-xs text-muted-foreground" dir="ltr">
                {finding.sample}
              </code>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

const foundPrivateData = (result: PrivacyCheckResult) =>
  result.items.some((item) => item.findings.length > 0);

function Findings({
  result,
  onRedactChange,
}: {
  readonly result: PrivacyCheckResult;
  readonly onRedactChange: (redact: boolean) => void;
}) {
  return (
    <div className="space-y-4">
      {result.items.map((item, index) => (
        // oxlint-disable-next-line react/no-array-index-key -- two files can share a name, and the list never changes
        <ItemFindings key={`${item.kind}:${index}`} item={item} />
      ))}
      {result.approvable && result.redactable ? (
        <label className="flex items-center gap-2 text-sm">
          <Checkbox defaultChecked onCheckedChange={onRedactChange} />
          <T>Replace private values with placeholders</T>
        </label>
      ) : null}
      <p className="text-sm text-muted-foreground">
        {result.approvable ? (
          <T>Your administrator can see that this was found and what you chose.</T>
        ) : !foundPrivateData(result) ? (
          <T>Try again, or ask the person who manages Cordon to check the privacy settings.</T>
        ) : result.redactable ? (
          <T>
            Redact and send replaces each value with a placeholder. A redacted file is sent as plain
            text.
          </T>
        ) : (
          <T>This cannot be redacted. Remove it from the message to send.</T>
        )}
      </p>
    </div>
  );
}

async function review(result: PrivacyCheckResult) {
  let redact = result.redactable;
  const confirmed = await requestConfirmDialog("", {
    title: result.approvable ? (
      <T>Private data found. Send it?</T>
    ) : foundPrivateData(result) ? (
      <T>Private data found. Nothing was sent.</T>
    ) : (
      <T>The privacy check could not finish. Nothing was sent.</T>
    ),
    cancelLabel: <T>Edit message</T>,
    confirmLabel: result.approvable ? (
      <T>Send</T>
    ) : result.redactable ? (
      <T>Redact and send</T>
    ) : null,
    details: (
      <Findings
        result={result}
        onRedactChange={(next) => {
          redact = next;
        }}
      />
    ),
  });
  if (!confirmed) return "edit";
  return redact ? "redact" : "approve";
}

setPrivacyReviewer(review, () => {
  toastManager.add({
    type: "info",
    title: <T>Private data was sent and recorded</T>,
    description: <T>Your administrator can see what kind of data it was.</T>,
  });
});

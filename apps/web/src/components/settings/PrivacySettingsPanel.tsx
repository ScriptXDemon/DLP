import { squashAtomCommandFailure } from "@t3tools/client-runtime/state/runtime";
import { AuthSettingsWriteScope } from "@t3tools/contracts/auth";
import type { PrivacyPolicy, PrivacyState } from "@t3tools/contracts/privacy";
import { msg, T, useGT, useMessages } from "gt-react";
import { useState } from "react";

import { usePrimaryEnvironmentId } from "../../state/environments";
import { useEnvironmentQuery } from "../../state/query";
import { serverEnvironment } from "../../state/server";
import { useEnvironmentScope } from "../../state/session";
import { useAtomCommand } from "../../state/use-atom-command";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { DraftInput } from "../ui/draft-input";
import { Switch } from "../ui/switch";
import { Textarea } from "../ui/textarea";
import { toastManager } from "../ui/toast";
import { SettingsPageContainer, SettingsRow, SettingsSection } from "./settingsLayout";

const lines = (text: string) =>
  text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

/** One entry per line, as `name = regular expression`. */
const parsePatterns = (text: string) =>
  lines(text).map((line) => {
    const at = line.indexOf("=");
    return at < 0
      ? { name: line, regex: line }
      : { name: line.slice(0, at).trim(), regex: line.slice(at + 1).trim() };
  });

function ListField({
  label,
  value,
  placeholder,
  disabled,
  onSave,
}: {
  readonly label: string;
  readonly value: string;
  readonly placeholder: string;
  readonly disabled: boolean;
  readonly onSave: (text: string) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  return (
    <div className="space-y-2 pb-3">
      <Textarea
        aria-label={label}
        spellCheck={false}
        disabled={disabled}
        placeholder={placeholder}
        value={draft ?? value}
        onChange={(event) => setDraft(event.target.value)}
      />
      {draft === null || draft === value ? null : (
        <div className="flex justify-end gap-2">
          <Button size="sm" variant="outline" onClick={() => setDraft(null)}>
            <T>Discard</T>
          </Button>
          <Button
            size="sm"
            onClick={() => {
              onSave(draft);
              setDraft(null);
            }}
          >
            <T>Save</T>
          </Button>
        </div>
      )}
    </div>
  );
}

export function PrivacySettingsPanel() {
  const environmentId = usePrimaryEnvironmentId();
  const m = useMessages();
  const gt = useGT();
  const canWrite = useEnvironmentScope(environmentId, AuthSettingsWriteScope);
  const { data, error, refresh } = useEnvironmentQuery(
    environmentId === null ? null : serverEnvironment.privacyState({ environmentId, input: {} }),
    m,
  );
  const setPolicy = useAtomCommand(serverEnvironment.setPrivacyPolicy, { reportFailure: false });

  if (environmentId === null || data === null) {
    return (
      <SettingsPageContainer>
        <SettingsSection title={gt`Privacy gate`}>
          <SettingsRow
            title={error === null ? gt`Loading…` : gt`The privacy gate is not running`}
            description={error}
          />
        </SettingsSection>
      </SettingsPageContainer>
    );
  }

  const { policy } = data;
  const locked = data.managed || !canWrite;
  const save = async (patch: Partial<PrivacyPolicy>) => {
    const result = await setPolicy({ environmentId, input: { ...policy, ...patch } });
    if (result._tag === "Failure") {
      const failure = squashAtomCommandFailure(result);
      toastManager.add({
        type: "error",
        title: m(msg("The privacy rules were not saved")),
        description: failure instanceof Error ? failure.message : undefined,
      });
    }
    refresh();
  };
  const saveAi = (patch: Partial<PrivacyPolicy["ai"]>) => save({ ai: { ...policy.ai, ...patch } });

  return (
    <SettingsPageContainer>
      <SettingsSection
        title={gt`What is blocked`}
        description={
          data.managed
            ? gt`Your administrator set these rules for this computer. They can't be changed here.`
            : gt`Messages and files are checked on this computer before any AI service gets them.`
        }
      >
        {data.categories.map(({ id, label }) => (
          <SettingsRow
            key={id}
            title={label}
            control={
              <Switch
                aria-label={label}
                disabled={locked}
                checked={!policy.disabledCategories.includes(id)}
                onCheckedChange={(checked) =>
                  void save({
                    disabledCategories: checked
                      ? policy.disabledCategories.filter((other) => other !== id)
                      : [...policy.disabledCategories, id],
                  })
                }
              />
            }
          />
        ))}
      </SettingsSection>

      <SettingsSection title={gt`Company rules`}>
        <SettingsRow
          title={gt`Company name`}
          description={gt`Used by the local model to tell your company's data from public information.`}
          control={
            <DraftInput
              aria-label={gt`Company name`}
              disabled={locked}
              value={policy.organization}
              onCommit={(organization) => void save({ organization })}
            />
          }
        />
        <SettingsRow
          title={gt`Blocked terms`}
          description={gt`Project names, customers and product codes, one per line.`}
        >
          <ListField
            label={gt`Blocked terms`}
            placeholder={gt`Project Falcon`}
            disabled={locked}
            value={policy.terms.join("\n")}
            onSave={(text) => void save({ terms: lines(text) })}
          />
        </SettingsRow>
        <SettingsRow
          title={gt`Blocked patterns`}
          description={gt`One per line, as a name, an equals sign and a regular expression.`}
        >
          <ListField
            label={gt`Blocked patterns`}
            placeholder={gt`Employee ID = EMP-[0-9]+`}
            disabled={locked}
            value={policy.patterns.map(({ name, regex }) => `${name} = ${regex}`).join("\n")}
            onSave={(text) => void save({ patterns: parsePatterns(text) })}
          />
        </SettingsRow>
        <SettingsRow
          title={gt`Always allowed`}
          description={gt`Exact values that are safe to send, one per line. Use @example.com for a whole mail domain.`}
        >
          <ListField
            label={gt`Always allowed`}
            placeholder="support@example.com"
            disabled={locked}
            value={policy.allowed.join("\n")}
            onSave={(text) => void save({ allowed: lines(text) })}
          />
        </SettingsRow>
      </SettingsSection>

      <LocalModelSection data={data} locked={locked} saveAi={saveAi} />

      <SettingsSection
        title={gt`Recent activity`}
        description={gt`Values are masked. The full log stays on this computer.`}
        headerAction={
          <Button size="sm" variant="outline" onClick={refresh}>
            <T>Refresh</T>
          </Button>
        }
      >
        {data.activity.length === 0 ? <SettingsRow title={gt`Nothing blocked yet`} /> : null}
        {data.activity.map((entry, index) => (
          <SettingsRow
            // oxlint-disable-next-line react/no-array-index-key -- two entries can share a time
            key={`${entry.at}:${index}`}
            title={
              entry.findings.map(({ label, sample }) => `${label} ${sample}`).join(", ") ||
              entry.detail
            }
            description={`${new Date(entry.at).toLocaleString()} · ${entry.place}`}
            control={<Badge variant="outline">{entry.action}</Badge>}
          />
        ))}
      </SettingsSection>
    </SettingsPageContainer>
  );
}

function LocalModelSection({
  data: { policy, model },
  locked,
  saveAi,
}: {
  readonly data: PrivacyState;
  readonly locked: boolean;
  readonly saveAi: (patch: Partial<PrivacyPolicy["ai"]>) => Promise<void>;
}) {
  const gt = useGT();
  return (
    <SettingsSection
      title={gt`Local model`}
      description={gt`Finds confidential text that fixed rules miss, such as unreleased plans or customer details. It must run on your own network.`}
    >
      <SettingsRow
        title={gt`Check with a local model`}
        description={gt`When this is on and the model is offline, nothing can be sent.`}
        status={
          model.state === "ready"
            ? gt`Connected`
            : model.state === "offline"
              ? model.error
              : undefined
        }
        control={
          <Switch
            aria-label={gt`Check with a local model`}
            disabled={locked}
            checked={policy.ai.enabled}
            onCheckedChange={(enabled) => void saveAi({ enabled })}
          />
        }
      />
      <SettingsRow
        title={gt`Server address`}
        description={gt`Any OpenAI-compatible server, such as Ollama, LM Studio or llama.cpp.`}
        control={
          <DraftInput
            aria-label={gt`Server address`}
            dir="ltr"
            disabled={locked}
            value={policy.ai.url}
            onCommit={(url) => void saveAi({ url })}
          />
        }
      />
      <SettingsRow
        title={gt`Model`}
        description={model.models?.join(", ")}
        control={
          <DraftInput
            aria-label={gt`Model`}
            dir="ltr"
            disabled={locked}
            value={policy.ai.model}
            onCommit={(name) => void saveAi({ model: name })}
          />
        }
      />
      <SettingsRow
        title={gt`Instructions`}
        description={gt`Describe in plain words what else your company treats as confidential.`}
      >
        <ListField
          label={gt`Instructions`}
          placeholder={gt`Supplier prices and staffing plans are confidential.`}
          disabled={locked}
          value={policy.ai.instructions}
          onSave={(instructions) => void saveAi({ instructions })}
        />
      </SettingsRow>
    </SettingsSection>
  );
}

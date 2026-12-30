/* oxlint-disable effecttsgo/global-fetch-in-effect, effecttsgo/global-json-in-effect, effecttsgo/global-timers, effecttsgo/node-builtin-import, t3code/no-global-process-runtime -- one loopback sidecar shared by the whole process, started before the runtime exists */
import { ChatAttachmentId, type ChatAttachment } from "@t3tools/contracts/chatAttachment";
import type { OrchestrationV2Command } from "@t3tools/contracts/orchestrationV2";
import {
  type PrivacyCheckInput,
  type PrivacyCheckItem,
  type PrivacyCheckResult,
  PrivacyFinding,
  PrivacyGateError,
  type PrivacyPolicy,
  PrivacyState,
} from "@t3tools/contracts/privacy";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Schema from "effect/Schema";
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodePath from "node:path";
import * as NodeReadline from "node:readline";
import * as NodeTls from "node:tls";

import { createPendingAttachmentId, resolveAttachmentPath } from "../attachmentStore.ts";
import * as ServerConfig from "../config.ts";
import { AttachmentClaimError } from "../orchestration-v2/AttachmentClaims.ts";

const Ready = Schema.Struct({
  apiPort: Schema.Number,
  proxyPort: Schema.Number,
  token: Schema.String,
  caPath: Schema.String,
});
const decodeReady = Schema.decodeUnknownSync(Schema.fromJsonString(Ready));

const Checked = Schema.Struct({
  findings: Schema.Array(PrivacyFinding),
  error: Schema.NullOr(Schema.String),
  redactedText: Schema.NullOr(Schema.String),
});
const decodeScan = Schema.decodeUnknownEffect(
  Schema.Struct({
    message: Checked,
    files: Schema.Array(Schema.Struct({ name: Schema.String, result: Checked })),
  }),
);
const decodeState = Schema.decodeUnknownEffect(PrivacyState);

const PROXY_KEYS = ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"];
const CA_KEYS = ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CODEX_CA_CERTIFICATE"];
/** Nothing listens on port 1, so agents lose the network rather than go around a dead gate. */
const CLOSED_PORT = 1;

let gate: typeof Ready.Type | undefined;

function pointAgentsAt(proxyPort: number, caPath?: string) {
  for (const key of PROXY_KEYS) process.env[key] = `http://127.0.0.1:${proxyPort}`;
  for (const key of ["NO_PROXY", "no_proxy"]) delete process.env[key];
  process.env.NODE_USE_ENV_PROXY = "1";
  if (caPath !== undefined) for (const key of CA_KEYS) process.env[key] = caPath;
}

/** The server also calls AI services itself, for titles, commit messages and speech. */
function pointServerAt({ proxyPort, apiPort, caPath }: typeof Ready.Type) {
  const certificates = NodeFS.readFileSync(caPath, "utf8").match(
    /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g,
  );
  NodeTls.setDefaultCACertificates(certificates ?? []);
  const proxy = `http://127.0.0.1:${proxyPort}`;
  // Newer than the installed Node types.
  const { setGlobalProxyFromEnv } = NodeHttp as typeof NodeHttp & {
    readonly setGlobalProxyFromEnv: (env: Readonly<Record<string, string>>) => () => void;
  };
  setGlobalProxyFromEnv({
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    NO_PROXY: `127.0.0.1:${apiPort}`,
  });
}

function binaryPath(config: ServerConfig.ServerConfig["Service"]): string | undefined {
  const name = process.platform === "win32" ? "cordon-gate.exe" : "cordon-gate";
  return [
    process.env.CORDON_GATE_PATH,
    config.resourceMonitorPath && NodePath.join(NodePath.dirname(config.resourceMonitorPath), name),
    ...["../../../../native", "../../../native"].map((native) =>
      NodePath.resolve(import.meta.dirname, native, "cordon-gate/target/release", name),
    ),
  ].find((path): path is string => Boolean(path) && NodeFS.existsSync(path as string));
}

function launch(binary: string, dataDir: string): Promise<void> {
  return new Promise((resolve) => {
    // The gate stops when its stdin closes, so it cannot outlive this server.
    const child = NodeChildProcess.spawn(binary, ["--data-dir", dataDir], {
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
    });
    const stopped = () => {
      if (gate !== undefined) setTimeout(() => void launch(binary, dataDir), 1_000).unref();
      gate = undefined;
      pointAgentsAt(CLOSED_PORT);
      resolve();
    };
    child.once("error", stopped);
    child.once("exit", stopped);
    NodeReadline.createInterface({ input: child.stdout }).once("line", (line) => {
      const ready = decodeReady(line);
      pointAgentsAt(ready.proxyPort, ready.caPath);
      pointServerAt(ready);
      gate = ready;
      resolve();
    });
  });
}

export const start = Effect.fn("PrivacyGate.start")(function* (
  config: ServerConfig.ServerConfig["Service"],
) {
  pointAgentsAt(CLOSED_PORT);
  const binary = binaryPath(config);
  if (binary !== undefined) {
    yield* Effect.promise(() => launch(binary, NodePath.join(config.stateDir, "privacy"))).pipe(
      Effect.timeoutOption("20 seconds"),
    );
  }
  if (gate === undefined) {
    yield* Effect.logError("The privacy gate did not start. Nothing can be sent.", { binary });
  }
});

const call = Effect.fn("PrivacyGate.call")(function* (
  path: string,
  method = "GET",
  body?: unknown,
) {
  const current = gate;
  if (current === undefined) {
    return yield* new PrivacyGateError({
      message: "The privacy check is not running, so nothing can be sent. Restart Cordon.",
    });
  }
  const { ok, value } = yield* Effect.tryPromise({
    try: async (signal) => {
      const response = await fetch(`http://127.0.0.1:${current.apiPort}${path}`, {
        method,
        signal,
        headers: { authorization: `Bearer ${current.token}`, "content-type": "application/json" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { ok: response.ok, value: (await response.json()) as Record<string, unknown> };
    },
    catch: () =>
      new PrivacyGateError({ message: "The privacy check did not answer, so nothing was sent." }),
  });
  if (!ok) return yield* new PrivacyGateError({ message: String(value.error) });
  return value;
});

const unreadable = () =>
  new PrivacyGateError({ message: "The privacy check gave an unreadable answer." });

/** Every string a client put beside the message; ids and icons are ours and hold no user text. */
function textLeaves(value: unknown, key = ""): string[] {
  if (typeof value === "string") {
    return /id$/i.test(key) || value.startsWith("data:image/") ? [] : [value];
  }
  if (Array.isArray(value)) return value.flatMap((item) => textLeaves(item, key));
  if (typeof value !== "object" || value === null) return [];
  return Object.entries(value).flatMap(([name, item]) => textLeaves(item, name));
}

type Outgoing = Pick<PrivacyCheckInput, "text" | "context" | "attachments" | "redact" | "approve">;

export const check = Effect.fn("PrivacyGate.check")(function* (
  input: Outgoing,
  options: { readonly record: boolean },
) {
  const config = yield* ServerConfig.ServerConfig;
  const beside = [
    ...textLeaves(input.context),
    ...input.attachments.flatMap((attachment) => [
      attachment.name,
      ...textLeaves("source" in attachment ? attachment.source : undefined),
    ]),
  ].join("\n");
  const scan = (body: object) =>
    call("/scan", "POST", {
      ...body,
      record: options.record,
      approve: input.approve ?? false,
    }).pipe(Effect.flatMap((value) => decodeScan(value).pipe(Effect.mapError(unreadable))));
  const main = yield* scan({
    text: input.text,
    files: input.attachments.map((attachment) => ({
      name: attachment.name,
      path: resolveAttachmentPath({ attachmentsDir: config.attachmentsDir, attachment }) ?? "",
    })),
  });
  const context = beside === "" ? undefined : (yield* scan({ text: beside })).message;
  const item = (
    kind: PrivacyCheckItem["kind"],
    name: string,
    { findings, error }: typeof Checked.Type,
  ) => ({ kind, name, findings, error });
  const held = (findings: ReadonlyArray<PrivacyFinding>) =>
    findings.filter(({ mode }) => mode === "warn" || mode === "block");
  const flagged = (checked: Pick<typeof Checked.Type, "findings" | "error">) =>
    held(checked.findings).length > 0 || checked.error !== null;
  const every = [
    item("message", "", main.message),
    ...(context === undefined ? [] : [item("context", "", context)]),
    ...main.files.map((file) => item("attachment", file.name, file.result)),
  ];
  const items = every
    .filter(flagged)
    .map((checked) => ({ ...checked, findings: held(checked.findings) }));
  const canRedact = (checked: typeof Checked.Type) =>
    !flagged(checked) || (checked.error === null && checked.redactedText !== null);
  const redactable =
    items.length > 0 &&
    (context === undefined || !flagged(context)) &&
    [main.message, ...main.files.map((file) => file.result)].every(canRedact);
  const { policy } = yield* state;
  const result: PrivacyCheckResult = {
    allowed: items.length === 0,
    organization: policy.organization,
    items,
    redactable,
    approvable:
      items.length > 0 &&
      items.every(
        ({ findings, error }) => error === null && findings.every(({ mode }) => mode === "warn"),
      ),
    monitored: every.some(({ findings }) => findings.some(({ mode }) => mode === "monitor")),
  };
  if (!input.redact || !redactable) return result;
  const fileSystem = yield* FileSystem.FileSystem;
  const attachments = yield* Effect.forEach(input.attachments, (attachment, index) =>
    Effect.gen(function* () {
      const checked = main.files[index]!.result;
      if (!flagged(checked)) return attachment;
      const bytes = new TextEncoder().encode(checked.redactedText || " ");
      const redacted: ChatAttachment = {
        type: "file",
        id: ChatAttachmentId.make(createPendingAttachmentId(".txt")),
        name: `${attachment.name.slice(0, 230)}.redacted.txt`,
        mimeType: "text/plain",
        sizeBytes: bytes.byteLength,
      };
      yield* fileSystem
        .writeFile(
          resolveAttachmentPath({ attachmentsDir: config.attachmentsDir, attachment: redacted })!,
          bytes,
        )
        .pipe(
          Effect.mapError(
            (cause) =>
              new PrivacyGateError({ message: "The redacted copy could not be saved.", cause }),
          ),
        );
      return redacted;
    }),
  );
  return {
    ...result,
    redacted: {
      text: flagged(main.message) ? main.message.redactedText! : input.text,
      attachments,
    },
  };
});

export const state = Effect.gen(function* () {
  const [policy, status, audit] = yield* Effect.all(
    [call("/policy"), call("/status"), call("/audit?limit=100")],
    { concurrency: 3 },
  );
  return yield* decodeState({ ...policy, ...status, activity: audit.entries }).pipe(
    Effect.mapError(unreadable),
  );
}).pipe(Effect.withSpan("PrivacyGate.state"));

export const setPolicy = Effect.fn("PrivacyGate.setPolicy")(function* (policy: PrivacyPolicy) {
  yield* call("/policy", "PUT", policy);
  return {};
});

function describe({ kind, name, findings, error }: PrivacyCheckItem) {
  const where = kind === "message" ? "Message" : kind === "context" ? "Attached context" : name;
  return `${where}: ${error ?? [...new Set(findings.map((finding) => finding.label))].join(", ")}`;
}

/** The last word on what is sent. Clients check first only to offer a redacted copy. */
export const guardMessage = Effect.fn("PrivacyGate.guardMessage")(function* (message: Outgoing) {
  const { allowed, items } = yield* check(message, { record: true }).pipe(
    Effect.mapError(({ message }) => new AttachmentClaimError({ message })),
  );
  if (allowed) return;
  return yield* new AttachmentClaimError({
    message: `Nothing was sent. ${items.map(describe).join("; ")}`,
  });
});

export const guardCommand = Effect.fn("PrivacyGate.guardCommand")(function* (
  command: OrchestrationV2Command,
) {
  switch (command.type) {
    case "message.dispatch":
      return yield* guardMessage(command);
    case "queued-run.edit":
      return yield* guardMessage({ ...command, attachments: command.attachments ?? [] });
    case "runtime-request.respond":
      return yield* guardMessage({
        text: textLeaves([command.answers, command.feedback]).join("\n"),
        attachments: Object.values(command.attachmentsByQuestionId ?? {}).flat(),
      });
  }
});

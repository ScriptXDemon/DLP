import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { T, useGT, useMessages } from "gt-react";
import { EyeIcon, MessageSquareIcon, ShieldCheckIcon } from "lucide-react";
import { useState, type ReactNode } from "react";

import { isElectron } from "../../env";
import { useClientSettings } from "../../hooks/useSettings";
import { workspaceAreaProps } from "../../lib/workspaceFocus";
import { useEnvironmentQuery } from "../../state/query";
import { serverEnvironment } from "../../state/server";
import { Button } from "../ui/button";
import { SidebarInset } from "../ui/sidebar";
import { WorkspacePageHeader } from "../WorkspacePageHeader";

/** Tells a new person what Cordon does before it asks them to sign in to an AI. */
export function CordonIntroStep({
  enabled,
  environmentId,
  children,
}: {
  readonly enabled: boolean;
  readonly environmentId: EnvironmentId;
  readonly children: ReactNode;
}) {
  const done = useClientSettings((settings) => settings.onboardingCompletedAt !== null);
  const [read, setRead] = useState(false);
  if (!enabled || done || read) return children;
  return <IntroPage environmentId={environmentId} onContinue={() => setRead(true)} />;
}

function IntroPage({
  environmentId,
  onContinue,
}: {
  readonly environmentId: EnvironmentId;
  readonly onContinue: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const { data, error } = useEnvironmentQuery(
    serverEnvironment.privacyState({ environmentId, input: {} }),
    m,
  );
  const organization = data?.policy.organization.trim();
  const points = [
    {
      icon: MessageSquareIcon,
      title: gt`Your AI, in one place`,
      text: gt`Work with Claude, Codex, Gemini and others here.`,
    },
    {
      icon: ShieldCheckIcon,
      title: gt`Checked before it is sent`,
      text: gt`Cordon reads every message and file first. This happens on this computer or in your company's own network.`,
    },
    {
      icon: EyeIcon,
      title: gt`You see why`,
      text: gt`Private details, such as passwords, customer data or marked documents, are stopped. Cordon shows you what it found.`,
    },
  ];
  return (
    <SidebarInset
      {...workspaceAreaProps("home", 1, gt`Welcome`)}
      role="main"
      className="h-dvh min-h-0 overflow-hidden overscroll-y-none"
    >
      <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-background">
        {/* The desktop window only moves where CSS opts in, so keep a titlebar strip. */}
        {isElectron ? <WorkspacePageHeader electron /> : null}
        <div className="flex min-h-0 flex-1 overflow-y-auto scrollbar-gutter-both px-6 py-8">
          <div className="m-auto w-full max-w-md">
            <WelcomeStepCount step={1} />
            <h1 className="mt-2 text-3xl font-semibold tracking-tight text-foreground">
              {organization ? gt`Welcome to Cordon at ${{ organization }}` : gt`Welcome to Cordon`}
            </h1>
            <p className="mt-2.5 text-muted-foreground">
              <T>Use AI at work without giving away company secrets.</T>
            </p>
            <ul className="mt-8 grid gap-5">
              {points.map(({ icon: Icon, title, text }) => (
                <li key={title} className="flex gap-4">
                  <Icon aria-hidden className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
                  <div>
                    <p className="text-sm font-medium text-foreground">{title}</p>
                    <p className="mt-0.5 text-sm text-muted-foreground">{text}</p>
                  </div>
                </li>
              ))}
            </ul>
            {error === null ? null : (
              <p role="alert" className="mt-6 text-sm text-destructive-foreground">
                <T>
                  The check is not running, so nothing can be sent yet. Restart Cordon, or ask your
                  administrator.
                </T>
              </p>
            )}
            <Button size="lg" className="mt-8 w-full" autoFocus onClick={onContinue}>
              {gt({ context: "verb, goes to the next setup step" })`Continue`}
            </Button>
          </div>
        </div>
      </div>
    </SidebarInset>
  );
}

export function WelcomeStepCount({ step }: { readonly step: 1 | 2 }) {
  const gt = useGT();
  return <p className="text-xs text-muted-foreground">{gt`Step ${{ step }} of ${{ total: 2 }}`}</p>;
}

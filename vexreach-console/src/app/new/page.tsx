import { writesEnabled } from "@/lib/backend";
import { Card } from "@/components/ui";
import { NewAssessmentForm } from "./NewAssessmentForm";

export const dynamic = "force-dynamic";

export default function NewAssessmentPage() {
  return (
    <div className="mx-auto max-w-3xl">
      <Card title="New assessment">
        {writesEnabled() ? (
          <NewAssessmentForm />
        ) : (
          <div className="space-y-3 text-sm text-slate-400">
            <p>Starting assessments from the console is turned off. This console is read-only by default.</p>
            <p>
              To turn it on, set these on the <strong>console server</strong>. Do this only where the console itself is
              access-controlled (for example localhost), because anyone who can open it can then start scans:
            </p>
            <pre className="rounded-md border border-navy-800 bg-graphite p-3 font-mono text-xs text-slate-300">
{`VEXREACH_CONSOLE_ENABLE_WRITES=true
# only if the backend has VEXREACH_API_AUTH_ENABLED=true:
VEXREACH_CONSOLE_OPERATOR_TOKEN=<operator-role key>`}
            </pre>
            <p>
              You can always run one from the CLI instead: <code className="font-mono text-xs">vexreach scan &lt;path&gt;</code>.
            </p>
          </div>
        )}
      </Card>
    </div>
  );
}

import { type ReactNode, useState } from "react";
import { type ApiError, type Me, signIn } from "./api";

export function Notice({ kind, children }: { kind: "bad" | "info" | "good"; children: ReactNode }) {
  return <div className={`notice ${kind}`} role={kind === "bad" ? "alert" : "status"}>{children}</div>;
}

/** Sensitive changes need a code used in the last few minutes. */
export const needsStepUp = (me: Me) => Date.now() / 1000 - me.mfa_at > me.step_up_age - 60;

export function StepUp({ next }: { next: string }) {
  return (
    <Notice kind="info">
      <p>Confirm it is you before this change.</p>
      <button className="primary" onClick={() => signIn(next, true)}>Sign in again</button>
    </Notice>
  );
}

export function Problem({ error, next }: { error?: ApiError; next: string }) {
  if (!error) return null;
  return error.code === "step_up" ? <StepUp next={next} /> : <Notice kind="bad">{error.message}</Notice>;
}

export function Copy({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button onClick={() => void navigator.clipboard.writeText(text).then(() => setCopied(true))}>
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

export function InviteLink({ email, link }: { email: string; link: string }) {
  return (
    <Notice kind="good">
      <p>Send this link to <strong>{email}</strong> yourself. It works once, for 3 days, and is not shown again.</p>
      <div className="row">
        <input readOnly aria-label="Invitation link" value={link} onFocus={(e) => e.target.select()} />
        <Copy text={link} />
      </div>
    </Notice>
  );
}

import { type ReactNode, useEffect, useState } from "react";
import { api, ApiError, type Me, type Organization, setCsrf, signIn } from "./api";
import { Audit } from "./Audit";
import { Devices } from "./Devices";
import { Members } from "./Members";
import { Organizations } from "./Organizations";
import { Overview } from "./Overview";
import { Notice } from "./ui";

// The invitation token arrives after "#". Take it out of the address bar at once and
// keep it only for this tab, until sign-in is done.
const INVITE = "ucd-invite";
if (location.pathname === "/invite" && location.hash.length > 1) {
  sessionStorage.setItem(INVITE, location.hash.slice(1));
  history.replaceState(null, "", "/invite");
}

const SIGN_IN_PROBLEMS: Record<string, string> = {
  expired: "The sign-in took too long or was started in another window. Try again.",
  cancelled: "Sign-in was cancelled.",
  rejected: "This sign-in could not be verified. Sign in again with your password and code.",
  unavailable: "The sign-in service is not answering. Try again in a few minutes.",
  different_user: "You confirmed as a different person. Sign in as yourself.",
};

function usePath(): [string, (to: string) => void] {
  const [path, setPath] = useState(location.pathname);
  useEffect(() => {
    const update = () => setPath(location.pathname);
    addEventListener("popstate", update);
    return () => removeEventListener("popstate", update);
  }, []);
  return [path, (to) => { history.pushState(null, "", to); setPath(to); scrollTo(0, 0); }];
}

export function App() {
  const [me, setMe] = useState<Me | null>();
  const [problem, setProblem] = useState<string>();
  const [path, go] = usePath();

  const load = async () => {
    try {
      const data = await api<Me>("/me");
      setCsrf(data.csrf);
      setMe(data);
      setProblem(undefined);
    } catch (e) {
      if ((e as ApiError).status === 401) setMe(null);
      else setProblem((e as ApiError).message);
    }
  };
  useEffect(() => {
    void load();
    const signedOut = () => setMe(null);
    addEventListener("signed-out", signedOut);
    return () => removeEventListener("signed-out", signedOut);
  }, []);

  if (problem) return <Gate title="Not available right now"><p>{problem}</p>
    <button className="primary" onClick={() => void load()}>Try again</button></Gate>;
  if (me === undefined) return <Gate title="Loading…" />;
  const invited = path === "/invite" && sessionStorage.getItem(INVITE) !== null;
  if (me === null) return <SignIn invited={invited} />;
  if (invited) return <Invitation me={me} done={async () => { sessionStorage.removeItem(INVITE); await load(); go("/"); }} />;
  if (!me.organizations.length && !me.super_admin) return <NoAccess me={me} />;
  return <Shell me={me} path={path} go={go} />;
}

function Gate({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <main className="gate">
      <div className="gate-card">
        <img src="/icon.svg" alt="" width="40" height="40" />
        <p className="eyebrow">Unified Cyber Defense</p>
        <h1>{title}</h1>
        {children}
      </div>
    </main>
  );
}

function SignIn({ invited }: { invited: boolean }) {
  const reason = new URLSearchParams(location.search).get("signin") ?? "";
  return (
    <Gate title={invited ? "You have been invited" : "Sign in"}>
      {SIGN_IN_PROBLEMS[reason] && <Notice kind="bad">{SIGN_IN_PROBLEMS[reason]}</Notice>}
      <p>{invited
        ? "Sign in, or create your account with the email address the invitation was sent to."
        : "You need your password and a code from your authenticator app."}</p>
      <button className="primary" onClick={() => signIn(invited ? "/invite" : "/")}>Continue</button>
    </Gate>
  );
}

function Invitation({ me, done }: { me: Me; done: () => void }) {
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const accept = async () => {
    setBusy(true);
    try {
      await api("/invitations/accept", "POST", { token: sessionStorage.getItem(INVITE) });
      done();
    } catch (e) {
      setError(e as ApiError);
      setBusy(false);
    }
  };
  return (
    <Gate title="Accept your invitation">
      {error && <Notice kind="bad">{error.message}</Notice>}
      <p>You are signed in as <strong>{me.email}</strong>.</p>
      <div className="row">
        <button className="primary" disabled={busy} onClick={() => void accept()}>Accept</button>
        {error && <button onClick={done}>Continue without it</button>}
        <button onClick={() => void signOut()}>Use another account</button>
      </div>
    </Gate>
  );
}

function NoAccess({ me }: { me: Me }) {
  return (
    <Gate title="No access yet">
      <p>You are signed in as <strong>{me.email}</strong>, but you do not belong to an organization.
        Ask your administrator for an invitation link.</p>
      <button onClick={() => void signOut()}>Sign out</button>
    </Gate>
  );
}

async function signOut() {
  const { redirect } = await api<{ redirect: string }>("/auth/logout", "POST");
  location.assign(redirect);
}

function Shell({ me, path, go }: { me: Me; path: string; go: (to: string) => void }) {
  const [chosen, setChosen] = useState(() => localStorage.getItem("ucd-org"));
  const org = me.organizations.find((o) => o.id === chosen) ?? me.organizations[0];
  const can = (key: string) => org?.permissions.includes(key) ?? false;

  const pages: { path: string; name: string; show: boolean; view: (o: Organization) => ReactNode }[] = [
    { path: "/", name: "Overview", show: !!org, view: (o) => <Overview org={o} /> },
    { path: "/devices", name: "Devices", show: !!org, view: (o) => <Devices org={o} me={me} /> },
    { path: "/members", name: "Members", show: !!org, view: (o) => <Members org={o} me={me} /> },
    { path: "/audit", name: "Audit log", show: can("audit.view"), view: (o) => <Audit org={o} /> },
  ];
  const showPlatform = me.super_admin && (path === "/organizations" || !org);
  const page = pages.find((p) => p.show && p.path === path) ?? pages.find((p) => p.show);

  const link = (to: string, name: string, active: boolean) => (
    <a key={to} href={to} aria-current={active ? "page" : undefined}
      onClick={(e) => { if (!e.metaKey && !e.ctrlKey) { e.preventDefault(); go(to); } }}>{name}</a>
  );
  return (
    <div className="shell">
      <header>
        <div className="brand"><img src="/icon.svg" alt="" width="28" height="28" />Unified Cyber Defense</div>
        {org && (
          <label className="switcher">
            <span>Organization</span>
            <select value={org.id} onChange={(e) => { localStorage.setItem("ucd-org", e.target.value); setChosen(e.target.value); }}>
              {me.organizations.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
            </select>
          </label>
        )}
        <nav aria-label="Main">
          {pages.filter((p) => p.show).map((p) => link(p.path, p.name, !showPlatform && p === page))}
          {me.super_admin && link("/organizations", "Organizations", showPlatform)}
        </nav>
        <div className="account">
          <strong>{me.name}</strong>
          <span>{showPlatform || !org ? "Super Administrator" : org.role}</span>
          <button className="quiet" onClick={() => void signOut()}>Sign out</button>
        </div>
      </header>
      <main>
        {showPlatform ? <Organizations me={me} /> : org && page && <div key={org.id}>{page.view(org)}</div>}
      </main>
    </div>
  );
}

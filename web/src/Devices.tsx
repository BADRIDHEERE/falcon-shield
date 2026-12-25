import { type FormEvent, type ReactNode, useState } from "react";
import { api, type ApiError, type Me, type Organization, useResource, when } from "./api";
import { Copy, needsStepUp, Notice, Problem, StepUp } from "./ui";

const KINDS: Record<string, string> = { windows: "Windows", macos: "macOS", linux: "Linux" };
const IMPORTANCE = ["", "Very low", "Low", "Normal", "High", "Critical"];

type State = "pending" | "not_connected" | "waiting" | "connected" | "disconnected" | "unknown" | "retired";
type Device = {
  id: string; name: string; kind: string; environment: string; criticality: number; state: State;
  authorized_by: string | null; authorized_at: string | null; agent_version: string | null;
  system: { name?: string; version?: string; ip?: string } | null;
  enrolled_at: string | null; last_seen_at: string | null; code_expires_at: string | null; last_checked_at: string | null;
};
type Code = { expires_at: string; server: string; commands: { system: string; command: string }[] };

// [text, look]. The looks are shared with the source list on the overview.
const STATES: Record<State, [string, string]> = {
  pending: ["Needs authorization", "waiting"], not_connected: ["Not connected", ""],
  waiting: ["Waiting for the device", "waiting"], connected: ["Connected", "receiving"],
  disconnected: ["Stopped reporting", "silent"], unknown: ["Unknown: Wazuh is not answering", "silent"],
  retired: ["Retired", ""],
};

export function Devices({ org, me }: { org: Organization; me: Me }) {
  const manage = org.permissions.includes("assets.manage");
  const list = useResource<Device[]>(`/orgs/${org.id}/devices`, 5_000);
  const [code, setCode] = useState<{ device: string; before: string | null; code: Code }>();
  const current = list.data?.filter((d) => d.state !== "retired") ?? [];
  const retired = list.data?.filter((d) => d.state === "retired") ?? [];
  const connecting = current.find((d) => d.id === code?.device);
  return (
    <>
      <div className="title"><h1>Devices</h1><p className="muted">Computers and servers of {org.name}</p></div>
      {list.error && <Notice kind="bad">This list is not being updated. {list.error.message}</Notice>}
      {code && connecting && (connecting.enrolled_at === code.before
        ? <Connect name={connecting.name} code={code.code} close={() => setCode(undefined)} />
        : (
          <Notice kind="good">
            <p><strong>{connecting.name}</strong> has joined.</p>
            <button onClick={() => setCode(undefined)}>Close</button>
          </Notice>))}
      {list.data && <section>
        <h2>Registered devices</h2>
        {current.length === 0
          ? <p className="muted">No devices yet.{manage && " Register the first one below."}</p>
          : <Table>{current.map((d) => <Row key={d.id} d={d} org={org} me={me} manage={manage} reload={list.reload}
              connect={(c) => setCode({ device: d.id, before: d.enrolled_at, code: c })} />)}</Table>}
      </section>}
      {manage && <Register org={org} done={list.reload} />}
      {retired.length > 0 && <section>
        <h2>Retired</h2>
        <Table>{retired.map((d) => <Row key={d.id} d={d} org={org} me={me} manage={false} reload={list.reload} />)}</Table>
      </section>}
    </>
  );
}

function Table({ children }: { children: ReactNode }) {
  return (
    <div className="scroll"><table>
      <thead><tr><th>Device</th><th>Status</th><th>Last contact</th><th>Authorized</th><th><span className="sr">Actions</span></th></tr></thead>
      <tbody>{children}</tbody>
    </table></div>
  );
}

function Row({ d, org, me, manage, reload, connect }: {
  d: Device; org: Organization; me: Me; manage: boolean; reload: () => Promise<void>; connect?: (code: Code) => void;
}) {
  const [asking, setAsking] = useState<"authorize" | "retire">();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const url = `/orgs/${org.id}/devices/${d.id}`;
  const act = async (what: string, body?: object) => {
    setError(undefined);
    setBusy(true);
    try {
      const answer = await api<Code | undefined>(`${url}/${what}`, "POST", body);
      setAsking(undefined);
      await reload();
      if (what === "enrollment" && answer) { connect?.(answer); scrollTo(0, 0); }
    } catch (e) { setError(e as ApiError); }
    setBusy(false);
  };
  const [text, look] = STATES[d.state];
  const about = [d.system?.name ? `${d.system.name} ${d.system.version ?? ""}`.trim() : KINDS[d.kind],
    d.environment === "test" && "Test", d.criticality !== 3 && `${IMPORTANCE[d.criticality]} importance`];
  return (
    <>
      <tr className={d.state === "retired" ? "off" : ""}>
        <td>{d.name}<div className="muted">{about.filter(Boolean).join(", ")}</div></td>
        <td><span className={`state ${look}`}>{text}</span>
          {d.state === "waiting" && d.code_expires_at && <div className="muted">Code valid until {when(d.code_expires_at)}</div>}</td>
        <td>{d.last_seen_at ? when(d.last_seen_at) : "Never"}{d.system?.ip && <div className="muted">{d.system.ip}</div>}</td>
        <td>{d.authorized_at ? <>{d.authorized_by ?? "Former member"}<div className="muted">{when(d.authorized_at)}</div></> : "Not yet"}</td>
        <td className="end">{manage && <span className="row">
          {d.state === "pending"
            ? <button className="primary" onClick={() => setAsking("authorize")}>Authorize</button>
            : <button disabled={busy} className={d.state === "not_connected" ? "primary" : ""} onClick={() => void act("enrollment")}>
                {d.state === "not_connected" ? "Connect" : d.state === "waiting" ? "New code" : "Reconnect"}</button>}
          <button className="quiet" onClick={() => setAsking("retire")}>Retire</button>
        </span>}</td>
      </tr>
      {(asking || error) && <tr><td colSpan={5}>
        <Problem error={error} next="/devices" />
        {asking === "authorize" && <Notice kind="info">
          <p>Does {org.name} own <strong>{d.name}</strong>, or have written permission to monitor it? Your name is recorded with this answer.</p>
          <span className="row">
            <button className="primary" disabled={busy} onClick={() => void act("authorize", { may_monitor: true })}>Yes, authorize it</button>
            <button onClick={() => setAsking(undefined)}>Cancel</button></span>
        </Notice>}
        {asking === "retire" && !error && (needsStepUp(me) ? <StepUp next="/devices" /> : <Notice kind="bad">
          <p>UCD stops watching <strong>{d.name}</strong>, and this cannot be undone. Its history stays. The agent program must still be removed on the device itself.</p>
          <span className="row">
            <button className="danger" disabled={busy} onClick={() => void act("retire")}>Retire {d.name}</button>
            <button onClick={() => setAsking(undefined)}>Keep</button></span>
        </Notice>)}
      </td></tr>}
    </>
  );
}

function Connect({ name, code, close }: { name: string; code: Code; close: () => void }) {
  return (
    <Notice kind="info">
      <h2>Connect {name}</h2>
      <p>Run {code.commands.length > 1 ? "the command for your system" : "this command"} on that device. It installs the Wazuh
        agent and joins it to UCD. It works once, until {when(code.expires_at)}, and is not shown again.</p>
      {["localhost", "127.0.0.1"].includes(code.server) && <p><strong>Only the computer that runs UCD can join right now.</strong> To
        add others, start UCD with this server's address, for example <span className="mono">./start.sh 192.168.1.20</span>.</p>}
      {code.commands.map((c) => (
        <div key={c.system} className="command">
          <div className="row"><h3>{c.system}</h3><Copy text={c.command} /></div>
          <pre className="mono" tabIndex={0} aria-label={`Command for ${c.system}`}>{c.command}</pre>
        </div>
      ))}
      <p className="muted" role="status">Waiting for {name} to join…</p>
      <button onClick={close}>Close</button>
    </Notice>
  );
}

function Register({ org, done }: { org: Organization; done: () => Promise<void> }) {
  const [error, setError] = useState<ApiError>();
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget, v = new FormData(form);
    setError(undefined);
    try {
      await api(`/orgs/${org.id}/devices`, "POST", {
        name: v.get("name"), kind: v.get("kind"), criticality: Number(v.get("criticality")),
        environment: v.get("test") ? "test" : "production",
      });
      form.reset();
      await done();
    } catch (x) { setError(x as ApiError); }
  };
  return (
    <section>
      <h2>Register a device</h2>
      <Problem error={error} next="/devices" />
      <form className="form" onSubmit={(e) => void submit(e)}>
        <label>Name<input name="name" required maxLength={200} autoComplete="off" placeholder="Front desk PC" /></label>
        <label>System<select name="kind">{Object.entries(KINDS).map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></label>
        <label>Importance
          <select name="criticality" defaultValue="3">{IMPORTANCE.map((n, i) => i > 0 && <option key={i} value={i}>{n}</option>)}</select>
          <small>How bad it would be if this device were attacked</small></label>
        <label className="check"><input type="checkbox" name="test" />This is a test machine. Its alerts are kept apart from real ones.</label>
        <button className="primary">Register device</button>
      </form>
    </section>
  );
}

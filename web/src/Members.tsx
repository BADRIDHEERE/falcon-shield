import { type FormEvent, useState } from "react";
import { api, type ApiError, type Me, type Organization, useResource, when } from "./api";
import { InviteLink, needsStepUp, Notice, Problem, StepUp } from "./ui";

const ROLES: Record<string, [name: string, can: string]> = {
  security_admin: ["Security Administrator", "Everything in this organization, including members and approvals"],
  responder: ["Incident Responder", "Investigate, and approve high-impact actions"],
  analyst: ["Security Analyst", "Investigate and request actions, but not approve them"],
  auditor: ["Auditor", "Read everything, including the audit log, and create reports"],
  read_only: ["Read-Only User", "See the dashboard, devices, alerts and incidents"],
};
type Member = { id: string; name: string; email: string; role: string; status: string; expires_at: string | null; reason: string | null };
type Pending = { id: string; email: string; role: string; expires_at: string };

export function Members({ org, me }: { org: Organization; me: Me }) {
  const manage = org.permissions.includes("members.manage");
  const members = useResource<Member[]>(`/orgs/${org.id}/members`);
  return (
    <>
      <div className="title"><h1>Members</h1><p className="muted">People who can use UCD for {org.name}</p></div>
      {members.error && <Notice kind="bad">{members.error.message}</Notice>}
      {manage && <Invite org={org} me={me} />}
      <section>
        <h2>Current members</h2>
        <div className="scroll"><table>
          <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Access</th>{manage && <th><span className="sr">Actions</span></th>}</tr></thead>
          <tbody>
            {members.data?.map((m) => <Row key={m.id} m={m} org={org} me={me} manage={manage} reload={members.reload} />)}
          </tbody>
        </table></div>
      </section>
    </>
  );
}

function Row({ m, org, me, manage, reload }: { m: Member; org: Organization; me: Me; manage: boolean; reload: () => Promise<void> }) {
  const [error, setError] = useState<ApiError>();
  const [asking, setAsking] = useState(false);
  const active = m.status === "active";
  const change = async (body: object) => {
    setError(undefined);
    setAsking(false);
    try { await api(`/orgs/${org.id}/members/${m.id}`, "PATCH", body); } catch (e) { setError(e as ApiError); }
    await reload();
  };
  return (
    <>
      <tr className={active ? "" : "off"}>
        <td>{m.name}{m.id === me.user_id && <span className="muted"> (you)</span>}</td>
        <td>{m.email}</td>
        <td>{manage && active
          ? <select aria-label={`Role of ${m.name}`} value={m.role} onChange={(e) => void change({ role: e.target.value })}>
              {Object.entries(ROLES).map(([key, [name]]) => <option key={key} value={key}>{name}</option>)}
            </select>
          : ROLES[m.role]?.[0]}</td>
        <td>{!active ? "Removed" : m.expires_at ? `Until ${when(m.expires_at)}` : "Permanent"}
          {m.reason && <div className="muted">{m.reason}</div>}</td>
        {manage && <td className="end">{active && (asking
          ? <span className="row"><button className="danger" onClick={() => void change({ status: "revoked" })}>Remove {m.name}</button>
              <button onClick={() => setAsking(false)}>Keep</button></span>
          : <button className="quiet" onClick={() => setAsking(true)}>Remove</button>)}</td>}
      </tr>
      {error && <tr><td colSpan={5}><Problem error={error} next="/members" /></td></tr>}
    </>
  );
}

function Invite({ org, me }: { org: Organization; me: Me }) {
  const pending = useResource<Pending[]>(`/orgs/${org.id}/invitations`);
  const [role, setRole] = useState("analyst");
  const [temporary, setTemporary] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [made, setMade] = useState<{ email: string; link: string }>();

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget, values = new FormData(form);
    setError(undefined);
    setMade(undefined);
    try {
      setMade(await api(`/orgs/${org.id}/invitations`, "POST", {
        email: values.get("email"), role,
        ...(temporary ? { reason: values.get("reason"), access_until: new Date(`${values.get("until")}T23:59:59`).toISOString() } : {}),
      }));
      form.reset();
      setTemporary(false);
      await pending.reload();
    } catch (x) { setError(x as ApiError); }
  };
  const cancel = async (id: string) => {
    try { await api(`/orgs/${org.id}/invitations/${id}`, "DELETE"); } catch (x) { setError(x as ApiError); }
    await pending.reload();
  };

  return (
    <section>
      <h2>Invite someone</h2>
      {made && <InviteLink {...made} />}
      <Problem error={error} next="/members" />
      {needsStepUp(me) ? !error && !made && <StepUp next="/members" /> : (
        <form className="form" onSubmit={(e) => void submit(e)}>
          <label>Email<input name="email" type="email" required maxLength={254} autoComplete="off" /></label>
          <label>Role
            <select value={role} onChange={(e) => setRole(e.target.value)} aria-describedby="role-help">
              {Object.entries(ROLES).map(([key, [name]]) => <option key={key} value={key}>{name}</option>)}
            </select>
            <small id="role-help">{ROLES[role]?.[1]}</small>
          </label>
          <label className="check"><input type="checkbox" checked={temporary} onChange={(e) => setTemporary(e.target.checked)} />
            Temporary access, for example for support</label>
          {temporary && <>
            <label>Last day<input name="until" type="date" required /></label>
            <label>Reason<input name="reason" required minLength={3} maxLength={500} /></label>
          </>}
          <button className="primary">Create invitation</button>
        </form>
      )}
      {!!pending.data?.length && <>
        <h3>Waiting to be accepted</h3>
        <ul className="list">{pending.data.map((p) => (
          <li key={p.id}><span>{p.email}<span className="muted"> · {ROLES[p.role]?.[0]} · until {when(p.expires_at)}</span></span>
            <button className="quiet" onClick={() => void cancel(p.id)}>Cancel</button></li>
        ))}</ul>
      </>}
    </section>
  );
}

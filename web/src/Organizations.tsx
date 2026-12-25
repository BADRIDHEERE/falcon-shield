import { type FormEvent, useState } from "react";
import { api, type ApiError, type Me, useResource, when } from "./api";
import { InviteLink, needsStepUp, Problem, StepUp } from "./ui";

type Org = { id: string; name: string; slug: string; status: string; created_at: string; has_admin: boolean };
type Link = { email: string; link: string };

export function Organizations({ me }: { me: Me }) {
  const { data, error: loadError, reload } = useResource<Org[]>("/platform/organizations");
  const [error, setError] = useState<ApiError>();
  const [made, setMade] = useState<Link>();
  const run = async (work: () => Promise<void>) => {
    setError(undefined);
    setMade(undefined);
    try { await work(); } catch (e) { setError(e as ApiError); }
    await reload();
  };

  const create = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget, v = Object.fromEntries(new FormData(form));
    void run(async () => {
      setMade((await api<{ invitation: Link }>("/platform/organizations", "POST", v)).invitation);
      form.reset();
    });
  };
  const invite = (o: Org, e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const email = new FormData(e.currentTarget).get("email");
    void run(async () => setMade(await api(`/platform/organizations/${o.id}/admin-invitation`, "POST", { email })));
  };

  return (
    <>
      <div className="title"><div><h1>Organizations</h1>
        <p className="muted">You run the platform. You cannot see an organization's security data unless its administrator invites you.</p></div></div>
      <Problem error={error ?? loadError} next="/organizations" />
      {made && <InviteLink {...made} />}
      <section>
        <h2>Add an organization</h2>
        {needsStepUp(me) ? !error && !made && <StepUp next="/organizations" /> : (
          <form className="form" onSubmit={create}>
            <label>Name<input name="name" required maxLength={200} /></label>
            <label>Short name<input name="slug" required pattern="[a-z0-9][a-z0-9\-]{1,62}" />
              <small>Small letters, numbers and dashes</small></label>
            <label>Email of its first administrator<input name="admin_email" type="email" required maxLength={254} /></label>
            <button className="primary">Add organization</button>
          </form>
        )}
      </section>
      <section>
        <h2>All organizations</h2>
        {data?.length === 0 ? <p className="muted">None yet.</p> : <div className="scroll"><table>
          <thead><tr><th>Name</th><th>Created</th><th>Administrator</th><th>Status</th><th><span className="sr">Actions</span></th></tr></thead>
          <tbody>{data?.map((o) => (
            <tr key={o.id}>
              <td>{o.name}<div className="muted mono">{o.slug}</div></td>
              <td>{when(o.created_at)}</td>
              <td>{o.has_admin ? "Yes" : <form className="row" onSubmit={(e) => invite(o, e)}>
                <input name="email" type="email" required placeholder="Email" aria-label={`Administrator email for ${o.name}`} /><button>Invite</button></form>}</td>
              <td>{o.status === "active" ? "Active" : "Suspended"}</td>
              <td className="end"><button className="quiet" onClick={() => void run(() =>
                api(`/platform/organizations/${o.id}`, "PATCH", { status: o.status === "active" ? "suspended" : "active" }))}>
                {o.status === "active" ? "Suspend" : "Reactivate"}</button></td>
            </tr>
          ))}</tbody>
        </table></div>}
      </section>
    </>
  );
}

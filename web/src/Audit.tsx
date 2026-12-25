import { useEffect, useState } from "react";
import { api, type ApiError, type Organization, when } from "./api";
import { Notice } from "./ui";

type Entry = {
  seq: number; occurred_at: string; action: string; object_type: string; object_id: string | null;
  actor: string | null; actor_user_id: string | null; detail: Record<string, unknown>;
};
const OBJECTS: Record<string, string> = {
  memberships: "member", invitations: "invitation", organizations: "organization", assets: "device",
  response_actions: "response action", action_approvals: "approval", users: "sign-in", api_keys: "API key",
};
const describe = (e: Entry) => {
  if (e.action === "sign_in") return "Signed in";
  const what = OBJECTS[e.object_type] ?? e.object_type.replaceAll("_", " ");
  return `${e.action === "insert" ? "Added" : "Changed"} ${what}`;
};
const PAGE = 50;

export function Audit({ org }: { org: Organization }) {
  const [entries, setEntries] = useState<Entry[]>([]);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [check, setCheck] = useState<{ intact: boolean; broken_at: number | null }>();

  const load = async (before?: number) => {
    try {
      const page = await api<Entry[]>(`/orgs/${org.id}/audit?size=${PAGE}${before ? `&before=${before}` : ""}`);
      setEntries((old) => (before ? [...old, ...page] : page));
      setMore(page.length === PAGE);
    } catch (e) { setError(e as ApiError); }
  };
  useEffect(() => { void load(); }, [org.id]);
  const verify = async () => {
    try { setCheck(await api(`/orgs/${org.id}/audit/verify`)); } catch (e) { setError(e as ApiError); }
  };

  return (
    <>
      <div className="title">
        <div><h1>Audit log</h1><p className="muted">Written by the database. Nobody can edit it in UCD.</p></div>
        <button onClick={() => void verify()}>Check for tampering</button>
      </div>
      {error && <Notice kind="bad">{error.message}</Notice>}
      {check && (check.intact
        ? <Notice kind="good">The whole log is intact.</Notice>
        : <Notice kind="bad">The log was altered at entry {check.broken_at}. Treat this server as compromised.</Notice>)}
      <div className="scroll"><table>
        <thead><tr><th>#</th><th>Time</th><th>Who</th><th>What</th><th>Details</th></tr></thead>
        <tbody>{entries.map((e) => (
          <tr key={e.seq}>
            <td className="mono">{e.seq}</td><td>{when(e.occurred_at)}</td>
            <td>{e.actor ?? (e.actor_user_id ? "Platform administrator" : "System")}</td><td>{describe(e)}</td>
            <td className="mono">{Object.entries(e.detail).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : String(v)}`).join(" · ")}</td>
          </tr>
        ))}</tbody>
      </table></div>
      {more && <button onClick={() => void load(entries.at(-1)?.seq)}>Show older entries</button>}
    </>
  );
}

import type { ReactNode } from "react";
import { type Organization, useResource, when } from "./api";
import { Notice } from "./ui";

type State = "not_connected" | "waiting" | "receiving" | "silent";
type Dashboard = {
  generated_at: string;
  sources: { key: string; name: string; state: State; last_data_at: string | null }[];
  devices: { authorized: number; pending: number; connected: number | null; disconnected: number | null };
  alerts: { open: number; critical: number } | null;
  vulnerabilities: { open: number; known_exploited: number } | null;
  incidents: { open: number; closed: number };
  approvals_waiting: number;
  risk: { score: number; computed_at: string } | null;
  recent_alerts: { id: string; title: string; severity: string; status: string; risk_score: number; last_seen_at: string }[] | null;
  platform: { name: string; ok: boolean }[];
};

const STATES: Record<State, string> = {
  not_connected: "Not connected", waiting: "Waiting for events", receiving: "Receiving", silent: "Stopped reporting",
};

export function Overview({ org }: { org: Organization }) {
  const { data: d, error } = useResource<Dashboard>(`/orgs/${org.id}/dashboard`, 15_000);
  if (!d) return error ? <Notice kind="bad">{error.message}</Notice> : <p className="muted">Loading…</p>;

  const connected = d.sources.filter((s) => s.state !== "not_connected").length;
  const delivering = d.sources.some((s) => s.last_data_at);
  const silent = d.sources.filter((s) => s.state === "silent");
  return (
    <>
      <div className="title">
        <h1>Overview</h1>
        <p className="muted">Updated {when(d.generated_at)}</p>
      </div>
      {error && <Notice kind="bad">These numbers are not being updated. {error.message}</Notice>}
      {silent.length > 0 && <Notice kind="bad">Stopped reporting: {silent.map((s) => s.name).join(", ")}. New threats there would not be seen.</Notice>}
      {!delivering && (
        <Notice kind="info">
          <strong>Nothing is being monitored yet.</strong> {connected === 0 ? "No data source is connected to" : "Devices have joined, but no security events have arrived from"}
          {" "}{org.name}, so this page cannot tell you whether it is safe.
        </Notice>
      )}

      <section className="figures" aria-label="Key figures">
        <Figure name="Authorized devices" value={d.devices.authorized}
          note={d.devices.pending ? `${d.devices.pending} waiting for authorization` : "Allowed to be monitored"} />
        <Figure name="Connected now" value={d.devices.connected}
          note={d.devices.disconnected ? `${d.devices.disconnected} not reporting` : "Seen in the last 5 minutes"}
          bad={!!d.devices.disconnected} />
        <Figure name="Open alerts" value={d.alerts?.open}
          note={`${d.alerts?.critical ?? 0} critical`} bad={!!d.alerts?.critical} />
        <Figure name="Risk score" value={d.risk?.score} missing="Not calculated"
          note={d.risk ? `0 to 100, ${when(d.risk.computed_at)}` : ""} bad={(d.risk?.score ?? 0) >= 70} />
        <Figure name="Open vulnerabilities" value={d.vulnerabilities?.open}
          note={`${d.vulnerabilities?.known_exploited ?? 0} used in real attacks`} bad={!!d.vulnerabilities?.known_exploited} />
        <Figure name="Open incidents" value={d.incidents.open}
          note={d.approvals_waiting ? `${d.approvals_waiting} actions need approval` : `${d.incidents.closed} closed`}
          bad={d.approvals_waiting > 0} />
      </section>

      <div className="columns">
        <section>
          <h2>Data sources</h2>
          <ul className="list">
            {d.sources.map((s) => (
              <li key={s.key}>
                <span>{s.name}</span>
                <span className={`state ${s.state}`}>{STATES[s.state]}</span>
              </li>
            ))}
          </ul>
        </section>
        <section>
          <h2>Platform health</h2>
          <ul className="list">
            {d.platform.map((p) => (
              <li key={p.name}>
                <span>{p.name}</span>
                <span className={`state ${p.ok ? "receiving" : "silent"}`}>{p.ok ? "Working" : "Not answering"}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section>
        <h2>Recent alerts</h2>
        {d.recent_alerts === null ? <p className="muted">No source has delivered data yet.</p>
          : d.recent_alerts.length === 0 ? <p className="muted">No alerts from the connected sources.</p>
          : <div className="scroll"><table>
              <thead><tr><th>Alert</th><th>Severity</th><th>Risk</th><th>Status</th><th>Last seen</th></tr></thead>
              <tbody>{d.recent_alerts.map((a) => (
                <tr key={a.id}><td>{a.title}</td><td><span className={`severity ${a.severity}`}>{a.severity}</span></td>
                  <td>{a.risk_score}</td><td>{a.status}</td><td>{when(a.last_seen_at)}</td></tr>
              ))}</tbody>
            </table></div>}
      </section>
    </>
  );
}

/** Shows a number only if one exists. A missing number is never drawn as 0. */
function Figure({ name, value, note, bad, missing = "Not connected" }: {
  name: string; value?: number | null; note: ReactNode; bad?: boolean; missing?: string;
}) {
  const known = value !== null && value !== undefined;
  return (
    <div className={`figure${known ? "" : " unknown"}${known && bad ? " bad" : ""}`}>
      <h2>{name}</h2>
      <p className="value">{known ? value.toLocaleString() : missing}</p>
      {known && <p className="note">{note}</p>}
    </div>
  );
}

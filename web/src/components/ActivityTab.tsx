import { useMemo, useState } from 'react';
import type { AuditEntry, AuditResult } from '../types';
import { ResultBadge, formatWhen } from './Badges';

type ActionFilter = 'all' | 'lock' | 'unlock' | 'password' | 'role';

function actionGroup(action: string): ActionFilter {
  const a = action.toLowerCase();
  if (a.startsWith('reset password')) return 'password';
  if (a.startsWith('lock')) return 'lock';
  if (a.startsWith('unlock')) return 'unlock';
  if (a.startsWith('grant') || a.startsWith('revoke')) return 'role';
  return 'all';
}

export function ActivityTab({ entries }: { entries: AuditEntry[] }) {
  const [query, setQuery] = useState('');
  const [action, setAction] = useState<ActionFilter>('all');
  const [result, setResult] = useState<AuditResult | 'all'>('all');

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      if (action !== 'all' && actionGroup(e.action) !== action) return false;
      if (result !== 'all' && e.result !== result) return false;
      if (
        q &&
        !e.account.toLowerCase().includes(q) &&
        !e.target.toLowerCase().includes(q) &&
        !e.actor.toLowerCase().includes(q) &&
        !e.action.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [entries, query, action, result]);

  const counts = useMemo(() => {
    return {
      password: entries.filter((e) => actionGroup(e.action) === 'password').length,
      refused: entries.filter((e) => e.result === 'refused').length,
      failed: entries.filter((e) => e.result === 'failed').length,
    };
  }, [entries]);

  return (
    <>
      <h1 className="section-title">Activity log</h1>
      <p className="section-hint">
        Every action, including refusals and failures, recorded against the signed-in
        identity with verified before and after state. Write-once storage; nobody using
        the portal can edit or delete an entry. Passwords are never recorded.
      </p>

      <div className="panel">
        <div className="panel-head">
          <h2>
            {rows.length} of {entries.length} entries
          </h2>
          <div className="filters">
            <input
              className="input search"
              placeholder="Search account, target, person…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              className="select"
              value={action}
              onChange={(e) => setAction(e.target.value as ActionFilter)}
            >
              <option value="all">All actions</option>
              <option value="lock">Lock</option>
              <option value="unlock">Unlock</option>
              <option value="password">Password reset ({counts.password})</option>
              <option value="role">Role grant / revoke</option>
            </select>
            <select
              className="select"
              value={result}
              onChange={(e) => setResult(e.target.value as AuditResult | 'all')}
            >
              <option value="all">Any result</option>
              <option value="success">Success</option>
              <option value="refused">Refused ({counts.refused})</option>
              <option value="failed">Failed ({counts.failed})</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Who</th>
                <th>Action</th>
                <th>Account</th>
                <th>Target</th>
                <th>Before → after</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td className="account-owner" style={{ whiteSpace: 'nowrap' }}>
                    {formatWhen(e.at)}
                  </td>
                  <td className="mono">{e.actor}</td>
                  <td>{e.action}</td>
                  <td className="mono">{e.account}</td>
                  <td className="mono">{e.target}</td>
                  <td className="mono">
                    {e.before} → {e.after}
                  </td>
                  <td>
                    <ResultBadge result={e.result} />
                    {e.detail && (
                      <div className="account-owner" style={{ marginTop: 3 }}>
                        {e.detail}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    No entries match those filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <p className="footnote">
        Refusals are recorded as deliberately as successes. An attempt to act on a
        protected account, or to reset a password on a federated account that has none,
        is a signal worth keeping.
      </p>
    </>
  );
}

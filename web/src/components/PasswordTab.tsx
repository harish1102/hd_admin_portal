import { useMemo, useState } from 'react';
import { ENV_ORDER, targetById } from '../mockData';
import { MUST_CHANGE_SUPPORTED } from '../mockApi';
import {
  CHARACTER_CLASSES,
  MIN_LENGTH,
  REQUIRED_CLASSES,
  evaluatePassword,
  generatePassword,
} from '../passwordPolicy';
import type { Account } from '../types';
import { EnvBadge, PlatformBadge, StatusBadge } from './Badges';
import type { BulkItem } from './BulkDialog';

export interface ResetRequest {
  accounts: Account[];
  password: string;
  mustChange: boolean;
}

interface Props {
  accounts: Account[];
  running: boolean;
  results: BulkItem[] | null;
  revealedPassword: string | null;
  onSubmit: (request: ResetRequest) => void;
  onClear: () => void;
}

export function PasswordTab({
  accounts,
  running,
  results,
  revealedPassword,
  onSubmit,
  onClear,
}: Props) {
  const [query, setQuery] = useState('spatel');
  const [person, setPerson] = useState<string | null>('spatel');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [mode, setMode] = useState<'generate' | 'manual'>('generate');
  const [password, setPassword] = useState(() => generatePassword());
  const [reveal, setReveal] = useState(false);
  const [mustChange, setMustChange] = useState(true);
  const [identityConfirmed, setIdentityConfirmed] = useState(false);

  const people = useMemo(() => {
    const q = query.trim().toLowerCase();
    const names = [...new Set(accounts.map((a) => a.username))];
    return names
      .filter((n) => (q ? n.toLowerCase().includes(q) : true))
      .sort()
      .slice(0, 12);
  }, [accounts, query]);

  const personAccounts = useMemo(() => {
    if (!person) return [];
    return accounts
      .filter((a) => a.username === person)
      .sort((x, y) => {
        const tx = targetById.get(x.targetId)!;
        const ty = targetById.get(y.targetId)!;
        if (tx.platform !== ty.platform) return tx.platform.localeCompare(ty.platform);
        return ENV_ORDER.indexOf(tx.environment) - ENV_ORDER.indexOf(ty.environment);
      });
  }, [accounts, person]);

  const policy = evaluatePassword(password);
  const chosen = personAccounts.filter((a) => selected.has(a.id));

  // Does any selected target lack force-change-at-next-login support?
  const unsupported = chosen.filter((a) => {
    const platform = targetById.get(a.targetId)!.platform;
    return !MUST_CHANGE_SUPPORTED[platform];
  });

  const canSubmit =
    chosen.length > 0 && policy.valid && identityConfirmed && !running;

  function selectPerson(name: string) {
    setPerson(name);
    setSelected(new Set());
    onClear();
  }

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function selectAllActionable() {
    setSelected(
      new Set(
        personAccounts
          .filter((a) => !a.isProtected && !a.isFederated)
          .map((a) => a.id),
      ),
    );
  }

  function regenerate() {
    setPassword(generatePassword());
    setReveal(false);
    onClear();
  }

  return (
    <>
      <h1 className="section-title">Reset password</h1>
      <p className="section-hint">
        Sets a temporary password on selected database accounts. The portal never
        displays or stores an existing password, and the new password is shown once and
        is not written to the audit log.
      </p>

      <div className="reset-layout">
        {/* ------------------------------------------------ 1. who */}
        <div className="panel reset-panel">
          <div className="panel-head">
            <h2>1 · Choose the person</h2>
          </div>
          <div className="reset-body">
            <input
              className="input"
              style={{ width: '100%' }}
              placeholder="Search by username…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <ul className="person-list">
              {people.map((name) => (
                <li key={name}>
                  <button
                    className={`person-btn ${person === name ? 'active' : ''}`}
                    onClick={() => selectPerson(name)}
                  >
                    <span className="mono">{name}</span>
                    <span className="account-owner">
                      {accounts.filter((a) => a.username === name).length} accounts
                    </span>
                  </button>
                </li>
              ))}
              {people.length === 0 && (
                <li className="account-owner">No match.</li>
              )}
            </ul>

            <div className="callout callout-warn" style={{ marginTop: 14 }}>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={identityConfirmed}
                  onChange={(e) => setIdentityConfirmed(e.target.checked)}
                />
                <span>
                  I verified the caller's identity before resetting. Required — a reset
                  request is the standard social-engineering route into an account.
                </span>
              </label>
            </div>
          </div>
        </div>

        {/* ------------------------------------------------ 2. where */}
        <div className="panel reset-panel">
          <div className="panel-head">
            <h2>2 · Choose the targets</h2>
            {personAccounts.length > 0 && (
              <button className="btn btn-sm" onClick={selectAllActionable}>
                Select all eligible
              </button>
            )}
          </div>
          <div className="reset-body">
            {!person && <p className="account-owner">Select a person first.</p>}
            {person && (
              <table className="reset-table">
                <tbody>
                  {personAccounts.map((a) => {
                    const target = targetById.get(a.targetId)!;
                    const blocked = a.isProtected || a.isFederated;
                    return (
                      <tr key={a.id}>
                        <td style={{ width: 28 }}>
                          <input
                            type="checkbox"
                            checked={selected.has(a.id)}
                            disabled={blocked}
                            onChange={() => toggle(a.id)}
                          />
                        </td>
                        <td>
                          <PlatformBadge platform={target.platform} />{' '}
                          <EnvBadge environment={target.environment} />
                          {a.isFederated && (
                            <span
                              className="badge badge-federated"
                              title="IAM federated: authentication happens in AWS/Entra, so there is no database password to reset."
                            >
                              No password
                            </span>
                          )}
                          {a.isProtected && (
                            <span className="badge badge-protected">Protected</span>
                          )}
                        </td>
                        <td className="mono">{target.name}</td>
                        <td>
                          <StatusBadge status={a.status} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* ------------------------------------------------ 3. password */}
      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-head">
          <h2>3 · Set the temporary password</h2>
          <div className="filters">
            <label className="check-row">
              <input
                type="radio"
                checked={mode === 'generate'}
                onChange={() => {
                  setMode('generate');
                  regenerate();
                }}
              />
              <span>Generate (recommended)</span>
            </label>
            <label className="check-row">
              <input
                type="radio"
                checked={mode === 'manual'}
                onChange={() => {
                  setMode('manual');
                  setPassword('');
                  setReveal(true);
                }}
              />
              <span>Type manually</span>
            </label>
          </div>
        </div>

        <div className="reset-body reset-password-grid">
          <div>
            <span className="field-label">Temporary password</span>
            <div className="password-row">
              <input
                className="input mono"
                style={{ width: '100%' }}
                type={reveal ? 'text' : 'password'}
                value={password}
                readOnly={mode === 'generate'}
                placeholder={mode === 'manual' ? 'Type a password…' : ''}
                onChange={(e) => setPassword(e.target.value)}
              />
              <button className="btn btn-sm" onClick={() => setReveal((r) => !r)}>
                {reveal ? 'Hide' : 'Show'}
              </button>
              {mode === 'generate' && (
                <button className="btn btn-sm" onClick={regenerate}>
                  Regenerate
                </button>
              )}
            </div>

            <div className="strength">
              <div className="strength-bars">
                {[0, 1, 2, 3].map((i) => (
                  <span
                    key={i}
                    className={`strength-bar ${
                      policy.valid && i < policy.strength ? 'on' : ''
                    } ${!policy.valid ? 'bad' : ''}`}
                  />
                ))}
              </div>
              <span className={policy.valid ? 'strength-ok' : 'strength-bad'}>
                {policy.strengthLabel}
              </span>
            </div>

            {mode === 'generate' && (
              <p className="account-owner" style={{ marginTop: 10 }}>
                Generated with cryptographic randomness. Ambiguous characters (I, l, O,
                0, 1) are excluded because this gets typed or read aloud once.
              </p>
            )}

            <label className="check-row" style={{ marginTop: 14 }}>
              <input
                type="checkbox"
                checked={mustChange}
                onChange={(e) => setMustChange(e.target.checked)}
              />
              <span>Require the user to change it at next login</span>
            </label>

            {mustChange && unsupported.length > 0 && (
              <div className="callout callout-warn" style={{ marginTop: 10 }}>
                <strong>
                  {unsupported.length} selected target
                  {unsupported.length === 1 ? '' : 's'} cannot force this.
                </strong>{' '}
                Aurora PostgreSQL and Redshift have no force-change-at-next-login
                mechanism, so the temporary password stays valid there until the user
                changes it themselves.
              </div>
            )}
          </div>

          <div>
            <span className="field-label">Policy requirements</span>
            <ul className="policy-list">
              <li className={policy.lengthOk ? 'met' : 'unmet'}>
                <span className="policy-mark">{policy.lengthOk ? '✓' : '○'}</span>
                At least {MIN_LENGTH} characters
                <span className="account-owner"> ({password.length} entered)</span>
              </li>
              <li className={policy.classCountOk ? 'met' : 'unmet'}>
                <span className="policy-mark">{policy.classCountOk ? '✓' : '○'}</span>
                Characters from at least {REQUIRED_CLASSES} of the 4 classes below
                <span className="account-owner">
                  {' '}
                  ({policy.classesMet.length} met)
                </span>
              </li>
            </ul>

            <table className="policy-table">
              <thead>
                <tr>
                  <th />
                  <th>Class</th>
                  <th>Examples</th>
                </tr>
              </thead>
              <tbody>
                {CHARACTER_CLASSES.map((c, i) => {
                  const met = policy.classesMet.includes(c.id);
                  return (
                    <tr key={c.id} className={met ? 'met' : undefined}>
                      <td className="policy-mark">{met ? '✓' : '○'}</td>
                      <td>
                        {String.fromCharCode(97 + i)}. {c.label}
                      </td>
                      <td className="mono">{c.examples}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            <p className="account-owner" style={{ marginTop: 10 }}>
              These are minimum strength requirements. Individual systems may enforce
              something stricter and can still reject a password that passes here.
            </p>
          </div>
        </div>

        <div className="modal-foot" style={{ justifyContent: 'space-between' }}>
          <span className="account-owner">
            {chosen.length === 0
              ? 'No targets selected.'
              : `${chosen.length} target${chosen.length === 1 ? '' : 's'} selected.`}
            {!identityConfirmed && ' Caller identity not yet confirmed.'}
          </span>
          <button
            className="btn btn-primary"
            disabled={!canSubmit}
            onClick={() => onSubmit({ accounts: chosen, password, mustChange })}
          >
            {running
              ? 'Resetting…'
              : `Reset password on ${chosen.length || ''} target${chosen.length === 1 ? '' : 's'}`}
          </button>
        </div>
      </div>

      {/* ------------------------------------------------ 4. results */}
      {results && (
        <div className="panel" style={{ marginTop: 16 }}>
          <div className="panel-head">
            <h2>4 · Result</h2>
            <button className="btn btn-sm" onClick={onClear}>
              Dismiss
            </button>
          </div>
          <div className="reset-body">
            {revealedPassword && (
              <div className="callout callout-info">
                <strong>Give this to the user now — it is shown once.</strong>
                <div className="reveal-password mono">{revealedPassword}</div>
                <div style={{ marginTop: 6 }}>
                  Not recorded in the audit log and not retrievable afterwards. Deliver
                  it over a channel you have already used to verify the caller, never by
                  email alone.
                </div>
              </div>
            )}

            <table className="bulk-table">
              <tbody>
                {results.map((item) => {
                  const target = targetById.get(item.targetId)!;
                  return (
                    <tr key={item.accountId}>
                      <td className={`bulk-icon ${item.status}`}>
                        {item.status === 'running' ? (
                          <span className="spinner" />
                        ) : item.status === 'success' ? (
                          '✓'
                        ) : item.status === 'refused' ? (
                          '!'
                        ) : item.status === 'failed' ? (
                          '×'
                        ) : (
                          '·'
                        )}
                      </td>
                      <td>
                        <PlatformBadge platform={target.platform} />{' '}
                        <EnvBadge environment={target.environment} />
                      </td>
                      <td className="mono">{target.name}</td>
                      <td>
                        {item.status === 'success' && (
                          <span className="mono">{item.after}</span>
                        )}
                        {(item.status === 'refused' || item.status === 'failed') && (
                          <span className="bulk-msg">{item.message}</span>
                        )}
                        {item.status === 'pending' && (
                          <span className="account-owner">queued</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <p className="footnote">
        The portal cannot read an existing password on any platform — only set a new one.
        Password resets are recorded in the audit log as an event, never with the
        password itself.
      </p>
    </>
  );
}

import { targetById } from '../mockData';
import { EnvBadge, PlatformBadge } from './Badges';

export type BulkItemStatus =
  | 'pending'
  | 'running'
  | 'success'
  | 'refused'
  | 'failed';

export interface BulkItem {
  accountId: string;
  username: string;
  targetId: string;
  status: BulkItemStatus;
  message?: string;
  before?: string;
  after?: string;
}

export interface BulkState {
  lock: boolean;
  phase: 'confirm' | 'running' | 'done';
  items: BulkItem[];
}

interface Props {
  state: BulkState;
  onConfirm: () => void;
  onClose: () => void;
}

const ICONS: Record<BulkItemStatus, string> = {
  pending: '·',
  running: '',
  success: '✓',
  refused: '!',
  failed: '×',
};

export function BulkDialog({ state, onConfirm, onClose }: Props) {
  const verb = state.lock ? 'Lock' : 'Unlock';
  const people = [...new Set(state.items.map((i) => i.username))];
  const prodCount = state.items.filter(
    (i) => targetById.get(i.targetId)?.environment === 'prod',
  ).length;

  const succeeded = state.items.filter((i) => i.status === 'success').length;
  const refused = state.items.filter((i) => i.status === 'refused').length;
  const failed = state.items.filter((i) => i.status === 'failed').length;

  return (
    <div
      className="modal-backdrop"
      onClick={state.phase === 'running' ? undefined : onClose}
    >
      <div
        className="modal modal-wide"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <h3>
            {verb} {state.items.length} account
            {state.items.length === 1 ? '' : 's'}
            {people.length === 1 && (
              <>
                {' '}
                for <span className="mono">{people[0]}</span>
              </>
            )}
          </h3>
        </div>

        <div className="modal-body">
          {state.phase === 'confirm' && (
            <>
              {prodCount > 0 && (
                <div className="callout callout-warn">
                  <strong>
                    {prodCount} of these {state.items.length} are production accounts.
                  </strong>{' '}
                  The account owner and the owning DBA are notified for each one.
                </div>
              )}
              <div className="callout callout-info">
                Each target is actioned separately and verified independently. If one
                target fails, the others still complete — you will see a result per
                target rather than a single success or failure.
              </div>
            </>
          )}

          {state.phase === 'done' && (
            <div
              className={`callout ${
                failed + refused === 0 ? 'callout-ok' : 'callout-warn'
              }`}
            >
              <strong>
                {succeeded} succeeded
                {refused > 0 && `, ${refused} refused`}
                {failed > 0 && `, ${failed} failed`}.
              </strong>{' '}
              {failed > 0
                ? 'Failed targets were not changed. Retry them individually or raise with the DBA team.'
                : 'All reported states were read back from the database to confirm.'}
            </div>
          )}

          <table className="bulk-table">
            <tbody>
              {state.items.map((item) => {
                const target = targetById.get(item.targetId)!;
                return (
                  <tr key={item.accountId}>
                    <td className={`bulk-icon ${item.status}`}>
                      {item.status === 'running' ? (
                        <span className="spinner" />
                      ) : (
                        ICONS[item.status]
                      )}
                    </td>
                    <td>
                      <PlatformBadge platform={target.platform} />{' '}
                      <EnvBadge environment={target.environment} />
                    </td>
                    <td className="mono">{target.name}</td>
                    <td>
                      {item.status === 'success' && item.before && item.after && (
                        <span className="mono">
                          {item.before} → {item.after}
                        </span>
                      )}
                      {(item.status === 'refused' || item.status === 'failed') && (
                        <span className="bulk-msg">{item.message}</span>
                      )}
                      {item.status === 'pending' && (
                        <span className="account-owner">queued</span>
                      )}
                      {item.status === 'running' && (
                        <span className="account-owner">applying…</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="modal-foot">
          {state.phase === 'confirm' ? (
            <>
              <button className="btn" onClick={onClose}>
                Cancel
              </button>
              <button
                className={`btn ${state.lock ? 'btn-danger' : 'btn-primary'}`}
                onClick={onConfirm}
              >
                {verb} {state.items.length} account
                {state.items.length === 1 ? '' : 's'}
              </button>
            </>
          ) : (
            <button
              className="btn btn-primary"
              onClick={onClose}
              disabled={state.phase === 'running'}
            >
              Close
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

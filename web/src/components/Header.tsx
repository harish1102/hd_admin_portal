import type { CurrentUser } from '../types';

function initials(name: string): string {
  return name
    .split(' ')
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();
}

export function Header({ user }: { user: CurrentUser }) {
  return (
    <>
      <div className="demo-banner">
        <strong>Prototype — dummy data.</strong> No database is connected and no action
        here changes anything. Built to review layout and workflow before development
        starts.
      </div>

      <header className="header">
        <div className="header-left">
          <span className="header-title">Database Account Administration</span>
          <span className="header-sub">Helpdesk self-service</span>
        </div>

        <div className="header-right">
          <div className="user-chip">
            <div className="avatar">{initials(user.name)}</div>
            <div>
              <div className="user-name">{user.name}</div>
              <div className="user-role">
                {user.roleLabel} · {user.groups[0]}
              </div>
            </div>
          </div>
        </div>
      </header>
    </>
  );
}

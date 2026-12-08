import { useMemo, useState } from 'react';
import {
  ENV_ORDER,
  PLATFORM_LABELS,
  catalogueRoles,
  targets,
} from '../mockData';
import type { CatalogueRole, Environment, Platform, Target } from '../types';
import { EnvBadge, PlatformBadge } from './Badges';

interface RoleOnTarget {
  role: CatalogueRole;
  grantStatement: string;
}

interface EnvBlock {
  environment: Environment;
  target: Target;
  roles: RoleOnTarget[];
}

interface PlatformBlock {
  platform: Platform;
  environments: EnvBlock[];
  distinctRoles: string[];
}

function buildIndex(): PlatformBlock[] {
  const platforms = Object.keys(PLATFORM_LABELS) as Platform[];

  return platforms.map((platform) => {
    const environments = ENV_ORDER.map<EnvBlock | null>((environment) => {
      const target = targets.find(
        (t) => t.platform === platform && t.environment === environment,
      );
      if (!target) return null;

      const roles: RoleOnTarget[] = [];
      for (const role of catalogueRoles) {
        const mapping = role.mappings.find((m) => m.targetId === target.id);
        if (mapping) {
          roles.push({ role, grantStatement: mapping.grantStatement });
        }
      }
      return { environment, target, roles };
    }).filter((b): b is EnvBlock => b !== null);

    const distinctRoles = [
      ...new Set(
        environments.flatMap((e) => e.roles.map((r) => r.role.name)),
      ),
    ];

    return { platform, environments, distinctRoles };
  });
}

export function CatalogueTab() {
  const index = useMemo(buildIndex, []);
  const [collapsed, setCollapsed] = useState<Set<Platform>>(new Set());

  function toggle(platform: Platform) {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(platform)) next.delete(platform);
      else next.add(platform);
      return next;
    });
  }

  return (
    <>
      <h1 className="section-title">Role catalogue</h1>
      <p className="section-hint">
        Organised by database platform, then environment. Each environment lists every
        predefined role the helpdesk can grant on that target, and the exact statement
        used to grant it. Read-only here by design — authored by the DBA team, stored in
        Git, changed only by reviewed pull request.
      </p>

      <div className="catalogue-grid">
        {index.map((block) => {
          const isCollapsed = collapsed.has(block.platform);
          return (
            <div className="cat-card" key={block.platform}>
              <div
                className="cat-card-head cat-card-toggle"
                onClick={() => toggle(block.platform)}
              >
                <span className="cat-platform-title">
                  <span className={`chevron ${isCollapsed ? '' : 'open'}`}>›</span>
                  <PlatformBadge platform={block.platform} />
                  <span className="cat-engine">
                    {block.environments[0]?.target.engineLabel}
                  </span>
                </span>
                <span>
                  <span className="badge badge-role">
                    {block.environments.length} environments
                  </span>
                  <span className="badge badge-role">
                    {block.distinctRoles.length} roles
                  </span>
                </span>
              </div>

              {!isCollapsed &&
                block.environments.map((envBlock) => (
                  <div className="env-block" key={envBlock.environment}>
                    <div className="env-block-head">
                      <EnvBadge environment={envBlock.environment} />
                      <span className="mono">{envBlock.target.name}</span>
                      <span className="account-owner">
                        {envBlock.roles.length} role
                        {envBlock.roles.length === 1 ? '' : 's'} available
                      </span>
                    </div>

                    {envBlock.roles.length === 0 ? (
                      <p className="env-empty">
                        No predefined roles published for this target. Requests go to the
                        DBA team.
                      </p>
                    ) : (
                      <table className="role-table">
                        <thead>
                          <tr>
                            <th>Role</th>
                            <th>Grant statement</th>
                            <th>Expiry</th>
                          </tr>
                        </thead>
                        <tbody>
                          {envBlock.roles.map(({ role, grantStatement }) => (
                            <tr key={role.id}>
                              <td>
                                <div className="cat-name">{role.name}</div>
                                <div className="account-owner">{role.description}</div>
                              </td>
                              <td className="mono">{grantStatement}</td>
                              <td>
                                <span className="badge badge-unlocked">Read-only</span>
                                {role.ttlHours && (
                                  <div className="account-owner" style={{ marginTop: 3 }}>
                                    {Math.round(role.ttlHours / 24)} days
                                  </div>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                ))}
            </div>
          );
        })}
      </div>

      <p className="footnote">
        The catalogue is the only control over what the helpdesk can grant, so it cannot
        be edited from this portal. A build-time check rejects any entry referencing a
        privileged role such as <span className="mono">db_owner</span>,{' '}
        <span className="mono">SYSDBA</span> or{' '}
        <span className="mono">rds_superuser</span>, and rejects any production entry that
        is not read-only.
      </p>
    </>
  );
}

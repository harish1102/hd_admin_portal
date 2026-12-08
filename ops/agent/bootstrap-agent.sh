#!/usr/bin/env bash
# Azure Pipelines self-hosted agent — RHEL 9 on EC2, private subnet.
#
# Run once as root on a fresh instance. Idempotent: safe to re-run.
# This host is the single point of failure for every deployment, so it must be
# rebuildable from this script alone. If you change the host, change this file.
#
#   sudo AZP_URL=https://dev.azure.com/<org> \
#        AZP_POOL=<pool-name> \
#        AZP_TOKEN=<pat> \
#        ./bootstrap-agent.sh
#
# The PAT needs 'Agent Pools (read, manage)' only, and is used once at registration.
# The agent then holds its own credential; the PAT can be revoked afterwards.
#
# AWS credentials come from the EC2 instance profile. Nothing is stored on disk.

set -euo pipefail

: "${AZP_URL:?AZP_URL is required}"
: "${AZP_POOL:?AZP_POOL is required}"
: "${AZP_TOKEN:?AZP_TOKEN is required}"

AGENT_USER="azagent"
AGENT_HOME="/opt/azagent"
NODE_VERSION="22.20.0"     # keep in sync with web/.nvmrc
PYTHON_PKG="python3.12"

log() { echo "[bootstrap] $*"; }

# ---------------------------------------------------------------------------
# 1. Base packages
#    libicu is the .NET dependency the agent needs. Missing it is the most
#    common cause of 'agent will not start' on a minimal RHEL image.
# ---------------------------------------------------------------------------
log "installing base packages"
dnf install -y \
  git tar unzip jq libicu ca-certificates \
  "${PYTHON_PKG}" "${PYTHON_PKG}-devel" \
  gcc make                              # some Python wheels build from source

# ---------------------------------------------------------------------------
# 2. Service account — the agent executes whatever is in pipeline YAML,
#    so treat it as a code-execution service and never run it as root.
# ---------------------------------------------------------------------------
if ! id "${AGENT_USER}" &>/dev/null; then
  log "creating ${AGENT_USER}"
  useradd --system --create-home --shell /sbin/nologin "${AGENT_USER}"
fi
install -d -o "${AGENT_USER}" -g "${AGENT_USER}" "${AGENT_HOME}"

# ---------------------------------------------------------------------------
# 3. uv — Python dependency management and Lambda packaging.
#    Lambda needs Linux wheels; this host IS Linux x86_64, so 'uv pip install
#    --target' produces exactly what Lambda expects, with no cross-platform
#    wheel workarounds.
# ---------------------------------------------------------------------------
if [[ ! -x /usr/local/bin/uv ]]; then
  log "installing uv"
  curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR=/usr/local/bin sh
fi

# ---------------------------------------------------------------------------
# 4. Node — ONLY for the CDK CLI (a Node program even with a Python CDK app)
#    and the React production build. No application code runs on it.
# ---------------------------------------------------------------------------
if [[ ! -x /usr/local/node/bin/node ]]; then
  log "installing node ${NODE_VERSION}"
  tmp=$(mktemp -d)
  curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    -o "${tmp}/node.tar.xz"
  mkdir -p /usr/local/node
  tar -xJf "${tmp}/node.tar.xz" -C /usr/local/node --strip-components=1
  rm -rf "${tmp}"
fi
cat >/etc/profile.d/node.sh <<'EOF'
export PATH="/usr/local/node/bin:${PATH}"
EOF
chmod 0644 /etc/profile.d/node.sh

# ---------------------------------------------------------------------------
# 5. Azure Pipelines agent
#    Download the current version from the pool's 'New agent' dialog and pin it
#    here. The agent auto-updates itself afterwards unless disabled in the pool.
# ---------------------------------------------------------------------------
if [[ ! -f "${AGENT_HOME}/config.sh" ]]; then
  log "downloading pipelines agent"
  AGENT_VERSION="${AGENT_VERSION:-4.248.0}"
  curl -fsSL \
    "https://vstsagentpackage.azureedge.net/agent/${AGENT_VERSION}/vsts-agent-linux-x64-${AGENT_VERSION}.tar.gz" \
    -o /tmp/agent.tar.gz
  tar -xzf /tmp/agent.tar.gz -C "${AGENT_HOME}"
  rm -f /tmp/agent.tar.gz
  chown -R "${AGENT_USER}:${AGENT_USER}" "${AGENT_HOME}"
fi

if [[ ! -f "${AGENT_HOME}/.agent" ]]; then
  log "registering agent with pool ${AZP_POOL}"
  sudo -u "${AGENT_USER}" env "AGENT_ALLOW_RUNASROOT=0" \
    "${AGENT_HOME}/config.sh" \
      --unattended \
      --acceptTeeEula \
      --url "${AZP_URL}" \
      --auth pat \
      --token "${AZP_TOKEN}" \
      --pool "${AZP_POOL}" \
      --agent "$(hostname -s)" \
      --work "${AGENT_HOME}/_work" \
      --replace
fi

# ---------------------------------------------------------------------------
# 6. systemd service
# ---------------------------------------------------------------------------
log "installing systemd service"
(cd "${AGENT_HOME}" && ./svc.sh install "${AGENT_USER}" && ./svc.sh start)

# ---------------------------------------------------------------------------
# 7. Verify
# ---------------------------------------------------------------------------
log "verifying toolchain"
git --version
"${PYTHON_PKG}" --version
/usr/local/bin/uv --version
/usr/local/node/bin/node --version
/usr/local/node/bin/npm --version

log "verifying AWS credentials from the instance profile"
# No AWS CLI installed by design; boto3 via uv proves the credential chain works.
sudo -u "${AGENT_USER}" /usr/local/bin/uv run --with boto3 python - <<'PY'
import boto3
ident = boto3.client("sts").get_caller_identity()
print(f"  account={ident['Account']}")
print(f"  arn={ident['Arn']}")
PY

log "done. confirm the agent shows Online in Azure DevOps -> Agent pools."
echo
echo "NEXT:"
echo "  - revoke the PAT used for registration"
echo "  - confirm NAT egress and security group rules to the dev DB ports"
echo "  - confirm there are NO inbound security group rules on this host"

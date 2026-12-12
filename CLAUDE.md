# CLAUDE.md

All engineering rules for this repository live in AGENTS.md and apply to Claude Code unchanged:

@AGENTS.md

Claude-specific notes:
- On Windows, Windows PowerShell 5.1 strips embedded double quotes from native-command arguments; keep `kubectl exec ... sh -c` snippets free of `"`.
- The `kind-private-relay` node's containerd can wedge after Docker Desktop restarts ("container runtime is down"). Least-disruptive fix: `docker exec private-relay-control-plane systemctl restart containerd` (verify context first). Never recreate the cluster without approval.

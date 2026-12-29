*This is the description from before December 29, 2026. The project is at rest and nothing here is on sale.*

# ManifestLantern

> ManifestLantern was called KubeGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Settings, command ids and ignore comments still use the word `kubeguard`, so you do not need to change anything. ManifestLantern is our own tool. It is not made or endorsed by the Linux Foundation.

> **Interactive Browser Playground (zero egress):** https://loaitayem.github.io/kubeguard-k8s-audit/
> **Free launch edition (v1.0.0):** Every free-tier Kubernetes & RBAC check (KG-000 through KG-015) runs 100% offline. Pro license checkout is opening soon — see this repository for release updates.


ManifestLantern audits Kubernetes YAML for security, reliability, RBAC and exposure risks. The free audit runs locally in VS Code with no npm dependencies, cluster access or telemetry.

1. Open a Kubernetes YAML manifest. ManifestLantern adds findings to **Problems** as you edit.
2. Run **ManifestLantern: Audit Active Manifest** to see the 0–100 posture score, grade and finding count. Errors reduce the maximum score to 59. Critical, high, medium and low findings subtract 20, 10, 5 and 2 points respectively.
3. Set `kubeguard.ignoreRules` or add a directive when you have reviewed an exception. For example, place the following immediately above the line reported in Problems.

       # kubeguard-disable-next-line KG-007

   Use `# kubeguard-disable-file KG-014` for a file-wide exception. Invalid YAML and resource structure diagnostics always remain visible.

## Pro

**Preview Hardening Diff** opens an insertion-only unified diff of candidate security context and service account changes. It leaves existing settings intact, excludes source lines and withholds changes when the audit finds syntax or structure errors. Review application compatibility before applying suggestions. **Export Audit Report** opens SARIF 2.1.0, CSV or Markdown in an editor you can save. Reports include static remediation and source line numbers. The SARIF and diff use the generic filename `manifest.yaml`.

Pro uses a Polar license bound to the ManifestLantern benefit and organization. Only license validation sends a license key to Polar. Access can continue offline for up to 30 days following a successful validation and ends earlier if the license expires. This build contains placeholders for the Polar organization, benefit and checkout, so Free works and Pro stays locked until a configured build is available.

## Coverage

Audit standalone Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, ReplicaSets, Roles, ClusterRoles, ClusterRoleBindings, Ingresses, Services and Kubernetes Lists. Checks cover privilege, root execution, escalation, host namespaces and volumes, Linux capabilities, root filesystem access, seccomp, images, resources, probes, RBAC, literal environment credentials, token automount and TLS or sensitive NodePort exposure.

The parser covers plain Kubernetes YAML manifests with multi-document streams, mappings, sequences, flow collections, quoted values and folded or literal block scalars. Render Helm or other templating syntax before auditing. Anchors, aliases, explicit tags and some less common YAML syntax produce a parser diagnostic. The audit checks manifest patterns and selected structural fields, with separate Kubernetes schema and admission validation needed for cluster policy enforcement.

Free to use, not to resell: see `LICENSE`. Development and testing were AI-assisted.

## Scan a whole repository

This check is one of the six engines in GuardSuite: EnvGuard, SpecGuard, ActionGuard, DockerGuard, SQLGuard and KubeGuard, run together offline over a repository with CI gates and HTML, SARIF, CSV and JSON reports. Try the free in-browser playground at https://loaitayem.github.io/guardsuite-cli/

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).

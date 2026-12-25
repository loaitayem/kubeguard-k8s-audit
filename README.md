# ManifestLantern browser playground

> ManifestLantern was called KubeGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Settings, command ids and ignore comments still use the word `kubeguard`, so you do not need to change anything. ManifestLantern is our own tool. It is not made or endorsed by the Linux Foundation.

Audit Kubernetes YAML and RBAC in one tab. Load one of four multi-document samples, paste a manifest, or read a local YAML file. Filter the posture findings, preview an additions-only hardening diff, and download SARIF 2.1.0, CSV or Markdown.

The page loads local assets from its host. The audit and downloads run in browser memory. The CSP blocks connection APIs, including the empty same-origin fetch triggered by **Verify Zero Network Egress**. Findings, previews and reports omit manifest values, including the synthetic credential in the insecure sample.

The 16-rule audit follows the VS Code extension's supported YAML subset. ManifestLantern's score covers these rules and honors the extension's suppression directives. Review suggestions for workload compatibility before applying them. The hardened sample illustrates CIS-aligned settings. A full CIS benchmark requires cluster verification.

The extension's Free tier includes the audit rules. Pro ($19 one-time) adds score, hardening preview and exports. Pro checkout is opening soon. Built with AI assistance. Free to use, not to resell: see `LICENSE`.

## Local verification

Use Node 22 or later and an installed Google Chrome. On systems with a custom Chrome installation, set `CHROME_PATH` to its executable.

```sh
node scripts/bundle-engine.mjs --check
node --test test/*.test.mjs
node scripts/verify-chrome.mjs
node scripts/hygiene.mjs
```

To regenerate the ESM after an extension change, run `node scripts/bundle-engine.mjs` with the sibling `vscode-kubeguard` tree available. The generator reads that tree and replaces the Node SARIF hash with the browser SHA-256 implementation.

## GitHub Pages

Use a static publishing root containing `index.html`, `.nojekyll`, `favicon.svg`, `css/`, `js/`, and `LICENSE`. The repository project path is `/kubeguard-k8s-audit/`. All browser assets resolve relative to the document. The local Chrome verifier serves the same files at both mounts.

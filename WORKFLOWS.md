# redactor — Workflows

The job of a developer or an agent with redactor: know that files hold no secrets or personal data before they leave the machine.

---

## `WF-RDC-01` — Scan files before sharing them

- **Kind:** `dev`
- **Traces to:** `SRQ-RDC-003`
- **Actor & surfaces:** Developer or agent · `redactor` CLI, files to share
- **Trigger:** Files, a folder or a package are about to leave the machine
- **Interaction budget:** `2` commands per round
- **Success criterion:** `redactor scan` exits `0`
- **Proof:** `test/scan.test.ts` (`WF-RDC-01`), `test/refusal-messages.test.ts` (`WF-RDC-01`). No test covers Step 2.

| Step | Surface | Action | State & Output | Next |
|---|---|---|---|---|
| 1 | CLI | Run `redactor scan <path>`, or `redactor scan --tarball <file.tgz>` | Exit `1` names rule, file and line of each finding, never the value | Step 2 |
| 2 | Files | Clean each named line; remove a file that is forbidden by its name (line `0`) | No finding is left | Step 3 |
| 3 | CLI | Pack a tarball again, then repeat the scan | Exit `0` | Done |

- **Recovery & edge branches:**
  - **Exit `0` at Step 1:** nothing was found, clean end.
  - **Exit `2`:** the scan did not finish, so nothing is proven clean → fix what the refusal names, then rejoin Step 1.
  - **Skipped content:** `.git`, `node_modules` and binary files of a folder are not scanned → check them by hand before you share them.
  - **A real secret was shared before:** cleaning the file is not enough → tell the developer, who replaces the secret, then rejoin Step 2.

# Leak guard

These hooks block commits and pushes that contain personal or machine-specific data.

`pre-commit` scans the staged diff. `pre-push` scans every commit the push sends, including its message, so it still catches a commit made with `git commit --no-verify`.

The guard prints only each finding's rule and location. A `credential` finding names only the staged changes or the pushed ref. To find the file and line, rerun the scan with `--verbose`: `gitleaks git --pre-commit --staged --redact --verbose` before a commit, or `gitleaks git --redact --verbose "--log-opts=<branch> --not --remotes=<remote>"` before a push.

| Rule | Blocks |
| --- | --- |
| `profile-path` | User profile paths on Windows, macOS, and Linux |
| `drive-path` | Any drive-rooted path |
| `email` | Email addresses, except `noreply` addresses and the GitHub support address that Dependabot signs with |
| `identity` | The current username, computer name, git `user.name` and each word in it, and `user.email`, case-insensitive, skipping values shorter than three characters |
| `denylist` | Terms from your private denylist file, case-insensitive |
| `credential` | Secrets, through [gitleaks](https://github.com/gitleaks/gitleaks) |

## Setup

The guard needs [PowerShell 7](https://github.com/PowerShell/PowerShell) (`pwsh`), Git 2.41 or later, and [gitleaks](https://github.com/gitleaks/gitleaks) on `PATH`, and blocks every commit and push until `gitleaks` and the denylist are both in place.

Keep the denylist file outside the repository, and give `git config` an absolute path or one that starts with `~/`. Then run these once in each clone.

```sh
git config core.hooksPath .githooks
git config --local leakguard.denylist <path>
```

The denylist file holds one term per line. The guard skips blank lines and lines starting with `#`.

### Optional allowlist

Point `leakguard.allowlist` at a file of exact strings that may appear, such as your public handle.

```sh
git config --local leakguard.allowlist <path>
```

The guard removes each string, matching case, from a line before the `identity` and `denylist` rules test it, so a term outside an allowlisted string still blocks. Keep the file outside the repository in the denylist's format. A configured allowlist file that is missing blocks every commit and push.

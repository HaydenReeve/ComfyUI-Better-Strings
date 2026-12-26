# Leak guard

These hooks block commits and pushes that contain personal or machine-specific data.

`pre-commit` scans the staged diff and the names of new files. `pre-push` scans every pushed commit, its message, and the name of the pushed branch, catching commits made with `git commit --no-verify`.

Each finding prints only its rule and location:

| Location | Where the leak is |
| --- | --- |
| `docs/setup.md:12` | Line 12 of a staged file. A push puts the commit first, as in `1a2b3c4:docs/setup.md:12`. |
| `file name:2` | The name of the second changed file, or of a folder in its path |
| `file 2:12` | Line 12 of the second changed file, whose own name contains a leak |
| `1a2b3c4:message:3` | Line 3 of the commit's message |
| `1a2b3c4:branch name:1` | The name of the first pushed branch or tag |

To find a numbered file, count down the list that `git diff --cached --name-only` prints for a commit, or `git show --remerge-diff --format= --name-only <commit>` for a push.

| Rule | Blocks |
| --- | --- |
| `profile-path` | User profile paths on Windows, macOS, and Linux, and a file inside `home/<user>/` or `Users/<user>/` at the root of the repository |
| `drive-path` | Any drive-rooted path |
| `email` | Email addresses, except `noreply` addresses and the GitHub support address that Dependabot signs with. Names such as `icon@2x.png` and `lodash@4.17.21.patch` pass. |
| `identity` | The current username, computer name, git `user.email`, git `user.name`, and each word in `user.name`, each at least three characters long, in any case |
| `denylist` | Terms from your private denylist file, in any case |
| `credential` | Secrets, through [gitleaks](https://github.com/gitleaks/gitleaks) and the rules in `gitleaks.toml` |

A `gitleaks:allow` comment, a `.gitleaks.toml` file, or a `.gitleaksignore` file can't silence the credential rule. Git's own settings and attributes can't hide a leak either, because the guard scans in an empty repository that reads none of them. When a match isn't a leak, reword the text. If the `credential` rule matches text that isn't a secret, you can instead add an allowlist entry to `gitleaks.toml` in [`HaydenReeve/.github`](https://github.com/HaydenReeve/.github/blob/main/.githooks/gitleaks.toml), then copy that file into this folder.

These leaks still pass:

- The hooks don't read a commit's author, the message of a tag, or a file that Git calls binary, such as an image or a UTF-16 file.
- In a file's name, they find a profile path only at the root of the repository, so `backup/home/<user>/` can pass.
- The credential rule skips files that `gitleaks` expects to be safe, such as an SVG image, an npm lock file, or any file with `gitleaks.toml` in its path. It also skips the files of a merge of three or more branches.
- A match that looks like a placeholder to `gitleaks` passes, such as an AWS key that ends in `EXAMPLE`.
- Some types of credential pass when they touch other text. In a file's name, a branch name, or a commit message, a `-`, `_`, `~`, `+`, or `=` beside the key can hide it, as in `<key>-old.txt`. Any other punctuation that joins a key to other text can hide one that contains dots or slashes itself, as in `<SendGrid key>.txt`. Inside a file, most punctuation can hide a key. When a file's name passes this way, a finding inside that file prints the name.

## Setup

The guard needs PowerShell 7 (`pwsh`), Git 2.41 or later, and `gitleaks` on `PATH`. While `gitleaks` or the denylist is missing, it blocks every commit and push.

In a partial clone, the guard also blocks a commit or a push that needs a file which Git hasn't fetched.

Run these once in each clone.

```sh
git config core.hooksPath .githooks
git config --local leakguard.denylist <path>
```

The denylist file contains one term per line. The guard skips blank lines and lines starting with `#`.

You can also point `leakguard.allowlist` at a file of strings that may be public, such as your handle. It uses the same format as the denylist.

```sh
git config --local leakguard.allowlist <path>
```

The guard removes each allowed string, in any letter case, from a line before testing it against `identity` and `denylist`. The same term elsewhere on the line still blocks. The other rules still test the allowed string.

If `leakguard.allowlist` points to a missing file, the guard blocks every commit and push.

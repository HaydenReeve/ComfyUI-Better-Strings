#Requires -Version 7
# Leak guard for git hooks and CI. Blocks commits, pushes, and pull requests that
# contain personal or machine-specific data. Findings print the rule name and
# location only; the matched text is never echoed. A file whose name contains a
# leak shows as its number in the diff.
#
# Usage (the shims in this folder call the first two, and the Leak guard action
# calls the third):
#   leakguard.ps1 pre-commit
#   leakguard.ps1 pre-push <remote name> <remote url>   (ref lines on stdin)
#   leakguard.ps1 ci <revision range> [<file with the pull request's text>]
#
# A CI runner has no denylist, and its user is not a person. So ci mode doesn't
# need a denylist, and it skips the identity rule.

param(
    [Parameter(Mandatory)][ValidateSet('pre-commit', 'pre-push', 'ci')][string]$Mode,
    [Parameter(ValueFromRemainingArguments)][string[]]$HookArgs
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

function Fail([string]$Message) {
    [Console]::Error.WriteLine("leakguard: $Message")
    exit 1
}

# --- Preconditions (fail closed) ---------------------------------------------

if (-not (Get-Command gitleaks -ErrorAction SilentlyContinue)) {
    Fail 'gitleaks is not on PATH. Install it, for example: winget install --id Gitleaks.Gitleaks --exact'
}

# One call reads every setting, because each start of git slows the commit.
$settings = @{}
foreach ($line in git config --type=path --get-regexp '^(leakguard\.(denylist|allowlist)|user\.(name|email))$') {
    $key, $value = $line -split ' ', 2
    $settings[$key] = $value
}

$denylistPath = $settings['leakguard.denylist']
if ($denylistPath ? -not (Test-Path -LiteralPath $denylistPath -PathType Leaf) : $Mode -ne 'ci') {
    Fail 'denylist is not configured. Set it with: git config --local leakguard.denylist <path>'
}

# Optional: a missing key means no allowlist; a key naming a missing file blocks.
$allowlistPath = $settings['leakguard.allowlist']
if ($allowlistPath -and -not (Test-Path -LiteralPath $allowlistPath -PathType Leaf)) {
    Fail 'allowlist file is missing. Fix or unset: git config --local leakguard.allowlist <path>'
}

# --- Terms ---------------------------------------------------------------------

$denyTerms = @($denylistPath ? (Get-Content -LiteralPath $denylistPath -Encoding utf8 |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith('#') } |
            Select-Object -Unique) : @())

# Public strings, longest first, removed from a line in any letter case before the
# identity and denylist rules test it.
$allowTerms = @($allowlistPath ? (Get-Content -LiteralPath $allowlistPath -Encoding utf8 |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith('#') } |
            Select-Object -Unique |
            Sort-Object Length -Descending) : @())

$identityTerms = [Collections.Generic.List[string]]::new()
$userName = $settings['user.name']
foreach ($value in @(
        ($env:USERNAME ?? $env:USER),
        ($env:COMPUTERNAME ?? [Environment]::MachineName),
        $userName,
        $settings['user.email'])) {
    if ($value -and $value.Trim().Length -ge 3) { $identityTerms.Add($value.Trim()) }
}
if ($userName) {
    foreach ($word in $userName -split '\s+') {
        if ($word.Length -ge 3) { $identityTerms.Add($word) }
    }
}
$identityTerms = @($Mode -eq 'ci' ? @() : ($identityTerms | Select-Object -Unique))

# Dependabot signs its commits off with GitHub's support address, so that address
# passes too. A name such as icon@2x.png or lodash@4.17.21.patch isn't an address.
$publicEmail = '(?i)noreply|^support@github\.com$|@\d+(?:x|\.\d+)\.'
$emailPattern = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
$patternRules = [ordered]@{
    # The second form includes Git Bash's /c/Users and WSL's /mnt/c/Users.
    'profile-path' = '(?i)\b[A-Z]:[\\/]+Users[\\/]+[^\\/\s]+|(?<![\w.])(?:(?:/mnt)?/[A-Z])?/(?:Users|home)/[^/\s]+'
    'drive-path'   = '\b[A-Za-z]:[\\/]'
}

function Test-ContainsAny([string]$Text, [string[]]$Terms) {
    foreach ($term in $Terms) {
        if ($Text.IndexOf($term, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

$findings = [Collections.Generic.List[string]]::new()
# The findings inside files. The report writes each location, once every scan of the
# file's name has finished.
$fileFindings = [Collections.Generic.List[object]]::new()
# The text outside the files, such as commit messages and file names, for the
# credential scan.
$texts = [Collections.Generic.List[object]]::new()
# The location to print for each file whose name holds a leak.
$hiddenFiles = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)

# Gives each rule that the text breaks.
function Get-BrokenRule([string]$Text) {
    foreach ($rule in $patternRules.Keys) {
        if ($Text -match $patternRules[$rule]) { $rule }
    }
    foreach ($m in [regex]::Matches($Text, $emailPattern)) {
        if ($m.Value -notmatch $publicEmail) { 'email'; break }
    }
    $termText = $Text
    foreach ($term in $allowTerms) { $termText = $termText.Replace($term, '', 'OrdinalIgnoreCase') }
    if (Test-ContainsAny $termText $identityTerms) { 'identity' }
    if (Test-ContainsAny $termText $denyTerms) { 'denylist' }
}

# Scans one line of text that is outside the files. A file's name also gives the file
# and its number, and has a location only when the name is new.
function Test-Text([string]$Text, [string]$Location, [string]$File, [string]$Number) {
    $source = [pscustomobject]@{ Text = $Text; Location = $Location; File = $File; Number = $Number }
    foreach ($rule in Get-BrokenRule $Text) { Add-TextFinding $rule $source }
    $texts.Add($source)
}

function Add-TextFinding([string]$Rule, $Source) {
    if ($Source.Location) { $findings.Add("$Rule $($Source.Location)") }
    if ($Source.File) { $hiddenFiles[$Source.File] = $Source.Number }
}

function Add-FileFinding([string]$Rule, [string]$File, [int]$Line) {
    $fileFindings.Add([pscustomobject]@{ Rule = $Rule; File = $File; Line = $Line })
}

# Git quotes a file's name that holds a backslash, a quote, or a control character.
function ConvertFrom-GitName([string]$Name) {
    $Name -match '^"(.*)"$' ? [regex]::Unescape($Matches[1]) : $Name
}

# Scans the added lines and the new file names of a diff from Get-Diff.
function Test-Diff([string[]]$DiffLines, [string]$Prefix) {
    $file = $null; $fileCount = 0; $newLine = 0; $oldLeft = 0; $newLeft = 0
    foreach ($line in $DiffLines) {
        if ($oldLeft -gt 0 -or $newLeft -gt 0) {
            if ($line.StartsWith([char]'+')) {
                foreach ($rule in Get-BrokenRule $line.Substring(1)) { Add-FileFinding $rule $file $newLine }
                $newLine++; $newLeft--
            }
            elseif ($line.StartsWith([char]'-')) { $oldLeft-- }
            continue
        }
        # Git lists every changed file with its status before the first hunk. A
        # renamed file has two names, and the last one is new.
        if ($line -match '^:\d+ \d+ \S+ \S+ (\w)\d*\t(?:.*\t)?(.*)$') {
            $fileCount++
            $location = $Matches[1] -in 'A', 'C', 'R' ? "${Prefix}file name:$fileCount" : ''
            $name = ConvertFrom-GitName $Matches[2]
            # Git leaves out a path's first slash, so a profile path gets it back. The
            # exact case and the folder after it keep users/models.py and
            # home/index.html clean.
            $text = $name -creplace '^(?=(?:(?:mnt/)?[A-Za-z]/)?(?:Users|home)/[^/]+/)', '/' -replace '\p{C}', '?'
            Test-Text $text $location "$Prefix$name" "${Prefix}file $fileCount"
        }
        # Git ends a name that contains a space with a tab.
        elseif ($line -match '^\+\+\+ (.*?)\t?$') {
            $file = "$Prefix$((ConvertFrom-GitName $Matches[1]) -replace '^b/')"
        }
        elseif ($line -match '^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@') {
            $oldLeft = $Matches[1] ? [int]$Matches[1] : 1
            $newLine = [int]$Matches[2]
            $newLeft = $Matches[3] ? [int]$Matches[3] : 1
        }
    }
}

# Gives the changed files and the changed lines of a diff. PowerShell splits a
# command's output at a lone carriage return, so git writes the diff to a file. It runs
# in the empty repository, because in a working folder it can read a staged file from
# disk, with other line endings.
function Get-Diff([string[]]$GitArgs) {
    $file = Join-Path $temp 'diff'
    git -C $repository -c core.quotePath=false @GitArgs --raw --patch -U0 "--output=$file"
    if ($LASTEXITCODE -ne 0) { Fail "git $GitArgs did not finish" }
    return [IO.File]::ReadAllText($file) -split "`n"
}

# Scans one commit's changes and its message. A merge commit counts only what its
# author changed in the merge, because the merged commits have their own scan. Git
# can't show that for a merge of three or more branches.
function Test-Commit([string]$Sha) {
    $short = $Sha.Substring(0, 7)
    $merges = @(git rev-parse "$Sha^@").Count -eq 2 ? 'remerge' : 'first-parent'
    Test-Diff (Get-Diff 'show', '--format=', "--diff-merges=$merges", $Sha) "${short}:"
    $message = @(git log -1 --format=%B $Sha)
    if ($LASTEXITCODE -ne 0) { Fail "git could not read the message of commit $short" }
    $n = 1
    foreach ($line in $message) { Test-Text $line "${short}:message:$n"; $n++ }
}

# Runs gitleaks with the shared rules alone, and gives each credential it finds.
# When a scan stops early, gitleaks can still exit with 0 and only log an error.
function Find-Credential([string[]]$ScanArgs) {
    $output = gitleaks @ScanArgs "--config=$(Join-Path $PSScriptRoot 'gitleaks.toml')" --ignore-gitleaks-allow `
        "--gitleaks-ignore-path=$repository" --redact --no-banner --log-level error --exit-code 0 `
        --report-format json --report-path - 2>&1
    $log, $json = @($output).Where({ $_ -is [Management.Automation.ErrorRecord] }, 'Split')
    if ($LASTEXITCODE -ne 0 -or $log) {
        foreach ($line in $log) { [Console]::Error.WriteLine($line) }
        Fail 'gitleaks did not finish'
    }
    return $json | ConvertFrom-Json
}

# Adds a finding for each credential in the files of the commits or the index.
function Test-FileCredential([string[]]$ScanArgs) {
    foreach ($leak in Find-Credential (@('git', $repository) + $ScanArgs)) {
        $commit = $leak.Commit ? "$($leak.Commit.Substring(0, 7)):" : ''
        Add-FileFinding 'credential' "$commit$($leak.File)" $leak.StartLine
    }
}

# Adds a finding for each credential in the text outside the files. The scan slows the
# commit, so it runs only when there is a finding to hide or new text to block.
function Test-TextCredential {
    if (-not $fileFindings -and -not ($texts | Where-Object Location)) { return }
    # Gitleaks skips a file whose first 100,000 bytes look like a program or a
    # document. Text that starts with MZ does, so the file starts with blank lines.
    $blank = 100000
    # Gitleaks finds some credentials only between spaces or quotes, and not in a name
    # such as <credential>.txt. So all the text comes again twice with spaces in place
    # of punctuation. The first copy keeps the characters that many credentials hold.
    # The second keeps everything inside a word, for a credential with dots or slashes.
    # Neither keeps a run of dashes, because the first line of a private key would then
    # look like a whole key beside its own copy.
    $lines = @($texts.Text) + @($texts.Text -replace '[^\w~+=-]|-{3,}', ' ') +
    @($texts.Text -replace '(?<!\S)[^\w\s]+|[^\w\s]+(?!\S)', ' ')
    # Gitleaks reports success without a word when it can't open the file. So the last
    # line holds a made-up credential, and a scan that misses it didn't finish. Gitleaks
    # reads a long text in parts, and the empty line keeps the credential in one of them.
    $lines += '', ('gh' + 'p_R7tYq2WmZ4nBx9KcV6sLd1Hf8JgP3aUe5Xo0')
    $file = Join-Path $temp 'text'
    [IO.File]::WriteAllText($file, "`n" * $blank + ($lines -join "`n"))
    $found = @(Find-Credential 'dir', $file | ForEach-Object { $_.StartLine - $blank - 1 } | Sort-Object -Unique)
    if ($found[-1] -ne $lines.Count - 1) { Fail 'gitleaks did not finish' }
    foreach ($index in $found | Select-Object -SkipLast 1 | ForEach-Object { $_ % $texts.Count } |
            Sort-Object -Unique) { Add-TextFinding 'credential' $texts[$index] }
}

# Points Git and gitleaks at an empty repository that borrows the original's objects. A
# setting, an attribute, or a .gitleaksignore file can hide text from a scan or change
# how it looks, and none of them reaches this repository. The commits to scan are under
# refs/new, and the ones to leave out are under refs/old.
function Enter-Repository([string[]]$Range) {
    if ($Range) {
        $commits = @(git rev-parse @Range)
        if ($LASTEXITCODE -ne 0) { Fail 'git could not find the commits' }
    }
    $format, $objects, $shallow = git rev-parse --path-format=absolute --show-object-format `
        --git-path objects --git-path shallow
    if ($LASTEXITCODE -ne 0) { Fail 'git could not find the repository' }

    # A Git that comes with another program finds its own commands with this variable.
    Get-ChildItem env:GIT_* | Where-Object Name -NE 'GIT_EXEC_PATH' | Remove-Item
    $env:GIT_CONFIG_NOSYSTEM = $env:GIT_ATTR_NOSYSTEM = 1
    # Without this one setting, Git for Windows can't read an object at a long path.
    $env:GIT_CONFIG_GLOBAL = Join-Path $temp 'settings'
    [IO.File]::WriteAllText($env:GIT_CONFIG_GLOBAL, "[core]`n`tlongpaths = true`n")
    # Git also looks for the user's attributes here.
    $env:XDG_CONFIG_HOME = $temp
    $env:GIT_DEFAULT_REF_FORMAT = 'files'
    # Gitleaks takes any hint from Git for an error.
    $env:GIT_ADVICE = 0
    git init --quiet --bare --template= "--object-format=$format" $repository
    if ($LASTEXITCODE -ne 0) { Fail 'git could not make a repository for the scan' }
    [IO.File]::WriteAllText("$repository/objects/info/alternates", "$objects`n")
    if (Test-Path -LiteralPath $shallow) { Copy-Item -LiteralPath $shallow $repository }
    $n = 0
    $refs = foreach ($commit in $commits) {
        $n++
        $commit.StartsWith('^') ? "$($commit.Substring(1)) refs/old/$n`n" : "$commit refs/new/$n`n"
    }
    [IO.File]::WriteAllText("$repository/packed-refs", -join $refs)

    $env:GIT_DIR = $repository
    # Points Git at the empty tree for attributes. Git 2.41 and gitleaks then ignore
    # the repository's .gitattributes, which could hide a text file from the diff. The
    # tree's name depends on whether the repository uses SHA-1 or SHA-256.
    $env:GIT_ATTR_SOURCE = git hash-object -t tree /dev/null
    if ($LASTEXITCODE -ne 0) { Fail 'git could not name the empty tree' }
}

# Scans every new commit, and gives their number.
function Test-Range {
    $range = '--glob=refs/new', '--not', '--glob=refs/old'
    $commits = @(git rev-list @range)
    if ($LASTEXITCODE -ne 0) { Fail 'git could not read the commits' }
    foreach ($sha in $commits) { Test-Commit $sha }
    if ($commits) { Test-FileCredential "--log-opts=--diff-merges=remerge $range" }
    return $commits.Count
}

# --- Modes -----------------------------------------------------------------------

$temp = Join-Path ([IO.Path]::GetTempPath()) "leakguard-$([guid]::NewGuid())"
$repository = Join-Path $temp 'repository'
$null = New-Item -ItemType Directory $temp
try {
    if ($Mode -eq 'pre-commit') {
        $scope = 'staged changes'
        $head = git rev-parse --verify --quiet HEAD
        $index, $gitFolder = git rev-parse --path-format=absolute --git-path index --git-dir
        if ($LASTEXITCODE -ne 0) { Fail 'git could not find the staged files' }
        Enter-Repository
        if ($head) { [IO.File]::WriteAllText("$repository/HEAD", "$head`n") }
        if (Test-Path -LiteralPath $index) { Copy-Item -LiteralPath $index "$repository/index" }
        # Git can keep part of a large index in a second file.
        Get-ChildItem -LiteralPath $gitFolder -Filter 'sharedindex.*' | Copy-Item -Destination $repository
        Test-Diff (Get-Diff 'diff', '--cached') ''
        Test-FileCredential '--pre-commit', '--staged'
        Test-TextCredential
    }
    elseif ($Mode -eq 'ci') {
        $range, $textFile = $HookArgs
        if (-not $range) { Fail 'ci needs a range of commits' }
        Enter-Repository $range
        $scope = "$(Test-Range) commit(s)"
        if ($textFile) {
            $n = 1
            foreach ($line in @(Get-Content -LiteralPath $textFile -Encoding utf8)) { Test-Text $line "text:$n"; $n++ }
        }
        Test-TextCredential
    }
    else {
        # pre-push: git passes <remote name> <url>. When pushing straight to a URL
        # or path, the name is that URL, so no remote-tracking refs exist to
        # exclude and every commit reachable from the pushed ref is scanned.
        $remote = $HookArgs ? $HookArgs[0] : ''
        $isConfigured = $remote -and (@(git remote) -contains $remote)
        $exclude = $isConfigured ? @('--not', "--remotes=$remote") : @()

        $tips = @(); $n = 1
        foreach ($refLine in [Console]::In.ReadToEnd() -split "`r?`n") {
            $parts = $refLine.Trim() -split '\s+'
            if ($parts.Count -lt 4) { continue }
            $localSha, $remoteRef = $parts[1..2]
            if ($localSha -match '^0+$') { continue }   # branch deletion
            $tips += $localSha
            Test-Text $remoteRef "$($localSha.Substring(0, 7)):branch name:$n"
            $n++
        }
        $commitCount = 0
        if ($tips) {
            Enter-Repository ($tips + $exclude)
            $commitCount = Test-Range
            Test-TextCredential
        }
        $scope = "$commitCount pushed commit(s)"
    }
}
finally { Remove-Item -LiteralPath $temp -Recurse -Force }

# --- Report ------------------------------------------------------------------------

# A line break in a file's name would split a finding in two.
$findings = @(foreach ($f in $fileFindings) {
        "$($f.Rule) $($hiddenFiles[$f.File] ?? ($f.File -replace '\p{C}', '?')):$($f.Line)"
    }) + $findings
foreach ($f in $findings) { [Console]::Error.WriteLine("leakguard: $f") }
if ($findings.Count -gt 0) {
    $rules = ($findings | ForEach-Object { ($_ -split ' ')[0] } | Select-Object -Unique) -join ', '
    Fail "$($findings.Count) finding(s) in $scope [$rules]; $Mode blocked"
}
Write-Host "leakguard: clean ($scope)"
exit 0

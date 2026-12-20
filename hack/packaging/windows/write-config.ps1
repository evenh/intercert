# Writes the configuration of the client if the file does not exist. The MSI runs it as SYSTEM.
param(
    [Parameter(Mandatory)] [string] $Config,
    [Parameter(Mandatory)] [string] $Server,
    [string] $Port = '6300',
    [string] $KeyFile,
    [string] $ServerCAFile
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Config) {
    # Keep the file of an administrator. Replace a file that another user made, because that user
    # can change it. S-1-5-18 is SYSTEM and S-1-5-32-544 is the group Administrators.
    $owner = (Get-Acl -LiteralPath $Config).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -in 'S-1-5-18', 'S-1-5-32-544') { return }
    Remove-Item -LiteralPath $Config -Force
}

# A YAML string with single quotes.
function q([string] $s) { "'" + $s.Replace("'", "''") + "'" }

$lines = @(
    '# The configuration of the intercert client. docs/windows.md and docs/configuration.md tell more.',
    '# After you change this file, run Restart-Service intercert.',
    'client:',
    "  host: $(q $Server)",
    "  port: $([int]$Port)",
    "  storage: $(q (Join-Path (Split-Path $Config) 'data'))"
)
if ($KeyFile) { $lines += "  enrollment-key-file: $(q $KeyFile)" }
if ($ServerCAFile) { $lines += "  server-ca-file: $(q $ServerCAFile)" }
$lines += @(
    '  # Add the certificates here, for example:',
    '  # certificates:',
    '  #   - name: www.example.com',
    '  #     outputs:',
    '  #       - type: windows-store',
    '  #         store: My'
)
# Write UTF-8 without a byte order mark. Windows PowerShell 5.1 adds one with -Encoding UTF8.
[IO.File]::WriteAllText($Config, ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))

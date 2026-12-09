#Requires -Version 5.1

<#
.SYNOPSIS
    STEP 2c (optional) — Points segment references in the DFW export to the segment Ids on the destination NSX.

.DESCRIPTION
    Groups (members through a PathExpression), policies and rules (Applied
    To / scope) refer to segments by path, for example
    /infra/segments/<id>. When the destination segments have other Ids than
    the source segments, those references point to segments that do not
    exist on the destination. Typical cases:
      - segments created on the destination by HCX Network Extension, which
        get their own Id (seen in the field: hcx-ne-<uuid>) and keep it
        after unextend;
      - segments imported with another tool that uses the display name as Id.

    This script replaces /segments/<SourceId> with /infra/segments/<TargetId>
    in every column of the given CSV files (RawJson and the review columns),
    from a mapping CSV, in ONE pass per value (a target Id that equals another
    source Id is never replaced again). A Tier-1-scoped source path
    (/infra/tier-1s/<t1>/segments/<id>) becomes /infra/segments/<TargetId> as
    well. The input files are not changed.

    MAPPING FILE (-MappingFile), one of:
      SourceId, TargetId          a hand-made or reviewed mapping
      SegmentId, TargetCandidate  segment_references.csv from the segment
                                  comparison; rows with no candidate or with
                                  several candidates ("a; b") are skipped
                                  with a warning
    The columns may be separated by ',' or ';' (Excel with European regional
    settings saves CSV with ';'). Rows where the target equals the source
    (the segment already exists on the destination) need no change and are
    not reported as unmapped. The mapping is applied as given: review it
    first. A source Id mapped to two different target Ids stops the script.

    COMPARE AFTERWARDS
      Pass the same mapping file to Compare-NSX-Migration.ps1
      -SegmentMappingFile, so the rewritten segment paths compare as MATCH.

    WARNINGS (logged, and in the changes file)
      - A replaced path followed by /ports/<id> (a segment port): the port Id
        on the destination is different, check that reference by hand.
      - Segment Ids referenced in the files but missing from the mapping:
        listed at the end, left unchanged.

    OUTPUTS
      <InputFile><OutputSuffix>.csv  copy of each input file with the new paths
                                     (only for files with at least one change)
      segment_path_changes.csv       one row per replaced path in RawJson
                                     (File, ObjectId, Object, PolicyId,
                                     OldPath, NewPath, Note), in the folder of
                                     the first input file

    Run it after Sanitize-NSX.ps1 (on the *_sanitized.csv files) or on the
    plain export; the order does not matter, segment paths are not touched by
    the other sanitize steps.

.PARAMETER InputFile
    One or more CSV files from Export-NSX-DFW.ps1 (or their sanitized copies):
    typically NSX_Groups.csv, NSX_Policies.csv and NSX_Rules.csv.

.PARAMETER MappingFile
    Mapping CSV, see MAPPING FILE above.

.PARAMETER OutputSuffix
    Suffix for the output files. Default: _segments
    (NSX_Groups_sanitized.csv -> NSX_Groups_sanitized_segments.csv)

.PARAMETER ChangesFile
    Path of the changes CSV. Default: segment_path_changes.csv in the folder
    of the first input file.

.PARAMETER LogFile
    Path to a log file, used when -LogTarget is 'File' or 'Both'.
    Default: Sanitize-NSXSegmentPaths_<timestamp>.log in the current folder.

.PARAMETER LogTarget
    Controls where log output is written: Screen (default), File or Both.

.EXAMPLE
    # Preview: logs every change and writes segment_path_changes.csv,
    # no output CSVs
    .\Sanitize-NSXSegmentPaths.ps1 -MappingFile .\segment_references.csv `
        -InputFile .\export\NSX_Groups_sanitized.csv, .\export\NSX_Rules_sanitized.csv, .\export\NSX_Policies_sanitized.csv -WhatIf

.EXAMPLE
    .\Sanitize-NSXSegmentPaths.ps1 -MappingFile .\segment_map.csv `
        -InputFile .\export\NSX_Groups.csv, .\export\NSX_Rules.csv -LogTarget Both

.NOTES
    Requires NSX-Common.ps1 in the same folder. Works offline: no NSX
    connection.
    Exit code: 0 = success, 1 = fatal error.

    Changelog:
      1.0.0  Initial release.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string[]]$InputFile,
    [Parameter(Mandatory)][string]$MappingFile,

    # Options
    [string]$OutputSuffix = '_segments',
    [string]$ChangesFile  = '',

    # Logging
    [string]$LogFile = '',
    [ValidateSet('Screen', 'File', 'Both')]
    [string]$LogTarget = 'Screen'
)

$ScriptVersion = '1.0.0'

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'NSX-Common.ps1')
Initialize-NSXLog -ScriptPath $PSCommandPath

$Stats = @{ Files = 0; FilesWritten = 0; RowsChanged = 0; Paths = 0; PortPaths = 0; MapEntries = 0; MapSkipped = 0; Unmapped = 0 }

# ─────────────────────────────────────────────────────────────
# MAPPING
# ─────────────────────────────────────────────────────────────
function Read-SegmentMap {
    <# Returns @{ Map = Dictionary[source -> target] (ordinal, case-sensitive
       like NSX Ids); Skipped = number of source Ids left out }. #>
    param([Parameter(Mandatory)][string]$Path)

    # Excel with European regional settings saves CSV with ';' between the
    # columns: take ';' when the header line has no ',' but does have ';'.
    $header = [string](Get-Content -LiteralPath $Path -TotalCount 1 -Encoding UTF8)
    $delim  = if (-not $header.Contains(',') -and $header.Contains(';')) { ';' } else { ',' }
    if ($delim -eq ';') { Write-Log "  [Mapping] Columns separated by ';' (saved by Excel)." INFO }

    $rows = @(Import-Csv -LiteralPath $Path -Delimiter $delim -Encoding UTF8)
    if ($rows.Count -eq 0) { throw "Mapping file is empty: $Path" }

    $cols = @($rows[0].PSObject.Properties.Name)
    if ($cols -contains 'SourceId' -and $cols -contains 'TargetId') {
        $srcCol = 'SourceId'; $tgtCol = 'TargetId'
    }
    elseif ($cols -contains 'SegmentId' -and $cols -contains 'TargetCandidate') {
        $srcCol = 'SegmentId'; $tgtCol = 'TargetCandidate'
    }
    else {
        throw "Mapping file needs the columns SourceId,TargetId or SegmentId,TargetCandidate: $Path"
    }
    Write-Log "  [Mapping] $($rows.Count) row(s) from $(Split-Path $Path -Leaf) (columns $srcCol -> $tgtCol)" INFO

    $map    = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $warned = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $same   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($r in $rows) {
        $src = "$($r.$srcCol)".Trim()
        $tgt = "$($r.$tgtCol)".Trim()
        if (-not $src) { continue }

        if (-not $tgt -or $tgt -match ';') {
            if ($warned.Add($src)) {
                if ($tgt) { Write-Log "  [Mapping] '$src' has several target candidates ($tgt): left unchanged. Pick one in a SourceId,TargetId file." WARN }
                else      { Write-Log "  [Mapping] '$src' has no target Id: left unchanged." WARN }
            }
            continue
        }
        if ($src -ceq $tgt) { [void]$same.Add($src); continue }

        if ($map.ContainsKey($src)) {
            if ($map[$src] -cne $tgt) { throw "Mapping file maps '$src' to both '$($map[$src])' and '$tgt'." }
            continue
        }
        $map[$src] = $tgt
    }

    # A source Id that has a target in one row and a warning in another row
    # (segment_references.csv repeats Ids) is mapped; don't count it as skipped.
    $skipped = @($warned | Where-Object { -not $map.ContainsKey($_) -and -not $same.Contains($_) }).Count
    # Same = Ids that already exist on the destination (target equals source):
    # no change needed, and not reported as unmapped.
    return @{ Map = $map; Skipped = $skipped; Same = $same }
}

# ═════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════
Write-Log "Sanitize-NSXSegmentPaths.ps1 v$ScriptVersion (NSX-Common v$NSXCommonVersion)" INFO

$fatal = $false
try {
    foreach ($f in $InputFile) { if (-not (Test-Path -LiteralPath $f)) { throw "Input file not found: $f" } }
    if (-not (Test-Path -LiteralPath $MappingFile)) { throw "Mapping file not found: $MappingFile" }
    if (-not $ChangesFile) {
        $ChangesFile = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $InputFile[0]).Path) 'segment_path_changes.csv'
    }

    Write-NSXBanner -Title 'NSX SEGMENT PATH REMAP' -Details ([ordered]@{
            'Mapping'      = $MappingFile
            'Input files'  = $InputFile.Count
            'Output'       = "<input>$OutputSuffix.csv"
            'Changes file' = $ChangesFile
            'Preview'      = [bool]$WhatIfPreference
        })

    $m   = Read-SegmentMap -Path $MappingFile
    $map = $m.Map
    $Stats.MapEntries = $map.Count
    $Stats.MapSkipped = $m.Skipped
    if ($map.Count -eq 0) { throw "The mapping file has no usable SourceId -> TargetId pairs." }

    # ONE regex for all source Ids, longest first so an Id that is a prefix of
    # another never wins. The Id must end at '/', '"' (JSON), ';' or
    # whitespace (review columns) or end-of-string.
    $alternation = (@($map.Keys) | Sort-Object { $_.Length } -Descending |
        ForEach-Object { [regex]::Escape($_) }) -join '|'
    $mapRegex = [regex]::new("(?:/infra/tier-1s/[^/""]+|/infra)/segments/(?<id>$alternation)(?=[/"";\s]|$)")
    # Any segment reference, to report Ids the mapping does not cover.
    $anyRegex = [regex]::new('/segments/(?<id>[^/";\s]+)')
    $targets  = [System.Collections.Generic.HashSet[string]]::new([string[]]@($map.Values), [System.StringComparer]::Ordinal)
    foreach ($id in $m.Same) { [void]$targets.Add($id) }
    $unmapped = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    $changes  = [System.Collections.Generic.List[object]]::new()

    $evaluator = { param($match) '/infra/segments/' + $map[$match.Groups['id'].Value] }

    foreach ($file in $InputFile) {
        $Stats.Files++
        $leaf = Split-Path $file -Leaf
        $rows = Read-CsvFile -Path $file -Label $leaf
        $fileChanged = 0

        foreach ($row in $rows) {
            $rowChanged = $false
            foreach ($prop in @($row.PSObject.Properties)) {
                $text = [string]$prop.Value
                if (-not $text -or -not $text.Contains('/segments/')) { continue }
                $isRaw = $prop.Name -eq 'RawJson'
                if ($isRaw) {
                    # \uXXXX escapes would hide an Id from the regex
                    $text = ConvertFrom-UnicodeEscape $text
                    foreach ($a in $anyRegex.Matches($text)) {
                        $id = $a.Groups['id'].Value
                        if (-not $map.ContainsKey($id) -and -not $targets.Contains($id)) {
                            $unmapped[$id] = $(if ($unmapped.ContainsKey($id)) { $unmapped[$id] } else { 0 }) + 1
                        }
                    }
                }

                $found = $mapRegex.Matches($text)
                if ($found.Count -eq 0) { continue }

                if ($isRaw) {
                    foreach ($hit in $found) {
                        $newPath = '/infra/segments/' + $map[$hit.Groups['id'].Value]
                        $after   = $text.Substring($hit.Index + $hit.Length)
                        $note    = ''
                        if ($after.StartsWith('/ports/')) {
                            $note = 'Segment port: port Id differs on the destination, check by hand'
                            $Stats.PortPaths++
                            Write-Log "  [$leaf] $(Get-SafeProp $row 'Id'): $($hit.Value)/ports/... is a segment port path - check by hand." WARN
                        }
                        $changes.Add([PSCustomObject]@{
                                File     = $leaf
                                ObjectId = (Get-SafeProp $row 'Id')
                                Object   = (Get-SafeProp $row 'DisplayName')
                                PolicyId = (Get-SafeProp $row 'PolicyId')
                                OldPath  = $hit.Value
                                NewPath  = $newPath
                                Note     = $note
                            })
                        $Stats.Paths++
                        Write-Log "  [$leaf] $(Get-SafeProp $row 'Id'): $($hit.Value) -> $newPath" INFO
                    }
                }

                $prop.Value = $mapRegex.Replace($text, $evaluator)
                $rowChanged = $true
            }
            if ($rowChanged) { $fileChanged++ }
        }

        $Stats.RowsChanged += $fileChanged
        if ($fileChanged -eq 0) {
            Write-Log "  [$leaf] No mapped segment references - no output file." INFO
            continue
        }
        $outFile = $file -replace '\.csv$', "$OutputSuffix.csv"
        if ($outFile -eq $file) { $outFile = "$file$OutputSuffix.csv" }
        if ($PSCmdlet.ShouldProcess($outFile, "Write $fileChanged changed row(s)")) {
            $rows | Export-Csv -Path $outFile -NoTypeInformation -Encoding UTF8
            $Stats.FilesWritten++
            Write-Log "  [$leaf] $fileChanged row(s) changed -> $outFile" SUCCESS
        }
    }

    # The changes file is a review list, written in preview (-WhatIf) too.
    if ($changes.Count -gt 0) {
        $changes | Export-Csv -Path $ChangesFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
        Write-Log "  Changes list: $ChangesFile ($($changes.Count) path(s))" INFO
    }

    $Stats.Unmapped = $unmapped.Count
    if ($unmapped.Count -gt 0) {
        Write-Log "  Segment Ids referenced but not in the mapping (left unchanged):" WARN
        foreach ($id in ($unmapped.Keys | Sort-Object)) { Write-Log "    $id  ($($unmapped[$id]) reference(s))" WARN }
    }
}
catch {
    Write-Log "FATAL: $_" ERROR
    $fatal = $true
}
finally {
    Write-NSXSummary -Title 'SEGMENT PATH REMAP SUMMARY' -Counts ([ordered]@{
            'Mapping entries'         = $Stats.MapEntries
            'Mapping rows skipped'    = $Stats.MapSkipped
            'Files read'              = $Stats.Files
            'Files written'           = $Stats.FilesWritten
            'Rows changed'            = $Stats.RowsChanged
            'Paths replaced'          = $Stats.Paths
            'Port paths (skip check)' = $Stats.PortPaths
            'Unmapped Ids (skipped)'  = $Stats.Unmapped
        }) -Footer @("Next: review segment_path_changes.csv, then import the *$OutputSuffix.csv files with Import-NSX-DFW.ps1 (-GroupsCsv, -PoliciesCsv, -RulesCsv).",
                     "Compare afterwards with Compare-NSX-Migration.ps1 -SegmentMappingFile $(Split-Path $MappingFile -Leaf).")
}

if ($fatal) { exit 1 }
exit 0

#requires -Version 5.1
<#
.SYNOPSIS
    Увімкнення зовнішнього CSV-файлу локалізації для Unrailed! (збірка Steam 19194021).
.DESCRIPTION
    Скрипт зчитує оригінальну таблицю перекладів із локально встановленої гри
    та відновлює підтримку зовнішнього CSV-файлу локалізації.
    Він нічого не завантажує, не запускає гру й не поширює її виконувані файли.
    Усі зміщення в двійкових даних відповідають перевіреній версії файлу за SHA-256.
    Add-Type компілює в пам'яті невеликий, повністю відкритий код перетворення байтів.
    За замовчуванням скрипт встановлює патч (дія Patch).
.EXAMPLE
    .\UnrailedUA.ps1
.EXAMPLE
    .\UnrailedUA.ps1 Status
.EXAMPLE
    .\UnrailedUA.ps1 Extract
.EXAMPLE
    .\UnrailedUA.ps1 Patch
.EXAMPLE
    .\UnrailedUA.ps1 Restore
.EXAMPLE
    .\UnrailedUA.ps1 Status -GamePath 'D:\SteamLibrary\steamapps\common\Unrailed'
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Status', 'Extract', 'Patch', 'Restore')]
    [string] $Action = 'Patch',

    [string] $GamePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Steam build 19194021, original Windows executable.
$OriginalHash = '473ABEEAADE2E16379EEDD383B75D625B3D3E8CA3C6368F3CA177744346FF09C'
$OriginalLength = 12275672
$PayloadOffset = 2909          # UTF-16LE Base64 string in the wrapper
$PayloadChars = 6096216
$PayloadLength = 4572160
$Seed = 0x3419
$CsvOffset = 2510207           # byte offset in decoded PE
$CsvLength = 653973
$ExternalLoader = 547890      # method mo.n(), IL excluding method header
$EmbeddedLoader = 549551      # method Lg.p(), IL excluding method header
$LoaderLength = 16

if ([string]::IsNullOrWhiteSpace($GamePath)) {
    # Resolve this after parameter binding, including Windows PowerShell -File.
    $GamePath = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($GamePath)) {
        $GamePath = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
}
if ([string]::IsNullOrWhiteSpace($GamePath)) {
    throw 'Cannot determine the game directory. Specify -GamePath explicitly.'
}
$GamePath = (Resolve-Path -LiteralPath $GamePath).ProviderPath
$Exe = Join-Path $GamePath 'UnrailedGame.exe'
$Backup = Join-Path $GamePath 'UnrailedGame.exe.ua-original'
$Csv = Join-Path $GamePath 'Content\text.csv'

function Get-BytesHash([byte[]] $Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Get-DiskHash([string] $Path) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    }
    return $null
}

function Test-VerifiedBackup {
    return ((Get-DiskHash $Backup) -eq $OriginalHash)
}

function Initialize-Codec {
    if ('UnrailedUA.PayloadCodec' -as [type]) { return }
    # The game's own wrapper uses three PCG-style byte transformations.
    # C# is used only for speed and correct unsigned 64-bit wraparound.
    Add-Type -TypeDefinition @'
namespace UnrailedUA {
    public static class PayloadCodec {
        private static byte Next(ref ulong state) {
            unchecked {
                state = state * 6364136223846793005UL + 1;
                uint x = (uint)(((state >> 18) ^ state) >> 27);
                int r = (int)(state >> 59);
                return (byte)((x >> r) | (x << ((-r) & 31)));
            }
        }
        private static void Apply(byte[] data, int seed, int delta, int operation) {
            unchecked {
                ulong state = (ulong)(seed + delta + 1);
                Next(ref state);
                for (int i = 0; i < data.Length; i++) {
                    byte key = Next(ref state);
                    if (operation == 0) data[i] ^= key;
                    else if (operation == 1) data[i] = (byte)(data[i] - key);
                    else data[i] = (byte)(data[i] + key);
                }
            }
        }
        public static void Decode(byte[] data, int seed) {
            Apply(data, seed, 1, 0);
            Apply(data, seed, 2, 1);
            Apply(data, seed, 0, 0);
        }
        public static void Encode(byte[] data, int seed) {
            Apply(data, seed, 0, 0);
            Apply(data, seed, 2, 2);
            Apply(data, seed, 1, 0);
        }
    }
}
'@
}

function Read-Payload([byte[]] $Wrapper) {
    if ($Wrapper.Length -ne $OriginalLength) { throw 'Unexpected executable size.' }
    Initialize-Codec
    $base64 = [Text.Encoding]::Unicode.GetString($Wrapper, $PayloadOffset, $PayloadChars * 2)
    $inner = [Convert]::FromBase64String($base64)
    if ($inner.Length -ne $PayloadLength) { throw 'Unexpected inner assembly size.' }
    [UnrailedUA.PayloadCodec]::Decode($inner, $Seed)
    if ($inner[0] -ne 0x4D -or $inner[1] -ne 0x5A) { throw 'Decoded payload is not a PE file.' }
    return ,$inner
}

function Get-OriginalBytes {
    if ((Get-DiskHash $Exe) -eq $OriginalHash) {
        return ,([IO.File]::ReadAllBytes($Exe))
    }
    if (Test-VerifiedBackup) {
        return ,([IO.File]::ReadAllBytes($Backup))
    }
    throw 'Unsupported game executable and no verified original backup. No files were changed. Restore the supported Steam build first.'
}

function New-PatchedBytes([byte[]] $Original) {
    if ((Get-BytesHash $Original) -ne $OriginalHash) { throw 'Original executable hash mismatch.' }
    $inner = Read-Payload $Original
    $externalHex = [BitConverter]::ToString($inner, $ExternalLoader, $LoaderLength)
    $embeddedHex = [BitConverter]::ToString($inner, $EmbeddedLoader, $LoaderLength)
    if ($externalHex -ne '72-CD-B7-00-70-28-58-08-00-0A-28-99-1D-00-06-2A' -or
        $embeddedHex -ne '7E-20-00-00-04-73-E7-00-00-0A-28-99-1D-00-06-2A') {
        throw 'Expected loader instructions not found. No patch was applied.'
    }

    # Replace the embedded loader with the game's own external loader.
    # Both methods have the same signature, IL length and tiny method header.
    [Array]::Copy($inner, $ExternalLoader, $inner, $EmbeddedLoader, $LoaderLength)
    $expectedInnerHash = Get-BytesHash $inner
    [UnrailedUA.PayloadCodec]::Encode($inner, $Seed)
    $encoded = [Text.Encoding]::Unicode.GetBytes([Convert]::ToBase64String($inner))
    if ($encoded.Length -ne $PayloadChars * 2) { throw 'Encoded payload size changed.' }
    $patched = [byte[]] $Original.Clone()
    [Array]::Copy($encoded, 0, $patched, $PayloadOffset, $encoded.Length)
    $verified = Read-Payload $patched
    if ((Get-BytesHash $verified) -ne $expectedInnerHash) { throw 'Patch round-trip verification failed.' }
    return ,$patched
}

function Export-OriginalCsv([byte[]] $Original) {
    if (Test-Path -LiteralPath $Csv) {
        Write-Host "Keeping existing CSV: $Csv"
        return
    }
    $inner = Read-Payload $Original
    $header = [Text.Encoding]::UTF8.GetString($inner, $CsvOffset, 100)
    if (-not $header.StartsWith(',https://partner.steamgames.com/doc/store/localization,en,de,fr,ru,')) {
        throw 'Embedded translation header not found.'
    }
    # Remove the embedded C-string terminator, not any CSV data.
    $length = $CsvLength
    while ($length -gt 0 -and $inner[$CsvOffset + $length - 1] -eq 0) { $length-- }
    $data = New-Object byte[] $length
    [Array]::Copy($inner, $CsvOffset, $data, 0, $length)
    $directory = Split-Path -Parent $Csv
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "Content directory not found: $directory"
    }
    # CreateNew prevents accidental replacement of a user's translation.
    $stream = [IO.File]::Open($Csv, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $stream.Write($data, 0, $data.Length) }
    finally { $stream.Dispose() }
    Write-Host "Extracted $length bytes: $Csv"
}

function Assert-GameClosed {
    if (Get-Process -Name 'UnrailedGame' -ErrorAction SilentlyContinue) {
        throw 'Close Unrailed! before patching or restoring it.'
    }
}

function Replace-GameExecutable([byte[]] $Bytes, [string] $ExpectedCurrentHash, [string] $ExpectedNewHash) {
    $temporary = Join-Path $GamePath ('.UnrailedUA-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $rollback = $temporary + '.rollback'
    try {
        [IO.File]::WriteAllBytes($temporary, $Bytes)
        if ((Get-DiskHash $temporary) -ne $ExpectedNewHash) { throw 'Temporary executable verification failed.' }
        if ((Get-DiskHash $Exe) -ne $ExpectedCurrentHash) { throw 'Game executable changed during this operation.' }
        # File.Replace swaps files on the same volume and preserves the old
        # executable as rollback until the new on-disk hash is verified.
        [IO.File]::Replace($temporary, $Exe, $rollback)
        if ((Get-DiskHash $Exe) -ne $ExpectedNewHash) {
            [IO.File]::Replace($rollback, $Exe, $temporary)
            throw 'New executable validation failed; previous executable restored.'
        }
    }
    finally {
        if (Test-Path -LiteralPath $temporary -PathType Leaf) {
            Remove-Item -LiteralPath $temporary
        }
        # Keep rollback if the executable no longer matches either expected
        # version, so it is available for manual recovery.
        if ((Test-Path -LiteralPath $rollback -PathType Leaf) -and
            ((Get-DiskHash $Exe) -in @($ExpectedCurrentHash, $ExpectedNewHash))) {
            Remove-Item -LiteralPath $rollback
        }
    }
}

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "Executable not found: $Exe" }
$currentHash = Get-DiskHash $Exe
$hasBackup = Test-VerifiedBackup

switch ($Action) {
    'Status' {
        $state = 'Unknown or unsupported executable'
        if ($currentHash -eq $OriginalHash) { $state = 'Original supported executable' }
        elseif ($hasBackup) {
            $expected = New-PatchedBytes (Get-OriginalBytes)
            if ($currentHash -eq (Get-BytesHash $expected)) { $state = 'UnrailedUA patch installed' }
        }
        Write-Host "Game: $GamePath"
        Write-Host "State: $state"
        Write-Host "SHA-256: $currentHash"
        Write-Host "Verified original backup: $hasBackup"
        Write-Host "External CSV exists: $(Test-Path -LiteralPath $Csv -PathType Leaf)"
    }
    'Extract' {
        Export-OriginalCsv (Get-OriginalBytes)
    }
    'Patch' {
        Assert-GameClosed
        $original = Get-OriginalBytes
        $patched = New-PatchedBytes $original
        $patchedHash = Get-BytesHash $patched
        if ($currentHash -eq $patchedHash) {
            Export-OriginalCsv $original
            Write-Host 'Already patched.'
            break
        }
        if ($currentHash -ne $OriginalHash) { throw 'Refusing to overwrite an unknown executable.' }
        if ((Test-Path -LiteralPath $Backup) -and -not $hasBackup) {
            throw "Backup already exists but has an unexpected hash: $Backup"
        }
        Export-OriginalCsv $original
        if (-not $hasBackup) {
            [IO.File]::Copy($Exe, $Backup, $false)
            if (-not (Test-VerifiedBackup)) { throw 'Backup validation failed.' }
        }
        Replace-GameExecutable $patched $OriginalHash $patchedHash
        Write-Host 'Patch installed. Edit Content\text.csv to change translations.'
        Write-Host "Original backed up at: $Backup"
        Write-Host "Patched SHA-256: $patchedHash"
    }
    'Restore' {
        Assert-GameClosed
        if ($currentHash -eq $OriginalHash) {
            Write-Host 'Original executable is already installed.'
            break
        }
        if (-not $hasBackup) { throw 'Verified original backup not found.' }
        $original = Get-OriginalBytes
        $patchedHash = Get-BytesHash (New-PatchedBytes $original)
        if ($currentHash -ne $patchedHash) { throw 'Refusing to overwrite an unknown executable (possibly a Steam update).' }
        Replace-GameExecutable $original $patchedHash $OriginalHash
        Write-Host 'Original executable restored. Your custom CSV and backup were kept.'
    }
}

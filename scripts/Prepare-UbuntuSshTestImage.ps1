#requires -Version 7.3
# Offline preparation only. The caller verifies the pinned source digest before invoking this helper.
function Write-UbuntuSshTestImage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$ProvisionId
    )
    if (Test-Path -LiteralPath $Destination) { throw 'The derived image already exists; refusing to overwrite it.' }
    $sourceStream = [IO.File]::OpenRead($Source)
    $inputStream = $null; $outputStream = $null; $writer = $null
    try {
        $header = [byte[]]::new(512)
        $read = $sourceStream.Read($header, 0, $header.Length)
        $sourceStream.Position = 0
        if ($read -ge 2 -and $header[0] -eq 31 -and $header[1] -eq 139) {
            $inputStream = [IO.Compression.GZipStream]::new($sourceStream, [IO.Compression.CompressionMode]::Decompress, $true)
        } elseif ($read -eq 512 -and [Text.Encoding]::ASCII.GetString($header, 257, 5) -eq 'ustar') {
            $inputStream = $sourceStream
        } else { throw 'Unsupported image archive format; only gzip or plain POSIX tar is accepted.' }

        $files = @{
            'etc/wsl.conf' = @"
[boot]
systemd=false
[automount]
enabled=false
[interop]
enabled=false
appendWindowsPath=false
[network]
hostname=sshbay-ssh-test
"@
            'etc/sshbay-ssh-test' = "$ProvisionId`n"
            'usr/sbin/policy-rc.d' = "#!/bin/sh`nexit 101`n"
        }
        $masks = @('apt-daily.timer','apt-daily.service','apt-daily-upgrade.timer',
            'apt-daily-upgrade.service','unattended-upgrades.service','ssh.service','ssh.socket',
            'systemd-networkd.service','systemd-networkd.socket','NetworkManager.service',
            'systemd-resolved.service','systemd-timesyncd.service')
        $outputStream = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        if (-not ('Sshbay.TestPreparation.RawTarCopy' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
namespace Sshbay.TestPreparation {
public static class RawTarCopy {
    public static long CopyEntries(Stream input, Stream output, long limit) {
        var header = new byte[512];
        var buffer = new byte[65536];
        long? paxSize = null; bool pendingMetadata = false; int entries = 0;
        while (true) {
            ReadExactly(input, header, 512);
            if (Zero(header)) {
                ReadExactly(input, header, 512);
                if (!Zero(header) || pendingMetadata) throw new InvalidDataException("Invalid tar end-of-archive state.");
                int tail;
                while ((tail = input.Read(buffer, 0, buffer.Length)) != 0)
                    for (int i = 0; i < tail; i++) if (buffer[i] != 0) throw new InvalidDataException("Unsupported nonzero tar trailer.");
                return output.Position;
            }
            if (++entries > 1000000) throw new InvalidDataException("Tar entry count limit exceeded.");
            long expected = Number(header, 148, 8, 1000000);
            long actual = 0;
            for (int i = 0; i < 512; i++) actual += i >= 148 && i < 156 ? 32 : header[i];
            if (actual != expected) throw new InvalidDataException("Invalid tar header checksum.");
            byte type = header[156];
            if (type == (byte)'g') throw new InvalidDataException("Global PAX state is unsupported for an appended test overlay.");
            if (type == (byte)'S') throw new InvalidDataException("Sparse tar entries are unsupported.");
            bool metadata = type == (byte)'x' || type == (byte)'L' || type == (byte)'K';
            if (!metadata && type != 0 && (type < (byte)'0' || type > (byte)'7')) throw new InvalidDataException("Unsupported tar entry type.");
            long size = Number(header, 124, 12, limit);
            if (!metadata && paxSize.HasValue) size = paxSize.Value;
            long padded = checked((size + 511) / 512 * 512);
            if (output.Position > limit - 512 - padded) throw new InvalidDataException("Derived tar size limit exceeded.");
            output.Write(header, 0, header.Length);
            if (type == (byte)'x') {
                if (size > 1048576) throw new InvalidDataException("PAX metadata limit exceeded.");
                var body = new byte[(int)size];
                ReadExactly(input, body, body.Length); output.Write(body, 0, body.Length);
                ParsePax(body, ref paxSize, limit);
                Copy(input, output, padded - size, buffer);
            } else Copy(input, output, padded, buffer);
            if (metadata) pendingMetadata = true;
            else { pendingMetadata = false; paxSize = null; }
        }
    }
    private static void ParsePax(byte[] body, ref long? size, long limit) {
        int offset = 0;
        while (offset < body.Length) {
            int space = offset;
            while (space < body.Length && body[space] >= (byte)'0' && body[space] <= (byte)'9') space++;
            if (space == offset || space >= body.Length || body[space] != (byte)' ') throw new InvalidDataException("Invalid PAX record length.");
            if (!int.TryParse(Encoding.ASCII.GetString(body, offset, space - offset), out int length) || length <= space - offset + 2 || length > body.Length - offset)
                throw new InvalidDataException("Invalid PAX record extent.");
            int end = offset + length;
            if (body[end - 1] != (byte)'\n') throw new InvalidDataException("Invalid PAX record terminator.");
            int equals = space + 1;
            while (equals < end - 1 && body[equals] != (byte)'=') equals++;
            if (equals == space + 1 || equals >= end - 1) throw new InvalidDataException("Invalid PAX key.");
            string key = Encoding.ASCII.GetString(body, space + 1, equals - space - 1);
            if (key.StartsWith("GNU.sparse.", StringComparison.Ordinal)) throw new InvalidDataException("Sparse PAX entries are unsupported.");
            if (key == "size") {
                long value = 0;
                for (int i = equals + 1; i < end - 1; i++) {
                    int digit = body[i] - (byte)'0';
                    if (digit < 0 || digit > 9 || value > (limit - digit) / 10) throw new InvalidDataException("Invalid PAX size.");
                    value = value * 10 + digit;
                }
                size = value;
            }
            // Every other value, including binary security.capability, is kept opaque and byte exact.
            offset = end;
        }
    }
    private static long Number(byte[] data, int offset, int count, long limit) {
        long value = 0;
        if ((data[offset] & 128) != 0) {
            if ((data[offset] & 64) != 0) throw new InvalidDataException("Negative base-256 tar number.");
            value = data[offset] & 127;
            for (int i = 1; i < count; i++) {
                if (value > (limit - data[offset + i]) / 256) throw new InvalidDataException("Tar number exceeds its limit.");
                value = value * 256 + data[offset + i];
            }
            return value;
        }
        bool ended = false;
        for (int i = offset; i < offset + count; i++) {
            byte digit = data[i];
            if (digit == 0 || digit == 32) { if (value != 0) ended = true; continue; }
            if (ended || digit < (byte)'0' || digit > (byte)'7' || value > (limit - (digit - (byte)'0')) / 8)
                throw new InvalidDataException("Invalid octal tar number.");
            value = value * 8 + digit - (byte)'0';
        }
        return value;
    }
    private static bool Zero(byte[] block) { foreach (byte value in block) if (value != 0) return false; return true; }
    private static void ReadExactly(Stream input, byte[] bytes, int count) {
        int total = 0;
        while (total < count) { int read = input.Read(bytes, total, count - total); if (read == 0) throw new EndOfStreamException("Truncated tar archive."); total += read; }
    }
    private static void Copy(Stream input, Stream output, long remaining, byte[] buffer) {
        while (remaining > 0) { int size = (int)Math.Min(buffer.Length, remaining); ReadExactly(input, buffer, size); output.Write(buffer, 0, size); remaining -= size; }
    }
}}
'@
        }
        $originalBytes = [Sshbay.TestPreparation.RawTarCopy]::CopyEntries($inputStream, $outputStream, (4GB - 1MB))
        # Only new overlay entries are encoded. Existing archive headers, bodies and binary xattrs stay byte exact.
        $writer = [System.Formats.Tar.TarWriter]::new($outputStream, [System.Formats.Tar.TarEntryFormat]::Pax, $true)
        foreach ($name in $files.Keys) {
            $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $name)
            $entry.Mode = [IO.UnixFileMode]$(if ($name -eq 'usr/sbin/policy-rc.d') { 493 } else { 420 })
            $entry.Uid = 0; $entry.Gid = 0; $entry.ModificationTime = [DateTimeOffset]::UnixEpoch
            $entry.DataStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($files[$name]))
            try { $writer.WriteEntry($entry) } finally { $entry.DataStream.Dispose() }
        }
        foreach ($unit in $masks) {
            $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::SymbolicLink, 'etc/systemd/system/' + $unit)
            $entry.LinkName = '/dev/null'; $entry.Mode = [IO.UnixFileMode]511
            $entry.Uid = 0; $entry.Gid = 0; $entry.ModificationTime = [DateTimeOffset]::UnixEpoch
            $writer.WriteEntry($entry)
        }
    } finally {
        if ($writer) { $writer.Dispose() }
        if ($outputStream) { $outputStream.Dispose() }
        if ($inputStream -and $inputStream -ne $sourceStream) { $inputStream.Dispose() }
        $sourceStream.Dispose()
    }
}

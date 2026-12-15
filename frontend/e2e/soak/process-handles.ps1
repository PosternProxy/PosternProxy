# Reports a process's working set and open handles, with the handles counted by
# object type, so thread handles can be told apart from files and sockets.
# Read-only: at most one handle per type is duplicated, to learn the type's name.
param([Parameter(Mandatory)][int]$ProcessId)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class ProcessHandles
{
    const int ProcessHandleInformation = 51;
    const int ObjectTypeInformation = 2;
    const int InfoLengthMismatch = unchecked((int)0xC0000004);
    const uint SameAccess = 2;

    [StructLayout(LayoutKind.Sequential)]
    struct Entry
    {
        public IntPtr Handle; public IntPtr HandleCount; public IntPtr PointerCount;
        public uint Access; public uint TypeIndex; public uint Attributes; public uint Reserved;
    }

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr process, int kind, IntPtr buffer, int length, out int needed);
    [DllImport("ntdll.dll")]
    static extern int NtQueryObject(IntPtr handle, int kind, IntPtr buffer, int length, out int needed);
    [DllImport("kernel32.dll")]
    static extern bool DuplicateHandle(IntPtr source, IntPtr handle, IntPtr target, out IntPtr copy, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    public static Dictionary<string, int> Count(IntPtr process)
    {
        var counts = new Dictionary<string, int>();
        var names = new Dictionary<uint, string>();
        int length = 1 << 16, needed, status;
        IntPtr buffer = Marshal.AllocHGlobal(length);
        while ((status = NtQueryInformationProcess(process, ProcessHandleInformation, buffer, length, out needed)) == InfoLengthMismatch)
        {
            Marshal.FreeHGlobal(buffer);
            length = Math.Max(length * 2, needed);
            buffer = Marshal.AllocHGlobal(length);
        }
        if (status != 0) throw new InvalidOperationException("handle query failed: 0x" + status.ToString("x8"));
        long total = Marshal.ReadIntPtr(buffer).ToInt64();
        for (long i = 0; i < total; i++)
        {
            var at = new IntPtr(buffer.ToInt64() + 2 * IntPtr.Size + i * Marshal.SizeOf(typeof(Entry)));
            var entry = (Entry)Marshal.PtrToStructure(at, typeof(Entry));
            string name;
            if (!names.TryGetValue(entry.TypeIndex, out name))
            {
                // Some types refuse duplication; those keep their index as a name.
                name = TypeName(process, entry.Handle) ?? "type" + entry.TypeIndex;
                names[entry.TypeIndex] = name;
            }
            int seen;
            counts.TryGetValue(name, out seen);
            counts[name] = seen + 1;
        }
        Marshal.FreeHGlobal(buffer);
        return counts;
    }

    static string TypeName(IntPtr process, IntPtr handle)
    {
        IntPtr copy;
        if (!DuplicateHandle(process, handle, GetCurrentProcess(), out copy, 0, false, SameAccess)) return null;
        IntPtr buffer = Marshal.AllocHGlobal(4096);
        try
        {
            int needed;
            if (NtQueryObject(copy, ObjectTypeInformation, buffer, 4096, out needed) != 0) return null;
            return Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, IntPtr.Size), Marshal.ReadInt16(buffer) / 2);
        }
        finally { Marshal.FreeHGlobal(buffer); CloseHandle(copy); }
    }
}
'@
$process = Get-Process -Id $ProcessId
$types = [ProcessHandles]::Count($process.Handle)
$total = 0
foreach ($count in $types.Values) { $total += $count }
@{ rssBytes = $process.WorkingSet64; handles = $total; threadHandles = [int]$types['Thread']; handleTypes = $types } |
  ConvertTo-Json -Compress

# WScript.Shell can pass paths through ANSI. Keep disk names and arguments
# UTF-16 at the shell-link boundary, on both Windows architectures.
function Invoke-BezShortcutTypeCompilation([scriptblock]$Compile) {
 # Windows PowerShell 5 resolves framework references from its process
 # directory. The NSIS extraction directory has unrelated plugin DLLs.
 $previous=[Environment]::CurrentDirectory
 Push-Location -LiteralPath $PSHOME
 try {
  [Environment]::CurrentDirectory=$PSHOME
  & $Compile
 }finally{
  [Environment]::CurrentDirectory=$previous
  Pop-Location
 }
}
function Initialize-BezShellLink {
 if('BezShellLink' -as [type]){return}
 Invoke-BezShortcutTypeCompilation {
 Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

public static class BezShellLink {
    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink { }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"),
        InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLinkW {
        // Keep the native vtable order, including methods we do not call.
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int length, IntPtr findData, uint flags);
        void GetIDList(out IntPtr list);
        void SetIDList(IntPtr list);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder description, int length);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string description);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder directory, int length);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string directory);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder arguments, int length);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotkey(out ushort hotkey);
        void SetHotkey(ushort hotkey);
        void GetShowCmd(out int showCommand);
        void SetShowCmd(int showCommand);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder icon, int length, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string icon, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string path);
    }

    public sealed class Contents {
        public string TargetPath { get; set; }
        public string Arguments { get; set; }
        public string WorkingDirectory { get; set; }
        public string IconLocation { get; set; }
    }

    public static void Save(string file, string target, string arguments, string directory) {
        Save(file, target, arguments, directory, null);
    }

    public static void Save(string file, string target, string arguments, string directory, string icon) {
        object item = new ShellLink();
        try {
            var link = (IShellLinkW)item;
            link.SetPath(target);
            link.SetArguments(arguments);
            link.SetWorkingDirectory(directory);
            link.SetShowCmd(7);
            if (!string.IsNullOrEmpty(icon)) {
                link.SetIconLocation(icon, 0);
            }
            ((IPersistFile)item).Save(file, true);
        } finally {
            Marshal.FinalReleaseComObject(item);
        }
    }

    public static Contents Read(string file) {
        object item = new ShellLink();
        try {
            ((IPersistFile)item).Load(file, 0); // STGM_READ
            var link = (IShellLinkW)item;
            var target = new StringBuilder(32768);
            var arguments = new StringBuilder(32768);
            var directory = new StringBuilder(32768);
            var icon = new StringBuilder(32768);
            int iconIndex;
            link.GetPath(target, target.Capacity, IntPtr.Zero, 4); // SLGP_RAWPATH
            link.GetArguments(arguments, arguments.Capacity);
            link.GetWorkingDirectory(directory, directory.Capacity);
            link.GetIconLocation(icon, icon.Capacity, out iconIndex);
            return new Contents { TargetPath=target.ToString(), Arguments=arguments.ToString(), WorkingDirectory=directory.ToString(), IconLocation=icon.ToString() };
        } finally {
            Marshal.FinalReleaseComObject(item);
        }
    }
}
'@
 }
}

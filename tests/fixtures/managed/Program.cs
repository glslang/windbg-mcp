using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace WindbgMcpManagedFixture
{
    sealed class RootedObject
    {
        internal readonly string Marker;
        internal readonly object Child;

        internal RootedObject(string marker, object child)
        {
            Marker = marker;
            Child = child;
        }
    }

    static class Program
    {
        static readonly RootedObject Root =
            new RootedObject("windbg-mcp-managed-root", new byte[4096]);

        [DllImport("dbghelp.dll", SetLastError = true)]
        static extern bool MiniDumpWriteDump(
            IntPtr process,
            uint processId,
            IntPtr file,
            int dumpType,
            IntPtr exception,
            IntPtr userStream,
            IntPtr callback);

        static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "wait")
                return EnterManagedFrames(null, false);
            if (args.Length == 2 && args[0] == "dump-full")
                return EnterManagedFrames(args[1], true);
            if (args.Length == 2 && args[0] == "dump-small")
                return EnterManagedFrames(args[1], false);

            Console.Error.WriteLine(
                "usage: ManagedFixture wait | dump-full <path> | dump-small <path>");
            return 2;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static int EnterManagedFrames(string dumpPath, bool full)
        {
            // Reading the field before the throw defeats `beforefieldinit`: without this, the
            // JIT is allowed to defer the static initializer until the KeepAlive *after* the
            // dump, leaving the fixture object absent from the capture it is meant to test.
            return ThrowAndHold(dumpPath, full, Root);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static int ThrowAndHold(string dumpPath, bool full, RootedObject root)
        {
            try
            {
                ThrowFixtureException();
            }
            catch (InvalidOperationException exception)
            {
                Console.WriteLine("ready");
                Console.Out.Flush();

                int result;
                if (dumpPath == null)
                {
                    Console.In.ReadLine();
                    result = 0;
                }
                else
                {
                    result = WriteDump(dumpPath, full);
                }

                GC.KeepAlive(exception);
                GC.KeepAlive(root);
                return result;
            }
            return 3;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowFixtureException()
        {
            throw new InvalidOperationException("windbg-mcp managed fixture exception");
        }

        static int WriteDump(string path, bool full)
        {
            using (FileStream file = new FileStream(path, FileMode.Create, FileAccess.ReadWrite))
            {
                Process self = Process.GetCurrentProcess();
                const int WithFullMemory = 0x2;
                const int WithHandleData = 0x4;
                const int WithFullMemoryInfo = 0x800;
                const int WithThreadInfo = 0x1000;
                int dumpType = full
                    ? WithFullMemory | WithHandleData | WithFullMemoryInfo | WithThreadInfo
                    : 0;
                bool ok = MiniDumpWriteDump(
                    self.Handle,
                    (uint)self.Id,
                    file.SafeFileHandle.DangerousGetHandle(),
                    dumpType,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero);
                if (!ok)
                {
                    Console.Error.WriteLine(
                        "MiniDumpWriteDump failed: " + Marshal.GetLastWin32Error());
                    return 1;
                }
            }
            return 0;
        }
    }
}

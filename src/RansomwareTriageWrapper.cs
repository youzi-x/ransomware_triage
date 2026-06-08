using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

internal static class RansomwareTriageWrapper
{
    private const string ResourceName = "ransomware_triage.ps1";

    private static int Main(string[] args)
    {
        try
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "RansomwareTriageCollector");
            Directory.CreateDirectory(tempDir);

            string scriptPath = Path.Combine(tempDir, "ransomware_triage.ps1");
            ExtractEmbeddedScript(scriptPath);

            string powershellPath = FindPowerShell();
            if (String.IsNullOrEmpty(powershellPath))
            {
                Console.Error.WriteLine("Unable to find Windows PowerShell.");
                return 2;
            }

            string psArgs = "-NoProfile -ExecutionPolicy Bypass -File " + QuoteArgument(scriptPath);
            for (int i = 0; i < args.Length; i++)
            {
                psArgs += " " + QuoteArgument(args[i]);
            }

            Console.WriteLine("Ransomware Triage Collector");
            Console.WriteLine("Embedded script: " + scriptPath);
            Console.WriteLine("Starting PowerShell collector...");
            Console.WriteLine();

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = powershellPath;
            startInfo.Arguments = psArgs;
            startInfo.WorkingDirectory = Environment.CurrentDirectory;
            startInfo.UseShellExecute = false;
            startInfo.CreateNoWindow = false;

            using (Process process = Process.Start(startInfo))
            {
                if (process == null)
                {
                    Console.Error.WriteLine("Failed to start PowerShell.");
                    return 3;
                }

                process.WaitForExit();
                return process.ExitCode;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Collector wrapper failed:");
            Console.Error.WriteLine(ex.ToString());
            return 1;
        }
    }

    private static void ExtractEmbeddedScript(string scriptPath)
    {
        Assembly assembly = Assembly.GetExecutingAssembly();
        using (Stream input = assembly.GetManifestResourceStream(ResourceName))
        {
            if (input == null)
            {
                throw new InvalidOperationException("Embedded resource not found: " + ResourceName);
            }

            using (FileStream output = new FileStream(scriptPath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                byte[] buffer = new byte[81920];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    output.Write(buffer, 0, read);
                }
            }
        }
    }

    private static string FindPowerShell()
    {
        string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
        if (!String.IsNullOrEmpty(systemRoot))
        {
            string candidate = Path.Combine(systemRoot, @"System32\WindowsPowerShell\v1.0\powershell.exe");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return "powershell.exe";
    }

    private static string QuoteArgument(string value)
    {
        if (value == null)
        {
            return "\"\"";
        }

        bool needsQuotes = value.Length == 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (Char.IsWhiteSpace(c) || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }

        if (!needsQuotes)
        {
            return value;
        }

        StringBuilder builder = new StringBuilder();
        builder.Append('"');

        int backslashes = 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\')
            {
                backslashes++;
                continue;
            }

            if (c == '"')
            {
                AppendRepeated(builder, '\\', backslashes * 2 + 1);
                builder.Append('"');
                backslashes = 0;
                continue;
            }

            AppendRepeated(builder, '\\', backslashes);
            backslashes = 0;
            builder.Append(c);
        }

        AppendRepeated(builder, '\\', backslashes * 2);
        builder.Append('"');
        return builder.ToString();
    }

    private static void AppendRepeated(StringBuilder builder, char value, int count)
    {
        for (int i = 0; i < count; i++)
        {
            builder.Append(value);
        }
    }
}


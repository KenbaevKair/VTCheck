// VTCheck: следит за папкой «Загрузки» и проверяет новые файлы по базе VirusTotal.
// Отправляет только отпечаток файла (SHA-256). Программу или архив загружает целиком, только если пользователь согласился.
// Библиотеки: только .NET Framework 4.8 из состава Windows. Сборка: build.cmd. Слежение и очередь: Watcher.cs, запросы: Core.cs.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

// Без этой отметки .NET включает правила версии 4.0, где пути длиннее 260 знаков запрещены
[assembly: TargetFramework(".NETFramework,Version=v4.8")]
[assembly: AssemblyTitle("VTCheck — проверка загрузок по VirusTotal")]
[assembly: AssemblyVersion("1.0.0.0")]

namespace VTCheck
{
    // Настройки запуска. Все параметры, кроме /remove, нужны только для тестов.
    sealed class Options
    {
        public string Folder, Data = AppDomain.CurrentDomain.BaseDirectory, Api = VtClient.DefaultApi;
        public double Interval = 15.5;   // секунд между запросами: не больше 4 в минуту
        public double Retry;             // секунд до повтора после сбоя, 0 — обычные паузы
        public bool Quiet, Remove;       // Quiet — писать сообщения в журнал вместо окон

        // Разбирает параметры вида /имя=значение
        public Options(string[] args)
        {
            foreach (string a in args)
            {
                int eq = a.IndexOf('=');
                string name = eq < 0 ? a : a.Substring(0, eq), value = eq < 0 ? "" : a.Substring(eq + 1);
                switch (name.ToLowerInvariant())
                {
                    case "/folder": Folder = value; break;
                    case "/data": Data = value; break;
                    case "/api": Api = value; break;
                    case "/interval": Interval = double.Parse(value, System.Globalization.CultureInfo.InvariantCulture); break;
                    case "/retry": Retry = double.Parse(value, System.Globalization.CultureInfo.InvariantCulture); break;
                    case "/quiet": Quiet = true; break;
                    case "/remove": Remove = true; break;
                }
            }
        }

        // Папка для слежения. «Загрузки» могут переехать, пока программа работает, поэтому адрес каждый раз уточняется у Windows.
        public string CurrentFolder() { return Folder ?? Native.DownloadsFolder(); }
    }

    static class Program
    {
        // Точка входа: удаление, запрос ключа при первом запуске, затем работа в трее
        [STAThread]
        static int Main(string[] args)
        {
            var options = new Options(args);
            Application.EnableVisualStyles();
            if (options.Remove) { Setup.Remove(options); return 0; }

            // Вторая копия программы завершается сразу
            bool first = false;
            string id = Regex.Replace(options.Data.TrimEnd('\\').ToLowerInvariant(), "\\W", "_");
            Mutex mutex = null;
            try { mutex = new Mutex(true, "Local\\VTCheck-" + id, out first); }
            catch (UnauthorizedAccessException) { }   // первая копия запущена от имени администратора
            using (mutex)
            {
                if (!first)
                {
                    if (!options.Quiet) MessageBox.Show("VTCheck уже работает: значок щита рядом с часами, возможно, под стрелкой.", "VTCheck");
                    return 0;
                }
                var store = new Store(options.Data);
                // Ошибка в окне или меню попадает в журнал и не останавливает слежение
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e) { store.Log("Сбой в окне: " + e.Exception); };
                AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { store.Log("Сбой, программа закрыта: " + e.ExceptionObject); };
                string key = Setup.LoadKey(options);
                if (key == null)
                {
                    if (options.Quiet) { store.Log("Ключ не найден"); return 1; }
                    key = Setup.AskKey(options, store);
                    if (key == null) return 1;
                    try { Setup.EnableAutostart(); }
                    catch (Exception e) { store.Log("Автозапуск не включён: " + e.Message); MessageBox.Show("Не удалось включить автозапуск. VTCheck работает, но после перезагрузки его придётся запускать самому.", "VTCheck"); }
                }
                // Игры и остальные программы получают процессор раньше
                using (Process me = Process.GetCurrentProcess()) me.PriorityClass = ProcessPriorityClass.BelowNormal;
                using (var app = new Watcher(options, store, key)) Application.Run(app);
                GC.KeepAlive(mutex);
                return 0;
            }
        }
    }

    // Функции Windows, которых нет в .NET
    static class Native
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
        static extern void SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
        [DllImport("kernel32.dll")]
        static extern bool SetProcessWorkingSetSize(IntPtr process, IntPtr min, IntPtr max);

        // Находит «Загрузки», даже если пользователь перенёс их на другой диск
        public static string DownloadsFolder()
        {
            IntPtr p;
            SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out p);
            try { return Marshal.PtrToStringUni(p); } finally { Marshal.FreeCoTaskMem(p); }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation info);
        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct FileInformation { public uint Attributes; public long Created, Accessed, Written; public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }

        // Возвращает номер папки на диске или null, если её нет. У папки, созданной заново под тем же именем, номер другой.
        public static string FolderId(string path)
        {
            // Доступ 0, общий доступ для всех, открыть существующее, разрешить папки
            using (SafeFileHandle h = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
            {
                FileInformation i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i) || (i.Attributes & 0x10) == 0) return null;
                return i.Volume + "-" + i.IndexHigh + "-" + i.IndexLow;
            }
        }

        // Собирает мусор и отдаёт Windows память, которая в ожидании не нужна
        public static void TrimMemory()
        {
            GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
            using (Process me = Process.GetCurrentProcess()) SetProcessWorkingSetSize(me.Handle, (IntPtr)(-1), (IntPtr)(-1));
        }
    }

    // Ключ, автозапуск и удаление
    static class Setup
    {
        // Отпечаток безвредного тестового файла EICAR: он всегда есть в базе, поэтому верный ключ получает отчёт
        const string Eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

        static string KeyFile(Options o) { return Path.Combine(o.Data, "key.dat"); }
        static string Shortcut { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "VTCheck.lnk"); } }

        // Читает ключ. Он зашифрован средствами Windows и открывается только под этой учётной записью на этом ПК.
        public static string LoadKey(Options o)
        {
            try { return Encoding.ASCII.GetString(ProtectedData.Unprotect(File.ReadAllBytes(KeyFile(o)), null, DataProtectionScope.CurrentUser)); }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (CryptographicException) { return null; }
        }

        public static void SaveKey(Options o, string key)
        {
            File.WriteAllBytes(KeyFile(o), ProtectedData.Protect(Encoding.ASCII.GetBytes(key), null, DataProtectionScope.CurrentUser));
        }

        // Показывает окно ввода ключа, пока VirusTotal не примет ключ или пользователь не откажется
        public static string AskKey(Options o, Store store)
        {
            using (var form = new Form { Text = "VTCheck", ClientSize = new Size(470, 190), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterScreen, Font = SystemFonts.MessageBoxFont })
            {
                var text = new Label { Bounds = new Rectangle(14, 12, 442, 66), Text = "Нужен бесплатный ключ VirusTotal.\n1. Зарегистрируйся на сайте и подтверди почту.\n2. Открой страницу ключа, скопируй его и вставь сюда." };
                var link = new LinkLabel { Bounds = new Rectangle(14, 78, 442, 20), Text = "Открыть страницу ключа" };
                var box = new TextBox { Bounds = new Rectangle(14, 102, 442, 24), UseSystemPasswordChar = true, MaxLength = 100 };
                var info = new Label { Bounds = new Rectangle(14, 130, 300, 50), ForeColor = Color.Firebrick };
                var ok = new Button { Bounds = new Rectangle(336, 148, 120, 30), Text = "Включить" };
                link.LinkClicked += delegate
                {
                    try { Process.Start("https://www.virustotal.com/gui/my-apikey"); }
                    catch (System.ComponentModel.Win32Exception) { info.Text = "Браузер не открылся. Зайди на virustotal.com/gui/my-apikey сам."; }
                };
                string accepted = null;
                ok.Click += delegate
                {
                    string key = box.Text.Trim();
                    if (!Regex.IsMatch(key, "^[0-9a-fA-F]{64}$")) { info.Text = "Это не похоже на ключ: в нём 64 знака, цифры и буквы от a до f."; return; }
                    ok.Enabled = false; info.Text = "Проверяю ключ..."; form.Update();
                    Verdict v;
                    using (var stop = new ManualResetEvent(false)) v = new VtClient(key, store, o.Api, 0, stop).CheckHash(Eicar);
                    ok.Enabled = true;
                    if (v.Status == Status.Malicious) { SaveKey(o, key); accepted = key; form.Close(); }
                    else info.Text = v.Status == Status.BadKey ? "VirusTotal не принял этот ключ. Скопируй его целиком." : "Проверить ключ не вышло. Проверь интернет и нажми ещё раз.";
                };
                form.AcceptButton = ok;
                form.Controls.AddRange(new Control[] { text, link, box, info, ok });
                form.ShowDialog();
                return accepted;
            }
        }

        // Кладёт ярлык в папку автозагрузки: его видно в Диспетчере задач и легко выключить
        public static void EnableAutostart()
        {
            object shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            object link = shell.GetType().InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { Shortcut });
            Type t = link.GetType();
            t.InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { Application.ExecutablePath });
            t.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, link, new object[] { AppDomain.CurrentDomain.BaseDirectory });
            t.InvokeMember("Description", BindingFlags.SetProperty, null, link, new object[] { "Проверка скачанных файлов по базе VirusTotal" });
            t.InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
            Marshal.FinalReleaseComObject(link); Marshal.FinalReleaseComObject(shell);
        }

        // Останавливает программу, убирает автозапуск и стирает ключ
        public static void Remove(Options o)
        {
            foreach (Process p in Process.GetProcessesByName("VTCheck"))
                using (p)
                {
                    try { if (p.Id != Process.GetCurrentProcess().Id && string.Equals(p.MainModule.FileName, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(5000); } }
                    catch (InvalidOperationException) { }            // уже завершилась
                    catch (System.ComponentModel.Win32Exception) { } // чужая программа с тем же именем
                }
            File.Delete(Shortcut);
            File.Delete(KeyFile(o));
            if (!o.Quiet) MessageBox.Show("VTCheck остановлен, автозапуск и ключ удалены. Папку VTCheck теперь можно удалить.", "VTCheck");
        }
    }
}

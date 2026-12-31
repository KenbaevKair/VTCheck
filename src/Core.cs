// Логика VTCheck без интерфейса: определение типа файла, лимиты и обращение к VirusTotal API v3.
// Библиотеки: только .NET Framework 4.8 из состава Windows.
// Документация API: https://docs.virustotal.com/reference/file-info и https://docs.virustotal.com/reference/files-scan
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VTCheck
{
    // Skip — не проверять вовсе, Media — проверять, только если внутри оказалась программа
    public enum FileKind { Skip, Program, Archive, Document, Media }

    public enum Status { Clean, Suspicious, Malicious, Unknown, TooLarge, Pending, BadKey, MinuteLimit, DayLimit, NoConnection }

    // Время с запуска программы. Перевод системных часов на него не влияет, поэтому паузы не растягиваются.
    public static class Clock
    {
        static readonly Stopwatch watch = Stopwatch.StartNew();
        public static TimeSpan Now { get { return watch.Elapsed; } }
    }

    // Итог проверки одного файла
    public sealed class Verdict
    {
        public Status Status;
        public string Hash = "";
        public int Bad;     // сколько антивирусов сработало
        public int Total;   // сколько антивирусов ответило

        public Verdict(Status status, string hash) { Status = status; Hash = hash; }

        // Проблема временная: файл нужно проверить ещё раз позже
        public bool Failed
        {
            get { return Status == Status.BadKey || Status == Status.MinuteLimit || Status == Status.DayLimit || Status == Status.NoConnection; }
        }
    }

    // Сведения о файлах на диске
    public static class Files
    {
        static readonly HashSet<string> Temporary = Set(".crdownload .opdownload .part .partial .download .tmp .!ut");
        static readonly HashSet<string> Programs = Set(".exe .msi .msp .msix .msixbundle .appx .appxbundle .application .bat .cmd .com .pif .scr .cpl .ps1 .psm1 .vbs .vbe .js .jse .wsf .ws .wsh .sct .hta .chm .jar .jnlp .py .pyw .lnk .reg .inf .apk .xapk .apks .apkm .iso .img .vhd .vhdx");
        static readonly HashSet<string> Archives = Set(".zip .rar .7z .tar .gz .tgz .bz2 .xz .zst .cab .ace .arj .lzh .wim .001");
        static readonly HashSet<string> Medias = Set(".jpg .jpeg .png .gif .webp .bmp .heic .tif .tiff .psd .ico .mp4 .mkv .avi .mov .webm .mp3 .wav .ogg .oga .opus .flac .m4a .ttf .otf .txt");

        // Собирает набор расширений без учёта регистра
        static HashSet<string> Set(string list) { return new HashSet<string>(list.Split(' '), StringComparer.OrdinalIgnoreCase); }

        // Windows открывает пути длиннее 260 знаков только с приставкой \\?\
        public static string Long(string path)
        {
            if (path.Length < 240 || path.StartsWith(@"\\?\")) return path;
            return path.StartsWith(@"\\") ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
        }

        // Убирает приставку, чтобы один и тот же файл всегда назывался одинаково
        static string Short(string path)
        {
            if (path.StartsWith(@"\\?\UNC\")) return @"\\" + path.Substring(8);
            return path.StartsWith(@"\\?\") ? path.Substring(4) : path;
        }

        // По одному имени видно, что это программа или архив
        public static bool IsImportantName(string path)
        {
            string ext = Path.GetExtension(path);
            return Programs.Contains(ext) || Archives.Contains(ext);
        }

        // Определяет тип файла по имени и первым двум байтам
        public static FileKind KindOf(string path)
        {
            string name = Path.GetFileName(path), ext = Path.GetExtension(path);
            // Недокачанные файлы, временные файлы Office и служебные файлы Windows
            if (Temporary.Contains(ext) || name.StartsWith("~$") || name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) || name.Equals("thumbs.db", StringComparison.OrdinalIgnoreCase)) return FileKind.Skip;
            if (Programs.Contains(ext)) return FileKind.Program;
            if (Archives.Contains(ext)) return FileKind.Archive;
            // Программа, переименованная под картинку или документ. Библиотеки .dll приходят пачками из архивов, а сам архив проверяется отдельно.
            if (!ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) && HasProgramHeader(path)) return FileKind.Program;
            return Medias.Contains(ext) ? FileKind.Media : FileKind.Document;
        }

        // Все программы Windows начинаются с букв MZ, как бы файл ни назывался
        static bool HasProgramHeader(string path)
        {
            try
            {
                using (var f = new FileStream(Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16))
                    return f.ReadByte() == 'M' && f.ReadByte() == 'Z';
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        // Файл докачан, когда ни одна программа не держит его открытым на запись
        public static bool IsReady(string path)
        {
            try { using (new FileStream(Long(path), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 16)) return true; }
            catch (IOException) { return false; }
        }

        // Считает SHA-256 по частям, поэтому размер файла на память не влияет. SHA256Cng использует быструю реализацию Windows.
        public static string Sha256(string path)
        {
            using (var f = new FileStream(Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
            using (var sha = new SHA256Cng())
                return BitConverter.ToString(sha.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
        }

        // Обходит папку со всеми вложенными и пропускает то, что прочитать нельзя или что исчезло по дороге
        public static IEnumerable<string> Walk(string folder)
        {
            var stack = new Stack<string>();
            stack.Push(folder);
            while (stack.Count > 0)
            {
                string dir = Long(stack.Pop());
                string[] files;
                try
                {
                    files = Directory.GetFiles(dir);
                    foreach (string d in Directory.GetDirectories(dir))
                        // Ссылки на другие папки не раскрываются: они могут вести по кругу
                        if ((new DirectoryInfo(Long(d)).Attributes & FileAttributes.ReparsePoint) == 0) stack.Push(Short(d));
                }
                catch (IOException) { continue; }
                catch (UnauthorizedAccessException) { continue; }
                foreach (string f in files) yield return Short(f);
            }
        }
    }

    // Журнал, счётчик запросов и список ожидающих файлов. Всё хранится в папке программы.
    public sealed class Store
    {
        readonly string log, state;
        readonly object gate = new object();
        public string Day = "";
        public int Count;
        public DateTime LastSeen = DateTime.UtcNow;   // файлы новее этого времени при запуске проверяются как пропущенные
        public string[] Pending = new string[0];      // файлы, которые не успели провериться

        public string LogPath { get { return log; } }

        // Читает state.txt: в первой строке день, счётчик и время, в остальных — пути ожидающих файлов
        public Store(string folder)
        {
            log = Path.Combine(folder, "vtcheck.log");
            state = Path.Combine(folder, "state.txt");
            try
            {
                if (!File.Exists(state)) return;
                string[] lines = File.ReadAllLines(state), p = lines[0].Split('|');
                int count = int.Parse(p[1]);
                var seen = new DateTime(long.Parse(p[2]), DateTimeKind.Utc);
                Day = p[0]; Count = Math.Max(0, count);
                // Время из будущего остаётся после перевода часов и скрыло бы все новые файлы
                if (seen < LastSeen) LastSeen = seen;
                Pending = new List<string>(lines).GetRange(1, lines.Length - 1).FindAll(s => s.Length > 0).ToArray();
            }
            catch (Exception e) { Log("Файл состояния повреждён, счётчик начат заново: " + e.Message); }
        }

        // Сохраняет счётчик, время и очередь, чтобы они пережили перезагрузку
        public void Save()
        {
            lock (gate)
            {
                try { File.WriteAllText(state, Day + "|" + Count + "|" + LastSeen.Ticks + "\r\n" + string.Join("\r\n", Pending), Encoding.UTF8); }
                catch (IOException) { }                  // файл занят или диск полон: проверка файлов важнее
                catch (UnauthorizedAccessException) { }
            }
        }

        // Пишет строку в журнал. При размере больше 1 МБ старый журнал заменяет предыдущую копию.
        public void Log(string text)
        {
            lock (gate)
            {
                try
                {
                    var f = new FileInfo(log);
                    if (f.Exists && f.Length > 1 << 20) { File.Delete(log + ".old"); File.Move(log, log + ".old"); }
                    File.AppendAllText(log, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + text + "\r\n", Encoding.UTF8);
                }
                catch (IOException) { }                  // журнал занят другой программой
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    // Запросы к VirusTotal с соблюдением лимитов бесплатного ключа. Проверка и загрузка могут идти одновременно.
    public sealed class VtClient
    {
        public const string DefaultApi = "https://www.virustotal.com/api/v3";
        public const long MaxSize = 650L << 20;     // предел VirusTotal для загрузки
        const long DirectMax = 32L << 20;           // файлы крупнее загружаются через отдельный адрес
        public const int DayLimit = 480;            // ключ даёт 500 запросов в день, 20 оставлены про запас

        readonly string key, api;
        readonly Store store;
        readonly TimeSpan interval;
        readonly WaitHandle stop;
        readonly object gate = new object();
        TimeSpan nextSlot;                          // раньше этого времени следующий запрос не уйдёт

        // intervalSeconds — пауза между запросами (не больше 4 в минуту), stop прерывает ожидание при выходе из программы
        public VtClient(string key, Store store, string api, double intervalSeconds, WaitHandle stop)
        {
            this.key = key; this.store = store; this.api = api; this.stop = stop;
            interval = TimeSpan.FromSeconds(intervalSeconds);
            // API принимает только современные версии TLS
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        }

        // Проверяет файл по отпечатку. Сам файл компьютер не покидает.
        public Verdict CheckFile(string path)
        {
            if (new FileInfo(Files.Long(path)).Length > MaxSize) return new Verdict(Status.TooLarge, "");
            return CheckHash(Files.Sha256(path));
        }

        // Запрашивает отчёт по отпечатку
        public Verdict CheckHash(string hash)
        {
            string body;
            int code = Send("GET", api + "/files/" + hash, null, "last_analysis_stats", out body);
            if (code != 200) return new Verdict(FailureOf(code), hash);
            return Judge(body, hash);
        }

        // Превращает итог отчёта в вывод. Одно-два срабатывания бывают ложными, поэтому это Suspicious, а не Malicious.
        public static Verdict Judge(string body, string hash)
        {
            int bad = Number(body, "malicious"), odd = Number(body, "suspicious");
            int total = bad + odd + Number(body, "undetected") + Number(body, "harmless");
            Status s = total == 0 ? Status.Unknown : bad >= 3 ? Status.Malicious : bad + odd > 0 ? Status.Suspicious : Status.Clean;
            return new Verdict(s, hash) { Bad = bad + odd, Total = total };
        }

        // Достаёт число по имени поля из блока итогов
        static int Number(string body, string name)
        {
            Match m = Regex.Match(body, "\"" + name + "\"\\s*:\\s*(\\d+)");
            return m.Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
        }

        // Код 0 — нет связи или непонятный ответ, -1 — исчерпан дневной лимит
        static Status FailureOf(int code)
        {
            switch (code)
            {
                case -1: return Status.DayLimit;
                case 401: case 403: return Status.BadKey;
                case 404: return Status.Unknown;
                case 429: return Status.MinuteLimit;
                default: return Status.NoConnection;
            }
        }

        // Загружает файл и ждёт отчёт. Вызывается только после согласия пользователя.
        public Verdict Upload(string path, int pollSeconds, int maxMinutes)
        {
            FileKind kind = Files.KindOf(path);
            if (kind != FileKind.Program && kind != FileKind.Archive) throw new InvalidOperationException("Документы, фото и видео на VirusTotal не загружаются");
            long size = new FileInfo(Files.Long(path)).Length;
            if (size > MaxSize) return new Verdict(Status.TooLarge, "");
            string hash = Files.Sha256(path), url = api + "/files", body;
            if (size > DirectMax)
            {
                int c = Send("GET", api + "/files/upload_url", null, "data", out body);
                if (c != 200) return new Verdict(FailureOf(c), hash);
                url = Regex.Match(body, "\"data\"\\s*:\\s*\"([^\"]+)\"").Groups[1].Value;
                // Ключ и файл уходят только на серверы VirusTotal
                Uri u;
                if (!Uri.TryCreate(url, UriKind.Absolute, out u) || u.Scheme != "https" || !(u.Host == "virustotal.com" || u.Host.EndsWith(".virustotal.com")))
                    throw new InvalidOperationException("VirusTotal вернул неожиданный адрес для загрузки");
            }
            int code = Send("POST", url, path, null, out body);
            if (code != 200) return new Verdict(FailureOf(code), hash);

            TimeSpan end = Clock.Now + TimeSpan.FromMinutes(maxMinutes);
            while (Clock.Now < end)
            {
                if (stop.WaitOne(TimeSpan.FromSeconds(pollSeconds))) break;
                Verdict v = CheckHash(hash);
                if (v.Status != Status.Unknown && !v.Failed) return v;
            }
            return new Verdict(Status.Pending, hash);
        }

        // Отправляет один запрос и возвращает код ответа. field — поле, ради которого читается ответ; остальное отбрасывается.
        int Send(string method, string url, string uploadPath, string field, out string body)
        {
            body = "";
            TimeSpan wait;
            lock (gate)
            {
                string today = DateTime.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);   // VirusTotal обнуляет дневной лимит в полночь по UTC
                if (store.Day != today) { store.Day = today; store.Count = 0; }
                if (store.Count >= DayLimit) return -1;
                // Каждый запрос занимает своё место во времени, поэтому два потока не превысят лимит
                TimeSpan now = Clock.Now, start = nextSlot > now ? nextSlot : now;
                nextSlot = start + interval;
                wait = start - now;
                store.Count++;
            }
            if (wait > TimeSpan.Zero && stop.WaitOne(wait)) return 0;
            int code = 0;
            try
            {
                var request = (HttpWebRequest)WebRequest.Create(url);
                request.Method = method;
                request.Headers["x-apikey"] = key;
                request.UserAgent = "VTCheck";
                request.KeepAlive = false;
                request.AllowAutoRedirect = false;   // ключ не должен уйти на другой адрес
                request.Timeout = uploadPath == null ? 30000 : 15 * 60000;
                request.ReadWriteTimeout = 60000;
                if (uploadPath != null) WriteFile(request, uploadPath);
                using (var response = (HttpWebResponse)request.GetResponse())
                {
                    code = (int)response.StatusCode;
                    if (field != null)
                    {
                        using (Stream s = response.GetResponseStream()) body = ReadField(s, field);
                        // Оборванный ответ или страница входа в Wi-Fi вместо отчёта
                        if (body == null) { body = ""; code = 0; store.Log("VirusTotal прислал непонятный ответ"); }
                    }
                }
            }
            catch (WebException e)
            {
                using (var response = e.Response as HttpWebResponse) code = response == null ? 0 : (int)response.StatusCode;
                if (code == 0) store.Log("Нет ответа от VirusTotal: " + e.Status);
                else if (code != 401 && code != 403 && code != 404 && code != 429) store.Log("Неожиданный ответ VirusTotal: код " + code);
            }
            catch (IOException e) { code = 0; store.Log("Обрыв связи с VirusTotal: " + e.Message); }
            // Запрос, до которого VirusTotal не добрался, лимит не расходует
            if (code == 0) lock (gate) if (store.Count > 0) store.Count--;
            store.Save();
            return code;
        }

        // Передаёт файл частями, не загружая его в память. Имя заменяется: в нём бывают личные данные.
        static void WriteFile(HttpWebRequest request, string path)
        {
            string boundary = "vtcheck" + Guid.NewGuid().ToString("N");
            string ext = Regex.Replace(Path.GetExtension(path), "[^0-9A-Za-z.]", "");
            byte[] head = Encoding.ASCII.GetBytes("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample" + ext + "\"\r\nContent-Type: application/octet-stream\r\n\r\n");
            byte[] tail = Encoding.ASCII.GetBytes("\r\n--" + boundary + "--\r\n");
            using (var f = new FileStream(Files.Long(path), FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan))
            {
                request.ContentType = "multipart/form-data; boundary=" + boundary;
                request.ContentLength = head.Length + f.Length + tail.Length;
                request.AllowWriteStreamBuffering = false;
                using (Stream s = request.GetRequestStream())
                {
                    s.Write(head, 0, head.Length);
                    f.CopyTo(s, 1 << 16);
                    s.Write(tail, 0, tail.Length);
                }
            }
        }

        // Читает ответ кусками, пока не найдёт нужное поле целиком, иначе возвращает null.
        // Отчёт весит до нескольких мегабайт, в памяти остаётся не больше 40 КБ.
        static string ReadField(Stream stream, string field)
        {
            // Блок итогов в фигурных скобках или строка в кавычках
            var pattern = new Regex("\"" + field + "\"\\s*:\\s*(\\{[^}]*\\}|\"[^\"]*\")");
            var text = new StringBuilder();
            var buffer = new char[8192];
            using (var reader = new StreamReader(stream, Encoding.UTF8))
            {
                int n;
                while ((n = reader.Read(buffer, 0, buffer.Length)) > 0)
                {
                    text.Append(buffer, 0, n);
                    Match m = pattern.Match(text.ToString());
                    if (m.Success) return m.Value;
                    // Хвост остаётся, чтобы не потерять поле, разрезанное границей куска
                    if (text.Length > 32768) text.Remove(0, text.Length - 8192);
                }
            }
            return null;
        }
    }
}

// Значок в трее, слежение за папкой и очередь проверки.
// Окна и меню работают в главном потоке, чтение файлов и сеть — в фоновых.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace VTCheck
{
    sealed class Watcher : ApplicationContext
    {
        const int MaxQueue = 150;      // больше файлов бесплатный ключ не проверит и за полчаса
        const int MaxOther = 40;       // документы и библиотеки не должны вытеснять программы и архивы
        const int MaxNotes = 3;        // после стольких уведомлений подряд остальные сводятся в одно

        // Файл в очереди
        sealed class Item
        {
            public TimeSpan Next, Since;   // когда смотреть в следующий раз и когда файл встал в очередь
            public int Rank;               // меньше — важнее
            public long Order;             // больше — новее
            public long Size = -1;
            public int Tries, Errors;
            public bool Manual;            // пользователь сам попросил проверить
            public bool Touched;           // файл изменился, пока стоял в очереди
            public string Hash, HashMark;  // отпечаток, посчитанный до обрыва связи
        }

        // Проверенный файл: размер со временем записи и отпечаток
        sealed class Checked { public string Mark, Hash; }

        // Предупреждение о вирусе
        sealed class Alert { public string Text, Path, Hash; }

        readonly Options options;
        readonly Store store;
        readonly Dictionary<string, Item> queue = new Dictionary<string, Item>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, Checked> done = new Dictionary<string, Checked>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> uploading = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Queue<Alert> alerts = new Queue<Alert>();
        readonly ManualResetEvent stop = new ManualResetEvent(false);
        readonly AutoResetEvent wake = new AutoResetEvent(false); // будит фоновый поток, когда появилась работа
        readonly NotifyIcon tray;
        readonly Control ui = new Control();                      // через него фоновые потоки передают работу главному
        readonly System.Windows.Forms.Timer trim = new System.Windows.Forms.Timer { Interval = 5000 };  // возвращает память после окон и меню
        readonly Thread worker;
        readonly TimeSpan patrol;     // как часто проверять, на месте ли папка
        VtClient client;
        FileSystemWatcher files;
        string folder, folderId;      // за какой папкой идёт слежение
        volatile bool lost;           // Windows сообщила о сбое слежения
        volatile bool changed;        // состав очереди изменился и ещё не сохранён
        TimeSpan pause, nextPatrol;
        long newest, oldest;          // номера для порядка в очереди
        Status? warned;               // о какой проблеме связи или лимита уже сообщено
        bool flooded, alerting;
        int notes, quietClean, quietUnknown;
        string offer;                 // файл, который предлагает загрузить последнее уведомление

        public Watcher(Options options, Store store, string key)
        {
            this.options = options; this.store = store;
            client = NewClient(key);
            patrol = TimeSpan.FromSeconds(options.Retry > 0 ? options.Retry : 60);
            IntPtr handle = ui.Handle;   // обращение к Handle создаёт окно-приёмник в главном потоке
            tray = new NotifyIcon { Icon = SystemIcons.Shield, Text = "VTCheck: проверка загрузок", Visible = !options.Quiet };
            tray.ContextMenu = new ContextMenu(new[] {
                new MenuItem("Проверить файл...", delegate { PickFile(); }),
                new MenuItem("Журнал", delegate { OpenLog(); }),
                new MenuItem("Сменить ключ...", delegate { ChangeKey(); }),
                new MenuItem("Выход", delegate { ExitThread(); }) });
            // Окно выбора файла и уведомления подгружают десятки мегабайт, которые в ожидании не нужны
            trim.Tick += delegate { trim.Stop(); Native.TrimMemory(); };
            tray.ContextMenu.Collapse += delegate { TrimSoon(); };
            tray.BalloonTipClicked += delegate { string p = offer; offer = null; if (p != null) AskUpload(p); };
            TrimSoon();
            store.Log("Запуск, папка " + options.CurrentFolder());
            worker = new Thread(Work) { IsBackground = true, Name = "check" };
            worker.Start();
        }

        VtClient NewClient(string key) { return new VtClient(key, store, options.Api, options.Interval, stop); }

        // ---------- слежение за папкой ----------

        // Проверяет, что слежение идёт за нужной папкой, и восстанавливает его.
        // Папку могли перенести на другой диск, удалить и создать заново или отключить вместе с диском.
        void Patrol()
        {
            nextPatrol = Clock.Now + patrol;
            string wanted = options.CurrentFolder(), id = Native.FolderId(wanted);
            if (files != null && !lost && id != null && id == folderId && string.Equals(wanted, folder, StringComparison.OrdinalIgnoreCase)) return;

            bool first = folder == null;
            if (files != null) { files.Dispose(); files = null; if (id == null) store.Log("Папка недоступна: " + wanted); }
            if (id == null) { if (first) { store.Log("Папка пока не найдена: " + wanted); folder = ""; } return; }
            var w = new FileSystemWatcher(wanted) { IncludeSubdirectories = true, InternalBufferSize = 65536, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite };
            w.Created += delegate(object s, FileSystemEventArgs e) { Add(e.FullPath, false); };
            w.Renamed += delegate(object s, RenamedEventArgs e) { Add(e.FullPath, false); };   // браузер переименовывает докачанный файл
            w.Changed += delegate(object s, FileSystemEventArgs e) { Touch(e.FullPath); };
            w.Error += delegate { lost = true; wake.Set(); };
            lost = false;
            w.EnableRaisingEvents = true;
            files = w;
            bool restored = !first && folder.Length > 0;
            folder = wanted; folderId = id;
            if (restored) store.Log("Слежение восстановлено, папка " + wanted);
            // Появившееся, пока слежения не было, ищется по времени
            AddMissed(first ? store.LastSeen : store.LastSeen < DateTime.UtcNow.AddMinutes(-10) ? store.LastSeen : DateTime.UtcNow.AddMinutes(-10));
        }

        // Отмечает, что файл перезаписан под прежним именем. Событий бывает сотни в секунду, поэтому здесь только быстрые действия.
        void Touch(string path)
        {
            if (!Files.IsImportantName(path)) return;
            lock (queue)
            {
                Item item;
                if (queue.TryGetValue(path, out item)) { item.Touched = true; return; }
            }
            if (!Directory.Exists(Files.Long(path))) Add(path, false);
        }

        // Ставит файл в очередь. Размер сверяется дважды с паузой в 2 секунды, поэтому вывод появляется примерно через 3 секунды.
        void Add(string path, bool manual)
        {
            try
            {
                if (Directory.Exists(Files.Long(path)))
                {
                    // О файлах внутри перемещённой папки Windows не сообщает, поэтому они добавляются отдельно
                    int n = 0;
                    foreach (string f in Files.Walk(path)) { Add(f, false); if (++n == 500) break; }
                    return;
                }
                FileKind kind = Files.KindOf(path);
                if (kind == FileKind.Skip && !manual) return;
                bool important = kind == FileKind.Program || kind == FileKind.Archive, warn = false;
                TimeSpan soon = Clock.Now + TimeSpan.FromSeconds(manual ? 0 : 1);
                lock (queue)
                {
                    Item item;
                    if (queue.TryGetValue(path, out item))
                    {
                        // Файл подменён, пока ждал: например, браузер заменил пустую заготовку докачанным файлом
                        item.Touched = true; item.Tries = 0; item.Since = Clock.Now;
                        if (manual) { item.Manual = true; item.Rank = -1; }
                        if (item.Next > soon) item.Next = soon;
                    }
                    else if (!manual && !important && queue.Count >= MaxOther) return;
                    else if (!manual && queue.Count >= MaxQueue) { warn = !flooded; flooded = true; }
                    else
                    {
                        // Сначала программы и архивы, среди них лежащие ближе к корню: так загрузка не ждёт распакованную папку
                        int depth = 0;
                        foreach (char c in path) if (c == '\\') depth++;
                        queue[path] = new Item { Next = soon, Since = Clock.Now, Manual = manual, Rank = manual ? -1 : (important ? 0 : 1000) + depth, Order = ++newest };
                        changed = true;
                    }
                }
                if (warn) Note("Появилось слишком много файлов сразу, проверю только первые " + MaxQueue + ".", ToolTipIcon.Warning, null);
                wake.Set();
            }
            catch (Exception e) { store.Log("Не удалось поставить в очередь " + path + ": " + e.Message); }
        }

        // Ставит в очередь файлы, созданные или записанные после указанного времени, начиная с самых новых
        void AddMissed(DateTime sinceUtc)
        {
            var found = new List<KeyValuePair<DateTime, string>>();
            DateTime now = DateTime.UtcNow;
            foreach (string f in Files.Walk(folder))
            {
                DateTime t = File.GetCreationTimeUtc(Files.Long(f)), written = File.GetLastWriteTimeUtc(Files.Long(f));
                // Загрузка могла начаться давно, а закончиться недавно. Время записи из будущего ничего не говорит.
                if (written > t && written <= now) t = written;
                if (t > sinceUtc) found.Add(new KeyValuePair<DateTime, string>(t, f));
            }
            found.Sort((a, b) => a.Key.CompareTo(b.Key));
            for (int i = Math.Max(0, found.Count - MaxQueue); i < found.Count; i++) Add(found[i].Value, false);
        }

        // ---------- очередь ----------

        // Фоновый поток: проверяет файлы по одному и спит, пока работы нет
        void Work()
        {
            foreach (string p in store.Pending) Add(p, false);   // не проверенное до выключения
            bool trimmed = false;
            while (true)
            {
                try
                {
                    if (lost || Clock.Now >= nextPatrol) Patrol();
                    if (Step()) trimmed = false;
                    if (changed) Remember(false);
                }
                catch (Exception e) { store.Log("Сбой: " + e); nextPatrol = Clock.Now + patrol; }

                TimeSpan sleep = NextDelay();
                // Перед долгим ожиданием память возвращается Windows
                if (!trimmed && sleep.TotalSeconds > 5) { Native.TrimMemory(); trimmed = true; }
                if (WaitHandle.WaitAny(new WaitHandle[] { stop, wake }, sleep) == 0) return;
            }
        }

        // Считает, сколько спать до ближайшего файла или обхода
        TimeSpan NextDelay()
        {
            TimeSpan next = TimeSpan.MaxValue, now = Clock.Now;
            lock (queue) foreach (Item i in queue.Values) if (i.Next < next) next = i.Next;
            if (next < pause) next = pause;
            if (next > nextPatrol) next = nextPatrol;
            return next > now ? next - now + TimeSpan.FromMilliseconds(20) : TimeSpan.Zero;
        }

        // Сохраняет список ожидающих файлов. finished — проверка файла закончена, и время последней проверки сдвигается.
        void Remember(bool finished)
        {
            changed = false;
            lock (queue)
            {
                var paths = new string[queue.Count];
                queue.Keys.CopyTo(paths, 0);
                store.Pending = paths;
            }
            // Пока папка недоступна, время не сдвигается: иначе появившееся без присмотра останется незамеченным
            if (finished && files != null && !lost) store.LastSeen = DateTime.UtcNow;
            store.Save();
        }

        // Берёт самый важный из готовых файлов. Возвращает true, если был запрос или расчёт отпечатка.
        bool Step()
        {
            TimeSpan now = Clock.Now;
            if (now < pause) return false;
            string path = null; Item item = null; bool empty;
            lock (queue)
            {
                foreach (var q in queue)
                {
                    Item i = q.Value;
                    if (i.Next <= now && (item == null || i.Rank < item.Rank || (i.Rank == item.Rank && i.Order > item.Order))) { path = q.Key; item = i; }
                }
                empty = queue.Count == 0;
            }
            if (empty) { flooded = false; Summary(); }
            if (item == null) return false;
            try { return Check(path, item); }
            catch (Exception e)
            {
                // Сбой на одном файле не должен останавливать остальные
                store.Log("Не удалось проверить " + path + ": " + e.Message);
                item.Errors++;
                item.Next = Clock.Now + TimeSpan.FromSeconds(Math.Min(60, 5 * item.Errors));
                if (item.Manual) { Note(Path.GetFileName(path) + " — не удалось прочитать файл: " + e.Message, ToolTipIcon.Error, null); Drop(path); }
                else if (item.Errors >= 20) Drop(path);
                return true;
            }
        }

        // Проверяет один файл
        bool Check(string path, Item item)
        {
            string real = Files.Long(path);
            var file = new FileInfo(real);
            if (!file.Exists) { Drop(path); return false; }   // удалён или переименован
            lock (queue) item.Touched = false;
            long size = file.Length;
            // Файл готов, когда он не пуст, его никто не пишет и размер не изменился с прошлой попытки
            if (size == 0 || !Files.IsReady(real) || (!item.Manual && size != item.Size))
            {
                TimeSpan waited = Clock.Now - item.Since;
                if (item.Manual && item.Tries == 0)
                {
                    Note(Path.GetFileName(path) + (size == 0 ? " — файл пустой, проверять нечего." : " — файл занят другой программой, проверю, когда освободится."), ToolTipIcon.Info, null);
                    if (size == 0) { Drop(path); return false; }
                }
                item.Size = size; item.Tries++;
                // Долгие загрузки проверяются реже, но не реже раза в 15 секунд
                item.Next = Clock.Now + TimeSpan.FromSeconds(Math.Min(15, 1 + item.Tries));
                // Пустой файл ждёт две минуты, занятый — двенадцать часов
                if (waited > (size == 0 ? TimeSpan.FromMinutes(2) : TimeSpan.FromHours(12))) { if (size > 0) store.Log("Файл так и не освободился: " + path); Drop(path); }
                return false;
            }
            FileKind kind = Files.KindOf(path);
            if (!item.Manual && (kind == FileKind.Skip || kind == FileKind.Media)) { Drop(path); return false; }
            string mark = size + "|" + file.LastWriteTimeUtc.Ticks;
            Checked old;
            done.TryGetValue(path, out old);
            if (!item.Manual && old != null && old.Mark == mark) { Finish(path, item); return false; }

            Verdict v;
            if (size > VtClient.MaxSize) v = new Verdict(Status.TooLarge, "");
            else
            {
                if (item.HashMark != mark) { item.Hash = Files.Sha256(real); item.HashMark = mark; }
                // Изменилось только время записи, содержимое уже проверено
                if (!item.Manual && old != null && old.Hash == item.Hash) { old.Mark = mark; Finish(path, item); return true; }
                v = client.CheckHash(item.Hash);
            }
            if (stop.WaitOne(0)) return false;
            if (v.Failed) { Postpone(v.Status, item); return true; }
            warned = null;
            if (done.Count > 500) done.Clear();   // отметки не должны копиться месяцами
            done[path] = new Checked { Mark = mark, Hash = v.Hash };
            bool manual = item.Manual;
            Finish(path, item);
            Remember(true);
            Show(path, v, kind, manual);
            return true;
        }

        // Убирает файл из очереди
        void Drop(string path) { lock (queue) if (queue.Remove(path)) changed = true; }

        // Убирает проверенный файл, а если он изменился за время проверки, проверяет его ещё раз
        void Finish(string path, Item item)
        {
            lock (queue)
            {
                if (!item.Touched) { queue.Remove(path); changed = true; return; }
                item.Touched = item.Manual = false; item.Size = -1; item.Tries = 0; item.Since = Clock.Now;
                item.Next = Clock.Now + TimeSpan.FromSeconds(1);
            }
        }

        // При проблеме с ключом, лимитом или связью файлы остаются в очереди, а сообщение показывается один раз
        void Postpone(Status s, Item item)
        {
            item.Order = --oldest;   // после паузы очередь начнётся с другого файла
            if (item.Rank >= 0) item.Rank = Math.Max(item.Rank, 500);
            double seconds = options.Retry > 0 ? options.Retry : s == Status.MinuteLimit ? 60 : s == Status.NoConnection ? 120 : 3600;
            pause = Clock.Now + TimeSpan.FromSeconds(seconds);
            if (warned == s) return;
            warned = s;
            if (s == Status.BadKey) Note("VirusTotal не принял ключ. Правый щелчок по щиту, затем «Сменить ключ».", ToolTipIcon.Error, null);
            else if (s == Status.DayLimit) Note("Дневной лимит VirusTotal исчерпан. Продолжу, когда он обновится.", ToolTipIcon.Warning, null);
            else if (s == Status.NoConnection) Note("Нет связи с VirusTotal. Проверю файлы, когда она появится.", ToolTipIcon.Warning, null);
            else store.Log("VirusTotal просит подождать минуту");
        }

        // ---------- сообщения ----------

        // Сообщает результат проверки
        void Show(string path, Verdict v, FileKind kind, bool manual)
        {
            string name = Path.GetFileName(path), counts = v.Bad + " из " + v.Total;
            store.Log(v.Status + " " + v.Bad + "/" + v.Total + " " + v.Hash + " " + path);
            if (v.Status == Status.Malicious)
                Warn(new Alert { Path = path, Hash = v.Hash, Text = "НЕ ОТКРЫВАЙ ЭТОТ ФАЙЛ\n\n" + path + "\n\nВирус нашли " + counts + " антивирусов. Файл пока на месте, удали его сам.\n\nОткрыть отчёт VirusTotal?" });
            else if (v.Status == Status.Suspicious)
                Warn(new Alert { Path = path, Hash = v.Hash, Text = "Подозрительный файл\n\n" + path + "\n\nСработали " + counts + " антивирусов. Это бывает и ложной тревогой, но лучше не открывай, пока не посмотришь отчёт.\n\nОткрыть отчёт VirusTotal?" });
            // Распакованный архив не должен засыпать экран уведомлениями
            else if (!manual && notes >= MaxNotes) { if (v.Status == Status.Clean) quietClean++; else quietUnknown++; }
            else
            {
                if (!manual) notes++;
                switch (v.Status)
                {
                    case Status.Clean: Note(name + " — угроз не найдено (0 из " + v.Total + ")", ToolTipIcon.Info, null); break;
                    case Status.Pending: Note(name + " — VirusTotal ещё проверяет. Повтори позже: меню значка, «Проверить файл».", ToolTipIcon.Info, null); break;
                    case Status.TooLarge: Note(name + " — больше 650 МБ, такие файлы VirusTotal не проверяет.", ToolTipIcon.Warning, null); break;
                    case Status.Unknown:
                        if (kind == FileKind.Program || kind == FileKind.Archive) Note(name + " — нет в базе VirusTotal. Это не значит, что файл чистый. Нажми сюда, чтобы загрузить его на проверку.", ToolTipIcon.Warning, path);
                        else Note(name + " — нет в базе VirusTotal. Документы я не загружаю, проверь отправителя.", ToolTipIcon.Info, null);
                        break;
                }
            }
        }

        // Когда очередь опустела, одним уведомлением подводит итог по файлам, о которых не сообщалось отдельно
        void Summary()
        {
            if (quietClean + quietUnknown > 0)
                Note("Проверено ещё файлов: " + (quietClean + quietUnknown) + ". Без угроз: " + quietClean + ", нет в базе VirusTotal или слишком большие: " + quietUnknown + ". Список в журнале.", quietUnknown > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info, null);
            notes = quietClean = quietUnknown = 0;
        }

        // Показывает уведомление в углу экрана. file — что загрузить, если пользователь щёлкнет по нему.
        void Note(string text, ToolTipIcon icon, string file)
        {
            store.Log("Уведомление: " + text);
            if (options.Quiet) return;
            // Windows обрезает уведомления длиннее 255 знаков. Конец фразы важнее середины длинного имени.
            string shown = text.Length > 250 ? text.Substring(0, 60) + "…" + text.Substring(text.Length - 185) : text;
            OnUi(delegate { offer = file; tray.ShowBalloonTip(10000, "VTCheck", shown, icon); });
        }

        // Показывает предупреждения о вирусах по одному; если их накопилось много, сводит в одно окно
        void Warn(Alert alert)
        {
            if (options.Quiet) { store.Log("Вопрос: " + Regex.Replace(alert.Text, "\\s+", " ")); return; }
            OnUi(delegate
            {
                alerts.Enqueue(alert);
                if (alerting) return;
                alerting = true;
                try
                {
                    while (alerts.Count > 0)
                    {
                        if (alerts.Count <= MaxNotes)
                        {
                            Alert a = alerts.Dequeue();
                            if (Ask(a.Text, MessageBoxIcon.Warning)) Open("https://www.virustotal.com/gui/file/" + a.Hash, null);
                            continue;
                        }
                        string list = "";
                        int total = alerts.Count;
                        for (int i = 0; alerts.Count > 0; i++) { Alert a = alerts.Dequeue(); if (i < 10) list += a.Path + "\n"; }
                        if (total > 10) list += "и ещё " + (total - 10) + "\n";
                        if (Ask("НЕ ОТКРЫВАЙ ЭТИ ФАЙЛЫ\n\n" + list + "\nВ них найдены вирусы или подозрительный код. Файлы пока на месте, удали их сам.\n\nОткрыть журнал с полным списком?", MessageBoxIcon.Warning)) OpenLog();
                    }
                }
                finally { alerting = false; }
            });
        }

        // Окно «Да/Нет» поверх остальных. По умолчанию выбрано «Нет».
        static bool Ask(string text, MessageBoxIcon icon)
        {
            using (var owner = new Form { TopMost = true })
                return MessageBox.Show(owner, text, "VTCheck", MessageBoxButtons.YesNo, icon, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        // Открывает страницу или программу. Без браузера по умолчанию Windows возвращает ошибку.
        void Open(string what, string arguments)
        {
            try { using (Process.Start(what, arguments ?? "")) { } }
            catch (System.ComponentModel.Win32Exception e) { store.Log("Не удалось открыть " + what + ": " + e.Message); }
        }

        void OpenLog() { if (File.Exists(store.LogPath)) Open("notepad.exe", "\"" + store.LogPath + "\""); }

        // ---------- действия пользователя ----------

        // Ручная проверка из меню
        void PickFile()
        {
            using (var d = new OpenFileDialog { Title = "Какой файл проверить?", InitialDirectory = options.CurrentFolder() })
                if (d.ShowDialog() == DialogResult.OK) { pause = TimeSpan.Zero; Add(d.FileName, true); }
            TrimSoon();
        }

        // Заменяет ключ без перезапуска
        void ChangeKey()
        {
            string key = Setup.AskKey(options, store);
            if (key != null) { client = NewClient(key); warned = null; pause = TimeSpan.Zero; wake.Set(); }
            TrimSoon();
        }

        // Спрашивает согласие и загружает файл в отдельном потоке, чтобы новые загрузки проверялись без задержки
        void AskUpload(string path)
        {
            if (!File.Exists(Files.Long(path))) { Note("Файл уже удалён или перемещён.", ToolTipIcon.Info, null); return; }
            lock (uploading) if (!uploading.Add(path)) return;   // уже загружается или вопрос уже на экране
            bool agreed = Ask("Загрузить файл на VirusTotal?\n\n" + path + "\n\nЕго смогут увидеть партнёры VirusTotal и специалисты по безопасности. Не загружай архивы с документами, фото и другими личными данными.", MessageBoxIcon.Question);
            TrimSoon();
            if (!agreed) { lock (uploading) uploading.Remove(path); return; }
            new Thread(delegate() { try { Upload(path); } finally { lock (uploading) uploading.Remove(path); } }) { IsBackground = true, Name = "upload" }.Start();
        }

        // Загружает файл, на отправку которого пользователь согласился, и сообщает вывод
        void Upload(string path)
        {
            Note("Загружаю файл. Проверка займёт несколько минут.", ToolTipIcon.Info, null);
            Verdict v;
            try { v = client.Upload(path, options.Retry > 0 ? (int)options.Retry : 30, 15); }
            catch (Exception e) { store.Log("Ошибка загрузки: " + e.Message); Note("Не удалось загрузить файл, подробности в журнале.", ToolTipIcon.Error, null); return; }
            if (stop.WaitOne(0)) return;
            if (v.Failed || v.Status == Status.Unknown) { store.Log("Загрузка не прошла: " + v.Status); Note("Файл не загрузился: нет связи или исчерпан лимит VirusTotal.", ToolTipIcon.Error, null); }
            else Show(path, v, FileKind.Program, true);
        }

        // Выполняет действие в главном потоке, не задерживая проверку остальных файлов
        void OnUi(MethodInvoker action) { try { ui.BeginInvoke((MethodInvoker)delegate { try { action(); } finally { TrimSoon(); } }); } catch (InvalidOperationException) { } }

        // Откладывает возврат памяти на пять секунд после последнего действия. Вызывается из главного потока.
        void TrimSoon() { trim.Stop(); trim.Start(); }

        // Завершение: останавливает фоновый поток, сохраняет непроверенное и убирает значок
        protected override void ExitThreadCore()
        {
            stop.Set();
            bool idle = worker.Join(3000);
            Remember(idle);
            store.Log("Выход");
            tray.Visible = false;
            base.ExitThreadCore();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { if (files != null) files.Dispose(); trim.Dispose(); tray.Dispose(); ui.Dispose(); }
            base.Dispose(disposing);
        }
    }
}

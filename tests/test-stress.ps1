# Жёсткие испытания VTCheck.exe: странные файлы, сбои сети, обрывы и перезапуски.
# Запуск: powershell -NoProfile -ExecutionPolicy RemoteSigned -File test-stress.ps1 -Part files|flood|restart|network|folder
# Части не зависят друг от друга, их можно запускать одновременно.
param([ValidateSet('files', 'flood', 'restart', 'network', 'folder')][string]$Part = 'files')
. (Join-Path $PSScriptRoot 'fake-server.ps1')
Add-Type -AssemblyName System.Security
Start-FakeServer
$drop = Join-Path $work 'drop'; $data = Join-Path $work 'app'; New-Item -ItemType Directory $drop, $data | Out-Null
$log = "$data\vtcheck.log"
[IO.File]::WriteAllBytes("$data\key.dat", [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes('testkey'), $null, 'CurrentUser'))

# Запускает программу и ждёт первой записи о запуске
function Start-App {
    $before = @(Read-AppLog).Count
    $script:App = Start-Process "$root\VTCheck.exe" -PassThru -ArgumentList "/folder=`"$drop`"", "/data=`"$data`"", "/api=$base", '/interval=0', '/retry=3', '/quiet'
    $null = Wait-For 10 { @(Read-AppLog).Count -gt $before }
}
# Читает журнал программы, не мешая ей писать
function Read-AppLog { if (Test-Path $log) { @(Get-Content $log -Encoding UTF8) } else { @() } }
# Ждёт выполнения условия и возвращает, сколько секунд прошло; -1 означает, что не дождались
function Wait-For { param($Seconds, [scriptblock]$Condition)
    $w = [Diagnostics.Stopwatch]::StartNew()
    while ($w.Elapsed.TotalSeconds -lt $Seconds) { if (& $Condition) { return [math]::Round($w.Elapsed.TotalSeconds, 1) }; Start-Sleep -Milliseconds 200 }
    return -1
}
# Ждёт в журнале вывода о файле
function Wait-Verdict { param($Seconds, $Status, $Name) Wait-For $Seconds { @(@(Read-AppLog) -match "^\S+ \S+ $Status .*$([regex]::Escape($Name))$").Count -gt 0 } }
# Считает запросы отчётов на поддельном сервере
function Get-RequestCount { param($Hash) @(@(Get-Content "$work\server.log" -ErrorAction SilentlyContinue) -match "GET .*$Hash").Count }
# Меняет поведение сервера: normal, error500, garbage, cut, slow
function Set-ServerMode { param($Mode) [IO.File]::WriteAllText("$work\mode.txt", $Mode) }

try {
    Start-App
    switch ($Part) {
        'files' {
            # Firefox: пустой файл с настоящим именем появляется сразу, а содержимое подменяет его в конце загрузки
            [IO.File]::WriteAllText("$drop\firefox.exe", ''); Start-Sleep 12
            [IO.File]::WriteAllText("$drop\firefox.exe.part", 'MZbad'); Remove-Item "$drop\firefox.exe"; Rename-Item "$drop\firefox.exe.part" 'firefox.exe'
            $t = Wait-Verdict 20 'Malicious' 'firefox.exe'; Assert-Equal "долгая загрузка с заглушкой: вывод за $t с" ($t -ge 0 -and $t -le 6) 'True'
            # Замена проверенного файла другим под тем же именем, без переименования
            [IO.File]::WriteAllText("$drop\swap.exe", 'clean'); $null = Wait-Verdict 10 'Clean' 'swap.exe'
            [IO.File]::WriteAllText("$drop\swap.exe", 'MZbad'); Assert-Equal 'подмена файла замечена' ((Wait-Verdict 10 'Malicious' 'swap.exe') -ge 0) 'True'
            # Браузер дописывает к файлу метку «скачано из интернета»: повторный запрос не нужен
            $n = Get-RequestCount (Get-TextHash 'clean'); [IO.File]::WriteAllText("$drop\mark.zip", 'clean'); $null = Wait-Verdict 10 'Clean' 'mark.zip'
            Set-Content -LiteralPath "$drop\mark.zip" -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"; Start-Sleep 5
            Assert-Equal 'метка интернета не вызывает второй запрос' ((Get-RequestCount (Get-TextHash 'clean')) - $n) 1
            # Путь длиннее 260 знаков
            $deep = "$drop\" + ((1..5 | ForEach-Object { 'd' * 50 }) -join '\'); [void][IO.Directory]::CreateDirectory("\\?\$deep"); [IO.File]::WriteAllText("\\?\$deep\deep.exe", 'MZbad')
            Assert-Equal 'очень длинный путь' ((Wait-Verdict 12 'Malicious' 'deep.exe') -ge 0) 'True'
            # Файл без прав на чтение не должен мешать остальным
            [IO.File]::WriteAllText("$drop\denied.exe", 'MZxx'); $null = icacls "$drop\denied.exe" /inheritance:r /grant:r '*S-1-5-18:F'
            [IO.File]::WriteAllText("$drop\after.exe", 'MZbad'); Assert-Equal 'файл без прав не мешает остальным' ((Wait-Verdict 12 'Malicious' 'after.exe') -ge 0) 'True'
            # Имена, которые часто ломают программы
            foreach ($n in "a'b & c %TEMP% (1).exe", '[x] {y} ^z.exe', 'Ünïcödé 日本 😀.exe', "photo$([char]0x202E)gpj.exe") { [IO.File]::WriteAllText("$drop\$n", 'MZbad'); Assert-Equal "имя $n" ((Wait-Verdict 12 'Malicious' $n) -ge 0) 'True' }
        }
        'flood' {
            # Распаковка архива: сотни файлов, а посреди них приходит обычная загрузка с вирусом
            New-Item -ItemType Directory "$drop\mod" | Out-Null
            1..220 | ForEach-Object { [IO.File]::WriteAllText("$drop\mod\lib$_.dll", "library $_") }; 1..60 | ForEach-Object { [IO.File]::WriteAllText("$drop\mod\tool$_.exe", "MZ tool $_") }
            [IO.File]::WriteAllText("$drop\virus.zip", 'MZbad')
            $t = Wait-Verdict 25 'Malicious' 'virus.zip'; Assert-Equal "вирус среди 280 файлов найден за $t с" ($t -ge 0 -and $t -le 10) 'True'
            $done = Wait-For 40 { @(@(Read-AppLog) -match 'tool\d+\.exe$').Count -ge 60 }; Assert-Equal "все 60 программ проверены за $done с" ($done -ge 0) 'True'
            Start-Sleep 2; $notes = @(@(Read-AppLog) -match 'Уведомление').Count; Assert-Equal "уведомлений не больше десяти ($notes)" ($notes -le 10) 'True'
            # Много вирусов сразу: окон должно быть немного
            1..12 | ForEach-Object { [IO.File]::WriteAllText("$drop\bad$_.exe", 'MZbad') }; $null = Wait-For 20 { @(@(Read-AppLog) -match ' Malicious .*bad\d+\.exe$').Count -ge 12 }
            Assert-Equal 'все 12 вирусов найдены' @(@(Read-AppLog) -match ' Malicious .*bad\d+\.exe$').Count 12
        }
        'restart' {
            # Нет связи, затем выключение ПК: файл обязан провериться после следующего запуска
            Set-ServerMode 'error500'; [IO.File]::WriteAllText("$drop\offline.exe", 'MZbad'); Start-Sleep 5; $script:App.Kill(); [void]$script:App.WaitForExit(3000)
            # Загрузка началась до выключения программы, а закончилась без неё
            [IO.File]::WriteAllText("$drop\late.exe", 'MZbad'); [IO.File]::SetCreationTimeUtc("$drop\late.exe", [datetime]::UtcNow.AddHours(-2))
            Set-ServerMode 'normal'; Start-App
            Assert-Equal 'непроверенный файл не забыт' ((Wait-Verdict 12 'Malicious' 'offline.exe') -ge 0) 'True'
            Assert-Equal 'докачанный без программы файл найден' ((Wait-Verdict 12 'Malicious' 'late.exe') -ge 0) 'True'
            # Повреждённый файл состояния и время из будущего
            foreach ($bad in 'мусор', '', "2026-12-30|5|$([datetime]::UtcNow.AddYears(1).Ticks)", '2026-12-30|-7|99999999999999999999') {
                $script:App.Kill(); [void]$script:App.WaitForExit(3000); [IO.File]::WriteAllText("$data\state.txt", $bad); Start-App
                $n = "state$([math]::Abs($bad.GetHashCode())).exe"; [IO.File]::WriteAllText("$drop\$n", 'MZbad'); Assert-Equal "файл состояния «$bad»" ((Wait-Verdict 12 'Malicious' $n) -ge 0) 'True'
            }
            # Журнал и состояние заняты другой программой или доступны только для чтения
            (Get-Item "$data\state.txt").IsReadOnly = $true; [IO.File]::WriteAllText("$drop\ro.exe", 'MZbad')
            Assert-Equal 'состояние только для чтения' ((Wait-Verdict 12 'Malicious' 'ro.exe') -ge 0) 'True'; (Get-Item "$data\state.txt").IsReadOnly = $false
            $lock = [IO.File]::Open($log, 'Open', 'ReadWrite', 'None'); [IO.File]::WriteAllText("$drop\busy1.exe", 'MZbad'); Start-Sleep 6; $lock.Dispose()
            [IO.File]::WriteAllText("$drop\busy2.exe", 'MZbad'); Assert-Equal 'после занятого журнала работа продолжается' ((Wait-Verdict 12 'Malicious' 'busy2.exe') -ge 0) 'True'
        }
        'network' {
            foreach ($m in 'error500', 'garbage', 'cut') {
                Set-ServerMode $m; [IO.File]::WriteAllText("$drop\$m.exe", 'MZbad'); Start-Sleep 5
                Assert-Equal "ответ $m не принят за вывод" @(@(Read-AppLog) -match "(Clean|Unknown|Malicious) .*$m\.exe$").Count 0
                Set-ServerMode 'normal'; Assert-Equal "после $m файл проверен" ((Wait-Verdict 15 'Malicious' "$m.exe") -ge 0) 'True'
            }
            # Имя вируса в отчёте, составленное так, чтобы выдать себя за итог «чисто»
            Set-ServerMode 'fake'; [IO.File]::WriteAllText("$drop\fake.exe", 'MZbad'); Assert-Equal 'поддельный итог в имени не обманывает' ((Wait-Verdict 12 'Malicious' 'fake.exe') -ge 0) 'True'
            Set-ServerMode 'normal'; [IO.File]::WriteAllText("$drop\limit.exe", 'busy'); [IO.File]::WriteAllText("$drop\next.exe", 'MZbad')
            Assert-Equal 'лимит в минуту: остальные файлы проверены' ((Wait-Verdict 25 'Malicious' 'next.exe') -ge 0) 'True'
        }
        'folder' {
            # Папка с файлами перемещена целиком, затем переименована до проверки
            $out = Join-Path $work 'outside'; New-Item -ItemType Directory "$out\inner" -Force | Out-Null; [IO.File]::WriteAllText("$out\inner\moved.exe", 'MZbad'); Move-Item $out "$drop\in1"; Rename-Item "$drop\in1" 'in2'
            Assert-Equal 'файл в перемещённой папке' ((Wait-Verdict 12 'Malicious' 'in2\inner\moved.exe') -ge 0) 'True'
            # Папка исчезла и появилась снова, как при отключении диска
            Rename-Item $drop 'gone'; Start-Sleep 6; New-Item -ItemType Directory $drop | Out-Null; Start-Sleep 8; [IO.File]::WriteAllText("$drop\back.exe", 'MZbad')
            Assert-Equal 'слежение восстановлено после пропажи папки' ((Wait-Verdict 15 'Malicious' 'back.exe') -ge 0) 'True'
            # Запуск, когда папки ещё нет
            $script:App.Kill(); [void]$script:App.WaitForExit(3000); Rename-Item $drop 'gone2'; Start-App; Start-Sleep 3
            Assert-Equal 'запуск без папки не роняет программу' (-not $script:App.HasExited) 'True'
            New-Item -ItemType Directory $drop | Out-Null; Start-Sleep 8; [IO.File]::WriteAllText("$drop\first.exe", 'MZbad'); Assert-Equal 'папка появилась позже' ((Wait-Verdict 15 'Malicious' 'first.exe') -ge 0) 'True'
        }
    }
    Assert-Equal 'программа работает' (-not $script:App.HasExited) 'True'
    $script:App.Refresh(); $c = $script:App.TotalProcessorTime.TotalMilliseconds; Start-Sleep 7; $script:App.Refresh()
    "в конце: ОЗУ $([math]::Round($script:App.WorkingSet64 / 1MB, 1)) МБ, процессор за 7 с $([math]::Round($script:App.TotalProcessorTime.TotalMilliseconds - $c)) мс, сбоев в журнале $(@(@(Read-AppLog) -match 'Сбой').Count)"
    @(Read-AppLog) -match 'Сбой' | Select-Object -Unique -First 3
} finally {
    if (-not $script:App.HasExited) { $script:App.Kill(); [void]$script:App.WaitForExit(5000) }
    if (Test-Path "$drop\denied.exe") { $null = icacls "$drop\denied.exe" /reset }
    # Папки с длинными путями обычное удаление пропускает
    $null = cmd /c "rd /s /q `"\\?\$drop`"" 2>&1
    Stop-FakeServer
}
exit $script:Failed

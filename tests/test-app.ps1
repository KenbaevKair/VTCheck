# Запускает VTCheck.exe на временной папке и проверяет его целиком, затем замеряет память и процессор.
# Запуск: powershell -NoProfile -ExecutionPolicy RemoteSigned -File test-app.ps1
. (Join-Path $PSScriptRoot 'fake-server.ps1')
Add-Type -AssemblyName System.Security
Start-FakeServer
$drop = Join-Path $work 'drop'; $data = Join-Path $work 'app'; New-Item -ItemType Directory $drop, $data | Out-Null
[IO.File]::WriteAllBytes("$data\key.dat", [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes('testkey'), $null, 'CurrentUser'))
$app = Start-Process "$root\VTCheck.exe" -PassThru -ArgumentList "/folder=`"$drop`"", "/data=`"$data`"", "/api=$base", '/interval=0', '/quiet'
$log = "$data\vtcheck.log"
# Читает журнал программы, не мешая ей писать
function Read-AppLog { if (Test-Path $log) { @(Get-Content $log -Encoding UTF8) } else { @() } }
# Показывает занятую память и процессор за пять секунд
function Show-Usage { param($When)
    $app.Refresh(); $c = $app.TotalProcessorTime.TotalMilliseconds; Start-Sleep 5; $app.Refresh()
    "$When : в ОЗУ $([math]::Round($app.WorkingSet64 / 1MB, 1)) МБ, выделено $([math]::Round($app.PrivateMemorySize64 / 1MB, 1)) МБ, пик $([math]::Round($app.PeakWorkingSet64 / 1MB, 1)) МБ, процессор $([math]::Round(($app.TotalProcessorTime.TotalMilliseconds - $c) / 5000 / [Environment]::ProcessorCount * 100, 3))%"
}
try {
    $end = (Get-Date).AddSeconds(15); while (-not (Read-AppLog) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 200 }
    Show-Usage 'после запуска'
    # Браузер: пишет во временный файл и переименовывает его
    [IO.File]::WriteAllText("$drop\game.exe.crdownload", 'MZbad'); Rename-Item "$drop\game.exe.crdownload" 'game.exe'
    # Telegram: вложенная папка
    New-Item -ItemType Directory "$drop\Telegram Desktop" | Out-Null; [IO.File]::WriteAllText("$drop\Telegram Desktop\отчёт [1].zip", 'clean')
    [IO.File]::WriteAllText("$drop\photo.jpg", 'picture'); [IO.File]::WriteAllText("$drop\fake.jpg", 'MZbad'); [IO.File]::WriteAllText("$drop\new.exe", 'nothing')
    # Большой файл показывает, что память не зависит от размера загрузки
    $fs = [IO.File]::Create("$drop\big.iso"); $fs.SetLength(400MB); $fs.Dispose()
    # Медленная загрузка: файл несколько секунд открыт на запись
    $fs = [IO.File]::Open("$drop\slow.exe", 'Create', 'Write', 'Read'); $fs.Write([byte[]][char[]]'MZ', 0, 2); $fs.Flush(); Start-Sleep 5
    Assert-Equal 'другие файлы к этому времени проверены' (@(Read-AppLog).Count -gt 5) 'True'
    Assert-Equal 'недокачанный файл не трогается' @(@(Read-AppLog) -match 'slow\.exe').Count 0
    $fs.Write([byte[]][char[]]'bad', 0, 3); $fs.Dispose()
    $end = (Get-Date).AddSeconds(25)
    do { Start-Sleep -Milliseconds 500; $t = Read-AppLog } while (@($t -match '^\S+ \S+ (Malicious|Clean|Unknown|Suspicious) ').Count -lt 6 -and (Get-Date) -lt $end)
    Assert-Equal 'файл из браузера'       @($t -match ' Malicious .*\\game\.exe$').Count 1
    Assert-Equal 'файл из Telegram'       @($t -match ' Clean .*отчёт \[1\]\.zip$').Count 1
    Assert-Equal 'программа под видом фото найдена' @($t -match ' Malicious .*fake\.jpg$').Count 1
    Assert-Equal 'обычное фото пропущено' @($t -match 'photo\.jpg').Count 0
    Assert-Equal 'неизвестная программа: предложена загрузка' @($t -match 'new\.exe.*Нажми сюда').Count 1
    Assert-Equal 'большой файл проверен'  @($t -match ' Unknown .*big\.iso$').Count 1
    Assert-Equal 'докачанный файл проверен' @($t -match ' Malicious .*slow\.exe$').Count 1
    Assert-Equal 'о каждом вирусе есть предупреждение' @($t -match 'Вопрос: НЕ ОТКРЫВАЙ').Count 3
    Assert-Equal 'сбоев нет'              @($t -match 'Сбой|Ошибка|Не удалось').Count 0
    $second = Start-Process "$root\VTCheck.exe" -PassThru -ArgumentList "/folder=`"$drop`"", "/data=`"$data`"", '/quiet'
    Assert-Equal 'вторая копия не запускается' $second.WaitForExit(5000) 'True'
    Assert-Equal 'программа работает'     (-not $app.HasExited) 'True'
    Show-Usage 'после семи файлов, один на 400 МБ'
} finally {
    if (-not $app.HasExited) { $app.Kill(); [void]$app.WaitForExit(5000) }
    Stop-FakeServer
}
exit $script:Failed

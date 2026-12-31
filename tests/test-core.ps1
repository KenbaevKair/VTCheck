# Проверяет логику VTCheck: типы файлов, ответы VirusTotal, лимиты и загрузку.
# Запуск: powershell -NoProfile -ExecutionPolicy RemoteSigned -File test-core.ps1
. (Join-Path $PSScriptRoot 'fake-server.ps1')
# Копия в памяти не блокирует VTCheck.exe для пересборки
[void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $root 'VTCheck.exe')))
Start-FakeServer
try {
    $store = New-Object VTCheck.Store $work
    $stop = New-Object Threading.ManualResetEvent $false
    # Создаёт клиента с нужным ключом, адресом и паузой между запросами
    function New-Client { param($Key = 'testkey', $Api = $base, $Interval = 0) New-Object VTCheck.VtClient($Key, $store, $Api, [double]$Interval, $stop) }
    $vt = New-Client
    $kind = [VTCheck.Files]

    '--- типы файлов'
    Assert-Equal 'недокачанный файл'        $kind::KindOf('C:\x\setup.exe.crdownload') 'Skip'
    Assert-Equal 'временный файл Office'    $kind::KindOf('C:\x\~$doc.docx') 'Skip'
    Assert-Equal 'программа'                $kind::KindOf('C:\x\SETUP.EXE') 'Program'
    Assert-Equal 'двойное расширение'       $kind::KindOf('C:\x\photo.jpg.exe') 'Program'
    Assert-Equal 'архив'                    $kind::KindOf('C:\x\a.rar') 'Archive'
    Assert-Equal 'документ'                 $kind::KindOf((New-Sample 'a.docx' 'text')) 'Document'
    Assert-Equal 'фото'                     $kind::KindOf((New-Sample 'a.jpg' 'text')) 'Media'
    Assert-Equal 'программа под видом фото' $kind::KindOf((New-Sample 'b.jpg' 'MZxx')) 'Program'
    Assert-Equal 'отпечаток SHA-256'        $kind::Sha256((New-Sample 'h.bin' 'привет')) (Get-TextHash 'привет')

    '--- ответы VirusTotal'
    $v = $vt.CheckFile((New-Sample 'c.zip' 'clean'));  Assert-Equal 'чистый файл' "$($v.Status) $($v.Bad)/$($v.Total)" 'Clean 0/70'
    $v = $vt.CheckFile((New-Sample 'd.exe' 'MZbad'));  Assert-Equal 'вирус' "$($v.Status) $($v.Bad)/$($v.Total)" 'Malicious 46/70'
    Assert-Equal 'одно срабатывание'        $vt.CheckFile((New-Sample 'e.exe' 'odd')).Status 'Suspicious'
    Assert-Equal 'нет в базе'               $vt.CheckFile((New-Sample 'f.exe' 'nothing')).Status 'Unknown'
    Assert-Equal 'лимит в минуту'           $vt.CheckFile((New-Sample 'g.exe' 'busy')).Status 'MinuteLimit'
    Assert-Equal 'перенаправление не выполняется' $vt.CheckFile((New-Sample 'm.exe' 'moved')).Status 'NoConnection'
    Assert-Equal 'ключ не ушёл на другой адрес' @(@(Get-Content "$work\server.log") -match 'elsewhere').Count 0
    Assert-Equal 'неверный ключ'            (New-Client 'wrong').CheckHash('x').Status 'BadKey'
    Assert-Equal 'нет связи'                (New-Client 'testkey' 'http://localhost:1/api/v3').CheckHash('x').Status 'NoConnection'
    $saved = $store.Count; $store.Count = [VTCheck.VtClient]::DayLimit
    Assert-Equal 'дневной лимит'            $vt.CheckHash('x').Status 'DayLimit'; $store.Count = $saved
    $store.Save(); Assert-Equal 'счётчик сохраняется' (New-Object VTCheck.Store $work).Count $saved
    $slow = New-Client 'testkey' $base 1.5; $t = [Diagnostics.Stopwatch]::StartNew(); [void]$slow.CheckHash('x'); [void]$slow.CheckHash('x')
    Assert-Equal 'пауза между запросами'    ($t.Elapsed.TotalSeconds -ge 1.5) 'True'

    '--- загрузка файла'
    $refused = $false; try { [void]$vt.Upload((New-Sample 'passport.pdf' 'secret'), 1, 1) } catch { $refused = $true }
    Assert-Equal 'документ не загружается'  $refused 'True'
    Assert-Equal 'на сервер ничего не ушло' (Test-Path "$work\upload.txt") 'False'
    Assert-Equal 'программа загружена, отчёт получен' $vt.Upload((New-Sample 'Иванов личное.exe' 'MZnew'), 1, 1).Status 'Malicious'
    $up = [IO.File]::ReadAllText("$work\upload.txt")
    Assert-Equal 'содержимое дошло без изменений' ($up -match "\r\n\r\nMZnew\r\n--vtcheck") 'True'
    Assert-Equal 'имя файла скрыто'         ($up -match 'filename="sample\.exe"') 'True'
} finally { Stop-FakeServer }
exit $script:Failed

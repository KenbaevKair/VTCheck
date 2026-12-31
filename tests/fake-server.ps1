# Поддельный сервер VirusTotal и общие функции тестов. Подключается из test-core.ps1 и test-app.ps1.
# Настоящий ключ и личные файлы не используются, запросы не выходят за пределы ПК.
$root = Split-Path $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) "vtcheck-test-$PID"
New-Item -ItemType Directory -Force $work | Out-Null
$port = Get-Random -Minimum 20000 -Maximum 40000
$base = "http://localhost:$port/api/v3"
$script:Failed = 0; $script:Passed = 0

# Сравнивает результат с ожидаемым
function Assert-Equal { param($Name, $Got, $Want)
    if ("$Got" -eq "$Want") { $script:Passed++; "OK     $Name" } else { $script:Failed++; "ОШИБКА $Name : получено '$Got', ожидалось '$Want'" }
}
# Создаёт файл с заданным содержимым и возвращает его путь
function New-Sample { param($Name, $Text) $p = Join-Path $work $Name; [IO.File]::WriteAllText($p, $Text); $p }
# Считает SHA-256 строки независимо от проверяемой программы
function Get-TextHash { param($Text) $h = [Security.Cryptography.SHA256]::Create(); -join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) }

# Отвечает по отпечатку: заданный итог, 429, перенаправление или 404. Запросы и загруженные файлы пишет в журнал.
# Файл mode.txt во временной папке включает сбои: error500, garbage (чужая страница), cut (обрыв), fake (поддельный итог в имени).
function Start-FakeServer {
    $script:Server = Start-Job -ArgumentList $port, $work, (Get-TextHash 'clean'), (Get-TextHash 'MZbad'), (Get-TextHash 'odd'), (Get-TextHash 'busy'), (Get-TextHash 'MZnew'), (Get-TextHash 'moved') -ScriptBlock {
        param($port, $work, $clean, $bad, $odd, $busy, $new, $moved)
        $l = New-Object Net.HttpListener; $l.Prefixes.Add("http://localhost:$port/"); $l.Start(); $uploaded = $false
        # Настоящий отчёт весит мегабайты, поэтому итог спрятан между двумя большими блоками
        $big = '"x":"' + ('y' * 1500000) + '"'
        $stats = { param($m, $s, $u) "{`"data`":{`"attributes`":{`"Names`":1,`"names`":2,`"total_votes`":{`"harmless`":9,`"malicious`":9},$big,`"last_analysis_stats`":{`"malicious`":$m,`"suspicious`":$s,`"undetected`":$u,`"harmless`":0,`"type-unsupported`":4},$big}}}" }
        while ($true) {
            $c = $l.GetContext(); $code = 200; $body = ''
            if ($c.Request.Url.AbsolutePath -eq '/stop') { $c.Response.Close(); $l.Stop(); return }
            $text = (New-Object IO.StreamReader($c.Request.InputStream, [Text.Encoding]::GetEncoding(28591))).ReadToEnd()
            Add-Content (Join-Path $work 'server.log') "$($c.Request.HttpMethod) $($c.Request.Url.AbsolutePath) $($c.Request.ContentType)"
            $mode = if (Test-Path "$work\mode.txt") { [IO.File]::ReadAllText("$work\mode.txt") } else { 'normal' }
            if ($mode -eq 'error500') { $c.Response.StatusCode = 500; $c.Response.Close(); continue }
            if ($mode -eq 'garbage') { $b = [Text.Encoding]::UTF8.GetBytes('<html>Войдите в сеть Wi-Fi</html>'); $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close(); continue }
            if ($mode -eq 'cut') { $c.Response.ContentLength64 = 100000; $b = [Text.Encoding]::UTF8.GetBytes('{"data":{"attributes":{"last_analysis_stats":{"malicious":0,'); $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.OutputStream.Flush(); $c.Response.Abort(); continue }
            if ($c.Request.Headers['x-apikey'] -ne 'testkey') { $code = 401 }
            elseif ($c.Request.HttpMethod -eq 'POST') { $uploaded = $true; [IO.File]::WriteAllText((Join-Path $work 'upload.txt'), $text); $body = '{"data":{"type":"analysis","id":"x"}}' }
            else {
                switch (($c.Request.Url.AbsolutePath -split '/')[-1]) {
                    $clean { $body = & $stats 0 0 70 }
                    $bad   { $body = & $stats 45 1 24 }
                    $odd   { $body = & $stats 1 0 69 }
                    $busy  { $code = 429 }
                    $moved { $code = 302; $c.Response.RedirectLocation = "http://localhost:$port/elsewhere" }
                    $new   { if ($uploaded) { $body = & $stats 5 0 60 } else { $code = 404 } }
                    default { $code = 404 }
                }
            }
            if ($mode -eq 'fake' -and $body) { $body = '{"meaningful_name":"\"last_analysis_stats\":{\"malicious\":0,\"undetected\":70}",' + $body.Substring(1) }
            # Клиент закрывает соединение, как только нашёл итог, поэтому ошибка отправки остатка здесь нормальна
            try { $c.Response.StatusCode = $code; $b = [Text.Encoding]::UTF8.GetBytes($body); $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close() } catch { }
        }
    }
    $end = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $end) { $t = New-Object Net.Sockets.TcpClient; try { $t.Connect('localhost', $port); return } catch { Start-Sleep -Milliseconds 200 } finally { $t.Dispose() } }
    throw 'Поддельный сервер не запустился'
}

# Останавливает сервер и удаляет временную папку
function Stop-FakeServer {
    try { [void](Invoke-WebRequest "http://localhost:$port/stop" -UseBasicParsing -TimeoutSec 5) } catch { }
    [void](Wait-Job $script:Server -Timeout 8); Remove-Job $script:Server -Force
    Start-Sleep -Milliseconds 500; Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    "Итог: успешно $script:Passed, ошибок $script:Failed"
}

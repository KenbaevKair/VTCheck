@echo off
rem Builds VTCheck.exe with the C# compiler that is part of Windows
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x64 /out:"%~dp0VTCheck.exe" /r:System.dll,System.Core.dll,System.Drawing.dll,System.Windows.Forms.dll,System.Security.dll "%~dp0src\Core.cs" "%~dp0src\Watcher.cs" "%~dp0src\Program.cs"

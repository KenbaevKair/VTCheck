@echo off
rem Stops VTCheck, removes its autostart shortcut and the saved key
start "" "%~dp0VTCheck.exe" /remove

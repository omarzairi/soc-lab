@echo off
rem Point d'entree Windows : lance lab.ps1 sans modifier la politique
rem d'execution PowerShell du poste (Bypass limite a ce seul processus).
rem Fichier volontairement en ASCII et en CRLF : cmd.exe interprete mal
rem les accents UTF-8 et les fins de ligne LF.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lab.ps1" %*
exit /b %ERRORLEVEL%

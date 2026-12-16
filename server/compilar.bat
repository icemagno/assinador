@echo off
rem Compila o servidor: target\assinador-server-<versao>.jar
rem Uso: compilar.bat [testar]   - com "testar", roda os testes (mais lento).
setlocal
cd /d "%~dp0" || exit /b 1

where mvn >nul 2>&1 || (echo [ERRO] Maven ^(mvn^) nao encontrado no PATH. & exit /b 1)

if /i "%~1"=="testar" (
  call mvn -q package || (echo [ERRO] Compilacao ou testes falharam. & exit /b 1)
) else (
  call mvn -q -DskipTests package || (echo [ERRO] Falha na compilacao. & exit /b 1)
)

for %%f in (target\assinador-server-*.jar) do echo [OK] %CD%\%%f
endlocal

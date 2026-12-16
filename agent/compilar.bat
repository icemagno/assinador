@echo off
rem Compila o agente: bin\assinador-agent.exe (Windows, sem console) e bin\assinador-agent-linux.
rem Uso: compilar.bat [testar]   - com "testar", roda os testes antes.
setlocal
cd /d "%~dp0" || exit /b 1

where go >nul 2>&1 || (echo [ERRO] Go nao encontrado no PATH. & exit /b 1)

if /i "%~1"=="testar" (
  echo == Testes do agente ==
  go test ./... || (echo [ERRO] Testes falharam. & exit /b 1)
)

echo == Windows (bin\assinador-agent.exe) ==
go build -ldflags "-H=windowsgui" -o bin\assinador-agent.exe ./cmd/agent || (echo [ERRO] Falha na compilacao Windows. & exit /b 1)

echo == Linux (bin\assinador-agent-linux) ==
set GOOS=linux
set GOARCH=amd64
set CGO_ENABLED=0
go build -o bin\assinador-agent-linux ./cmd/agent || (echo [ERRO] Falha na compilacao Linux. & exit /b 1)

echo.
echo [OK] Binarios em %CD%\bin
endlocal

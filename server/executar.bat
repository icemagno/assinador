@echo off
rem Executa o servidor (porta 8080). Compila antes se o jar ainda nao existir.
rem Dados: data\ (banco embutido em data\pgdata, PDFs em data\documents).
rem Pare com Ctrl+C (fechar a janela a forca pode deixar o banco embutido rodando).
setlocal
cd /d "%~dp0" || exit /b 1

where java >nul 2>&1 || (echo [ERRO] Java nao encontrado no PATH. & exit /b 1)

set JAR=
for %%f in (target\assinador-server-*.jar) do set JAR=%%f
if not defined JAR (
  echo Jar nao encontrado; compilando...
  call "%~dp0compilar.bat" || exit /b 1
  for %%f in (target\assinador-server-*.jar) do set JAR=%%f
)

echo Iniciando %JAR% ... (Ctrl+C para parar)
java -jar "%JAR%" %*
endlocal

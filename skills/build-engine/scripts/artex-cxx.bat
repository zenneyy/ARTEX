@echo off
setlocal
set "PY_BIN=python"
where python3 >nul 2>nul && set "PY_BIN=python3"
"%PY_BIN%" "%~dp0compiler_wrapper.py" clang++ %*
exit /b %ERRORLEVEL%

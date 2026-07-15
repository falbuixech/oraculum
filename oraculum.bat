@echo off
setlocal enabledelayedexpansion

set "APP_DIR=%~dp0"
cd /d "%APP_DIR%"

:: Si el .venv ya existe, usar su Python directamente
if exist ".venv\Scripts\python.exe" goto :run

:: Buscar Python para crear el .venv (portable en carpeta app, o sistema)
set "PYTHON_EXE="
if exist "%APP_DIR%python\python.exe" (
    set "PYTHON_EXE=%APP_DIR%python\python.exe"
) else if exist "%APP_DIR%python3\python.exe" (
    set "PYTHON_EXE=%APP_DIR%python3\python.exe"
) else (
    for %%D in ("%PATH:;=" "%") do (
        if exist "%%~D\python.exe" (
            pushd "%%~D"
            python.exe --version >nul 2>&1
            if not errorlevel 1 (
                set "PYTHON_EXE=%%~D\python.exe"
                popd
                goto :found_python
            )
            popd
        )
    )
)

:found_python
if "%PYTHON_EXE%"=="" (
    echo [ERROR] No se encontro Python.
    echo Opcion 1: coloca python.exe en la carpeta python\ de la app
    echo Opcion 2: instala Python 3.11+ en el sistema
    pause
    exit /b 1
)

echo [INFO] Usando Python: %PYTHON_EXE%
echo [INFO] Creando entorno virtual...
"%PYTHON_EXE%" -m venv .venv >nul 2>&1
if errorlevel 1 (
    echo [INFO] venv no disponible, usando virtualenv...
    "%PYTHON_EXE%" -m virtualenv .venv >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Fallo al crear el entorno virtual.
        pause
        exit /b 1
    )
)
echo [INFO] Instalando dependencias...
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -e ".[remote]" --quiet
if errorlevel 1 (
    echo [ERROR] Fallo al instalar dependencias.
    pause
    exit /b 1
)

:run
if "%~1"=="" (
    .venv\Scripts\python.exe -m oraculum.cli web
) else (
    .venv\Scripts\python.exe -m oraculum.cli %*
)

endlocal

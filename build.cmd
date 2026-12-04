@echo off
setlocal
set "WT_MSBUILD="
for %%I in (MSBuild.exe) do set "WT_MSBUILD=%%~$PATH:I"
if not defined WT_MSBUILD (
  for /f "usebackq delims=" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\Current\Bin\MSBuild.exe`) do set "WT_MSBUILD=%%I"
)
if not defined WT_MSBUILD (
  echo MSBuild not found. Open wt-offset-dumper.vcxproj in Visual Studio and build Release x64.
  exit /b 1
)
"%WT_MSBUILD%" "%~dp0wt-offset-dumper.vcxproj" /m /t:Build /p:Configuration=Release /p:Platform=x64 /v:minimal /nologo
exit /b %errorlevel%

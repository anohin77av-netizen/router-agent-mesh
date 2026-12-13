@echo off
setlocal
cd /d "%~dp0.."
if not exist "artifacts\live.json" (
  echo Configure artifacts\live.json from examples\agent_mesh\forum.json first.
  pause
  exit /b 1
)
if /I "%~1"=="--dispatch" (
  python -B -m agent_mesh.forum_operator artifacts/live.json --serve --dispatch
) else (
  python -B -m agent_mesh.forum_operator artifacts/live.json --serve
)
if errorlevel 1 pause

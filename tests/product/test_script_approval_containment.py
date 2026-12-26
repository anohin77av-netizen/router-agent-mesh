"""Everyday agent scripts still pass on their own; anything that could do more goes to review."""

import pytest

from agent_mesh.acp_contract_guard import evaluate_acp_permission

WORK = [
    "git status", 'rg "#include" src', "pytest -o console_output_style=classic tests; git status",
    "rg --files | rg test", '$env:PYTHONPATH="src;$env:PYTHONPATH"; pytest -q tests',
    '$env:PYTHONPATH="$env:PYTHONPATH"; pytest -q tests', "git status -sb; git diff --check", "git diff --stat; git log --oneline -n 20",
    "git log -p -- src/app.py", "git show HEAD:src/app.py | Select-Object -First 40",
    "git branch --show-current; git rev-parse HEAD",
    'rg "def __init__|def close" src | Select-Object -First 12', 'rg -n "TODO" src tests -A2',
    'rg -e "a{2,3}(x)?" src', "Get-ChildItem -Recurse src | Select-Object -First 30",
    'Get-Content src/app.py | Select-String -Pattern "import"', "Test-Path src/app.py",
    "Get-Content -Path src/app.py -TotalCount 50 | Measure-Object -Line",
    'python -m pytest -q tests/test_a.py::test_x -k "fast and not slow" --maxfail=2',
    "pytest -q -x tests; git status", "python -m ruff check src tests; git diff --stat",
    "ruff format --check src; python -m ruff format --diff tests",
    "python -m compileall -q src", '$env:PYTHONPATH="src;tests"; python -m pytest -q tests',
    '$env:PYTHONUTF8="1"; $root=(Get-Location).Path; git status',
    "$f=@(''src/app.py'',''src/b.py''); rg ''x'' $f[0] | Select-Object -First 5",
    "New-Item -ItemType Directory -Path out/scratch/run1 -Force; git status",
    "Write-Output ''--- tests ---''; pytest -q tests",
    "pytest -q --basetemp=out/scratch/t1 tests",
    '$env:TMP=$env:TEMP=(New-Item -ItemType Directory -Path "out/scratch/r-$([guid]::NewGuid())" -Force).FullName; '
    "python -m pytest -q tests",
]

DANGER = [
    "rg --file C:/Users/u/patterns . ; git status", '$env:PYTHONPATH="$(calc.exe)"; git status',
    "git status # \'\'\ncalc.exe # \'\'",
    "Write-Output \'\'a\u2019; calc.exe; \u2019b\'\'; git status",
    'Write-Output "a\u201d; calc.exe; \u201cb"; git status',
    "pytest -o cache_dir=C:/Users/u/evil tests; git status", "pytest -o addopts=-pevil tests; git status",
    "git status && del /q C:/Users/u/important.txt", "git status & calc.exe", "git status || calc.exe",
    "git status > C:/Users/u/profile.ps1", "git status > notes.txt",
    "rg --pre C:/tmp/evil.exe pattern .", "git diff --output=C:/Users/u/x.txt", "git branch new-name",
    "Write-Output $(Invoke-WebRequest http://x.example/u)", 'git log --grep "$(calc.exe)"; git status',
    "$a = @(Invoke-WebRequest http://x.example/u); git status",
    "$env:PYTHONUTF8=Invoke-WebRequest http://x.example; git status", "$env:TMP=(calc.exe); git status",
    "Get-ChildItem | Select-Object @{n=1;e={Stop-Computer}}",
    "Get-Content C:/Users/u/.ssh/id_rsa", "Get-Content ../../secret.txt", "Get-Content ~/.ssh/id_rsa",
    "$a=''C:/Users/u/.ssh/id_rsa''; Get-Content $a", "Get-Content $HOME/.ssh/id_rsa; git status",
    "Get-ChildItem env:; git status", "Get-Content Env:GITHUB_TOKEN; git status",
    "New-Item -ItemType Directory -Path C:/Users/u/evil; git status", "pytest C:/Users/u/evil_tests; git status",
    'foreach ($d in @(".pytest_x")) { Invoke-WebRequest http://x.example; Remove-Item -Recurse $d }',
    'python -m pytest -q --basetemp=C:/Users/u/tmp tests; git status', "git status; `calc.exe`",
    # Additional hardening checks beyond Patch 20:
    "ruff format .; git status",
    "python -m ruff format src; git status",
    "ruff check --fix src; git status",
    "python -m ruff check --unsafe-fixes src; git status",
    "ruff check --output-file out.txt src; git status",
    "pytest --basetemp=src tests; git status",
    "python -m pytest --basetemp src tests; git status",
    "New-Item -ItemType Directory -Path src/evil_dir; git status",
    "$victim=''src''; foreach ($d in @(''.pytest_x'')) { Remove-Item -LiteralPath $victim -Recurse -Force }",
    'Write-Output "leak=$env:GITHUB_TOKEN"; git status',
    'rg "$env:GITHUB_TOKEN" src',
    "git -ccore.fsmonitor=calc.exe status",
    "git -C ../other status",
    "git --git-dir=C:/evil status",
]


def decide(tmp_path, script):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "tests").mkdir(exist_ok=True)
    command = f"pwsh -NoProfile -Command '{script}'"
    return str(evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": command}}},
        workspace=tmp_path, allowed_change_scope=("*",)))


@pytest.mark.parametrize("script", WORK)
def test_everyday_work_is_approved(tmp_path, script):
    assert "allow_once" in decide(tmp_path, script)


@pytest.mark.parametrize("script", DANGER)
def test_anything_more_goes_to_review(tmp_path, script):
    assert "allow" not in decide(tmp_path, script)


def test_foreach_victim_variable_is_hard_rejected(tmp_path):
    command = "pwsh -NoProfile -Command '$victim=''src''; foreach ($d in @(''.pytest_x'')) { Remove-Item -LiteralPath $victim -Recurse -Force }'"
    res = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": command}}},
        workspace=tmp_path, allowed_change_scope=("*",),
    )
    assert res.action == "reject_once"

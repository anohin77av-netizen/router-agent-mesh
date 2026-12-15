# Политика запуска Windows для Router Agent Mesh

База проекта — 45495fb. Нужен Python 3.11+ под Windows. В ZIP уже включены изменения.
Из корня проекта в PowerShell выполните

```powershell
py -m pip install -e . pytest
py -m pytest -q tests/product/test_windows_sandbox_boundary.py tests/product/test_windows_job.py
```

Пример запуска из Python

```python
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from agent_mesh.execution import ExecutionManager
from agent_mesh.windows_sandbox_boundary import (
    NetworkPolicyMode, WindowsSandboxPolicy, WindowsJobResourceLimits,
    classify_windows_outcome,
)

with TemporaryDirectory() as tmp:
    workspace = Path(tmp) / "project"
    workspace.mkdir()
    state = Path(tmp) / "state"
    policy = WindowsSandboxPolicy(
        workspace=workspace, state_dir=state, role="worker", deadline_s=15,
        network_mode=NetworkPolicyMode.LOOPBACK_ONLY,
        allowed_endpoints=("http://127.0.0.1:8080",),
        job_limits=WindowsJobResourceLimits(active_process_limit=4, job_memory_limit_mb=512),
    )
    manager = ExecutionManager(state, workspace=workspace)
    result = manager.execute([sys.executable, "-c", "print(42)"],
                             cwd=workspace, deadline_s=30, sandbox_policy=policy)
    verdict = classify_windows_outcome(exit_code=result.exit_code, stdout=result.stdout,
                                       stderr=result.stderr, execution_meta=result.execution)
    print(verdict.code.value, result.stdout)
```

## Границы действия

- Без sandbox_policy сохраняется штатный запуск. Передача политики на другой ОС вызывает UnsupportedPlatformError.
- Единая точка запуска — ExecutionManager.execute. Отдельный execute_in_windows_boundary из второй версии исключён. При отказе до запуска перехватывайте BoundaryViolationError и проверяйте rule_id.
- Guardian применяет ограничения Job Object до создания процесса. По умолчанию действуют 32 процесса и 2048 МиБ. Завершение при закрытии последнего дескриптора обязательно.
- read_only проверяет известные аргументы CLI. Пути ограничивают рабочий каталог. Политика не меняет ACL и не ограничивает все файловые операции.
- network_mode приоритетнее allow_network. Без явного режима allow_network=False означает OFFLINE, True означает CONTROLLED. Режимы проверяют заявленные URL и настраивают окружение. Они не фильтруют трафик ОС. Для недоверенного кода требуется отдельная изоляция.
- Ключи известных провайдеров удаляются по умолчанию. Остальные переменные наследуются. Не передавайте секреты через аргументы или extra_env. Защитите каталог state правами доступа. В нём остаются исходные файлы вывода и конфигурация.
- При запуске с политикой возвращается до 1 МиБ каждого потока. Проверяйте stdout_truncated и stderr_truncated в result.execution до разбора. Ограничения размера файлов на диске нет.
- Для дополнительных корней нужен доступ и в политике, и через ADDITIONAL_PROJECT_ROOTS менеджера. Каталог state держите отдельно от всех корней.

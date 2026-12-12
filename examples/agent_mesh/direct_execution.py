"""Example: Direct Execution using ExecutionManager with Windows Job Containment."""

from pathlib import Path
from agent_mesh.execution import ExecutionManager


def run_example():
    workspace = Path.cwd().resolve()
    state_dir = Path.home() / "AppData" / "Local" / "agent_mesh_demo"
    state_dir.mkdir(parents=True, exist_ok=True)

    manager = ExecutionManager(
        state_dir=state_dir,
        workspace=workspace,
        provider="direct",
    )

    print("Running command under direct Windows Job containment...")
    result = manager.execute(
        argv=["python", "-c", "import sys; print('Hello from Agent Mesh!'); print('Python:', sys.version)"],
        cwd=workspace,
        deadline_s=30.0,
    )

    print(f"Exit code:    {result.exit_code}")
    print(f"Stdout:\n{result.stdout.decode('utf-8', errors='replace')}")
    print(f"Outcome:      {result.execution.get('outcome')}")
    print(f"Cleanup:      {result.execution.get('cleanup_state')}")


if __name__ == "__main__":
    run_example()

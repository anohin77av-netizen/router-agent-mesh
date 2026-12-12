/**
 * Browser Test Runner for Router Agent Mesh Inspector (GUI-01)
 *
 * Requirements (§7.5, G05–G09, G11):
 * - Accepts CLI arguments: --out, --tools-dir, --python-exe, --cli-entry, --gui-exe, --browser-path, --headless, --help
 * - Resolves playwright-core exclusively from tools-dir (npm install with PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 if absent)
 * - Discovers real installed Chromium/Edge browser on host; exits 2 (BLOCKED) if unavailable
 * - Generates 4 isolated runtime fixtures (legacy_c68, journal_v2, schema_unknown, empty) via inline Python sqlite3
 * - Spawns and manages child `agent-mesh gui` processes, recording PID and bound port
 * - Runs E2E specs from `tests/product/gui_browser.spec.js`
 * - Guaranteed cleanup of child servers and browser in finally block
 * - Writes comprehensive JSON report to `<out>/browser_report.json`
 * - Returns 0 on SUCCESS, 1 on FAIL, 2 on BLOCKED
 */

const fs = require('fs');
const path = require('path');
const { spawn, spawnSync, execFileSync } = require('child_process');

function parseArgs(argv) {
  const args = {
    out: 'artifacts/mesh_gui/browser',
    toolsDir: null, // default computed relative to worktree
    pythonExe: 'python',
    cliEntry: '-m agent_mesh.cli',
    guiExe: null,
    wheelSite: null,
    browserPath: null,
    headless: true,
    help: false,
  };

  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--out') {
      args.out = argv[++i];
    } else if (arg === '--tools-dir') {
      args.toolsDir = argv[++i];
    } else if (arg === '--python-exe') {
      args.pythonExe = argv[++i];
    } else if (arg === '--cli-entry') {
      args.cliEntry = argv[++i];
    } else if (arg === '--gui-exe') {
      args.guiExe = argv[++i];
    } else if (arg === '--wheel-site') {
      args.wheelSite = argv[++i];
    } else if (arg === '--browser-path') {
      args.browserPath = argv[++i];
    } else if (arg === '--headless') {
      const val = argv[++i];
      args.headless = val !== 'false' && val !== '0';
    } else if (arg === '--no-headless') {
      args.headless = false;
    }
  }

  return args;
}

function printHelp() {
  console.log(`
Router Agent Mesh Inspector (GUI-01) - Browser Acceptance Runner

Usage:
  node scripts/acceptance/mesh_gui_browser_runner.cjs [options]

Options:
  --out <dir>           Output directory for reports, screenshots, and logs (default: artifacts/mesh_gui/browser)
  --tools-dir <dir>     Directory containing playwright-core dependencies (default: <worktree>/artifacts/mesh_gui/tools)
  --python-exe <path>   Python executable to use (default: python)
  --cli-entry <entry>   CLI entrypoint or module (default: -m agent_mesh.cli)
  --gui-exe <path>      Direct path to agent-mesh executable (overrides --python-exe and --cli-entry for G11)
  --wheel-site <dir>    Isolated pip --target wheel site directory (runs from foreign cwd without checkout PYTHONPATH)
  --browser-path <path> Explicit path to Chromium/Edge browser executable
  --headless <bool>     Run browser in headless mode (default: true)
  --help, -h            Show this help message
`);
}

function ensureDirectory(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
}

function findHostBrowser(explicitPath) {
  const candidates = [];
  if (explicitPath) {
    candidates.push(explicitPath);
  }
  if (process.env.MESH_GUI_BROWSER_PATH) {
    candidates.push(process.env.MESH_GUI_BROWSER_PATH);
  }

  // Windows standard paths
  candidates.push('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');
  candidates.push('C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe');
  candidates.push('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
  if (process.env.LOCALAPPDATA) {
    candidates.push(path.join(process.env.LOCALAPPDATA, 'Google', 'Chrome', 'Application', 'chrome.exe'));
    candidates.push(path.join(process.env.LOCALAPPDATA, 'Microsoft', 'Edge', 'Application', 'msedge.exe'));
  }

  // ms-playwright fallback if installed
  if (process.env.LOCALAPPDATA) {
    const pwDir = path.join(process.env.LOCALAPPDATA, 'ms-playwright');
    if (fs.existsSync(pwDir)) {
      try {
        const entries = fs.readdirSync(pwDir);
        for (const entry of entries) {
          if (entry.startsWith('chromium') || entry.startsWith('chrome')) {
            const p = path.join(pwDir, entry, 'chrome-win', 'chrome.exe');
            if (fs.existsSync(p)) candidates.push(p);
          }
        }
      } catch (_) {}
    }
  }

  // Linux / macOS paths
  candidates.push('/usr/bin/google-chrome');
  candidates.push('/usr/bin/chromium');
  candidates.push('/usr/bin/chromium-browser');
  candidates.push('/usr/bin/microsoft-edge');
  candidates.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');
  candidates.push('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge');

  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      try {
        fs.accessSync(candidate, fs.constants.X_OK || fs.constants.R_OK);
        return { browserPath: candidate, candidatesChecked: candidates };
      } catch (_) {}
    }
  }

  return { browserPath: null, candidatesChecked: candidates };
}

function ensurePlaywrightCore(toolsDir, worktreeDir) {
  const playwrightPkgPath = path.join(toolsDir, 'node_modules', 'playwright-core');
  if (fs.existsSync(playwrightPkgPath)) {
    return require(playwrightPkgPath);
  }

  ensureDirectory(toolsDir);
  const srcToolsDir = path.join(worktreeDir, 'scripts', 'acceptance', 'gui_browser_tools');
  const srcPkg = path.join(srcToolsDir, 'package.json');
  const srcLock = path.join(srcToolsDir, 'package-lock.json');

  if (!fs.existsSync(srcPkg)) {
    throw new Error(`Source package.json not found in ${srcToolsDir}`);
  }

  fs.copyFileSync(srcPkg, path.join(toolsDir, 'package.json'));
  const hasLock = fs.existsSync(srcLock);
  if (hasLock) {
    fs.copyFileSync(srcLock, path.join(toolsDir, 'package-lock.json'));
  }

  console.log(`[runner] Installing playwright-core into ${toolsDir}...`);
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const npmArgs = hasLock
    ? ['ci', '--no-audit', '--no-fund']
    : ['install', '--no-audit', '--no-fund'];

  const npmResult = spawnSync(npmCmd, npmArgs, {
    cwd: toolsDir,
    env: {
      ...process.env,
      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: '1',
    },
    stdio: 'inherit',
  });

  if (npmResult.status !== 0) {
    throw new Error(`Failed to install playwright-core in ${toolsDir} (exit code ${npmResult.status})`);
  }

  return require(playwrightPkgPath);
}

function generateRuntimeFixtures(pythonExe, runtimeDir, worktreeDir) {
  ensureDirectory(runtimeDir);

  const pyScript = `
import hashlib
import json
import os
import pathlib
import sqlite3
import sys
import time

base_dir = pathlib.Path(sys.argv[1]).resolve()

def write_file(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")

# 1. legacy_c68
c68_dir = base_dir / "legacy_c68"
c68_state = c68_dir / "state"
c68_ws = c68_dir / "workspace"
c68_ws.mkdir(parents=True, exist_ok=True)
write_file(c68_dir / "credentials" / "observer.token", "OBSERVER_TOKEN_LEGACY_01\\n")

c68_db = c68_state / "tasks.sqlite3"
c68_state.mkdir(parents=True, exist_ok=True)
if c68_db.exists():
    c68_db.unlink()

conn = sqlite3.connect(str(c68_db))
conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")

tasks_c68 = [
    {
        "id": "task-queued-01",
        "status": {"state": "queued"},
        "outcome": None,
        "cleanup_state": "not_started",
        "stop_confirmed": False,
        "created_at": 1700000000.0,
        "agent_id": "test_agent",
        "context_id": "ctx-1",
    },
    {
        "id": "task-running-02",
        "status": {"state": "running"},
        "outcome": None,
        "cleanup_state": "in_progress",
        "stop_confirmed": False,
        "created_at": 1700000010.0,
        "agent_id": "test_agent",
        "context_id": "ctx-1",
    },
    {
        "id": "task-input-req-03",
        "status": {"state": "input-required"},
        "outcome": None,
        "cleanup_state": "not_started",
        "stop_confirmed": False,
        "created_at": 1700000020.0,
        "agent_id": "human_bridge",
        "context_id": "ctx-2",
    },
    {
        "id": "task-comp-ver-04",
        "status": {"state": "completed"},
        "outcome": "completed",
        "cleanup_state": "verified",
        "stop_confirmed": True,
        "created_at": 1700000030.0,
        "agent_id": "worker",
        "context_id": "ctx-3",
    },
    {
        "id": "task-comp-unk-05",
        "status": {"state": "completed"},
        "outcome": "completed",
        "cleanup_state": "unknown",
        "stop_confirmed": False,
        "created_at": 1700000040.0,
        "agent_id": "worker",
        "context_id": "ctx-3",
    },
    {
        "id": "task-cancel-unconf-06",
        "status": {"state": "cancel_unconfirmed"},
        "outcome": None,
        "cancel_requested": True,
        "cleanup_state": "unknown",
        "stop_confirmed": False,
        "created_at": 1700000050.0,
        "agent_id": "worker",
        "context_id": "ctx-4",
    },
    {
        "id": "task-quarantine-07",
        "status": {"state": "failed"},
        "outcome": "failed",
        "cleanup_state": "quarantined",
        "stop_confirmed": False,
        "created_at": 1700000060.0,
        "agent_id": "worker",
        "context_id": "ctx-4",
    },
    {
        "id": "task-xss-canary-08",
        "status": {"state": "failed"},
        "outcome": "failed",
        "cleanup_state": "verified",
        "stop_confirmed": True,
        "error_cause": '<img src=x onerror="window.__xss_executed=true"><script>window.__xss_executed=true</script> with Bearer CANARY_BROWSER_SECRET_555',
        "created_at": 1700000070.0,
        "agent_id": "security_probe",
        "context_id": "sec-ctx",
    },
]

for t in tasks_c68:
    conn.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t["id"], json.dumps(t)))

conn.commit()
conn.close()

# Legacy attempt budget file for task-running-02 (matches real guardian.py meta.json)
t2_key = hashlib.sha256(b"task-running-02").hexdigest()
meta2_path = c68_state / "attempts" / t2_key / "nonce-1" / "meta.json"
meta2_path.parent.mkdir(parents=True, exist_ok=True)
write_file(meta2_path, json.dumps({
    "version": 1,
    "nonce": "nonce-1",
    "started_at": time.time() - 15.0,
    "monotonic_started": None,
    "execution_budget_s": 60.0,
}))

# 2. journal_v2
v2_dir = base_dir / "journal_v2"
v2_state = v2_dir / "state"
v2_ws = v2_dir / "workspace"
v2_ws.mkdir(parents=True, exist_ok=True)
write_file(v2_dir / "credentials" / "observer.token", "OBSERVER_TOKEN_JOURNAL_02\\n")

v2_db = v2_state / "tasks.sqlite3"
v2_state.mkdir(parents=True, exist_ok=True)
if v2_db.exists():
    v2_db.unlink()

conn2 = sqlite3.connect(str(v2_db))
conn2.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT)")
conn2.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '2')")
conn2.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
conn2.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, record TEXT)")
conn2.execute("CREATE TABLE events (sequence INTEGER PRIMARY KEY, event_id TEXT, task_id TEXT, session_id TEXT, kind TEXT, provenance TEXT, created_at REAL, payload TEXT)")

t_v2 = {
    "id": "task-guardian-01",
    "status": {"state": "running"},
    "outcome": None,
    "cleanup_state": "in_progress",
    "stop_confirmed": False,
    "created_at": 1700000100.0,
    "agent_id": "guardian_agent",
    "context_id": "ctx-v2",
}
conn2.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t_v2["id"], json.dumps(t_v2)))

sessions_v2 = [
    ("sess-01", json.dumps({"agent_id": "agent-alpha", "state": "active", "health_verified": True, "current_task_id": "task-guardian-01"})),
    ("sess-02", json.dumps({"agent_id": "agent-beta", "state": "idle", "health_verified": False})),
]
for sid, srec in sessions_v2:
    conn2.execute("INSERT INTO sessions (session_id, record) VALUES (?, ?)", (sid, srec))

events_v2 = [
    (1, "ev-01", "task-guardian-01", "sess-01", "turn_start", "agent_reported", 1700000101.0, json.dumps({"msg": "Agent started turn"})),
    (2, "ev-02", "task-guardian-01", "sess-01", "tool_call", "tool", 1700000102.0, json.dumps({"tool": "file_reader"})),
    (3, "ev-03", "task-guardian-01", "sess-01", "stdout_stream", "stdout", 1700000103.0, json.dumps({"stream": "processing chunk"})),
    (4, "ev-04", "task-guardian-01", "sess-01", "stderr_warning", "stderr", 1700000104.0, json.dumps({"warning": "high latency"})),
    (5, "ev-05", "task-guardian-01", "sess-01", "guardian_check", "guardian", 1700000105.0, json.dumps({"guardian_alive": True})),
]
for ev in events_v2:
    conn2.execute("INSERT INTO events (sequence, event_id, task_id, session_id, kind, provenance, created_at, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ev)

conn2.commit()
conn2.close()

# Monotonic budget for task-guardian-01
tg_key = hashlib.sha256(b"task-guardian-01").hexdigest()
meta_g_path = v2_state / "attempts" / tg_key / "nonce-1" / "meta.json"
meta_g_path.parent.mkdir(parents=True, exist_ok=True)
write_file(meta_g_path, json.dumps({
    "nonce": "nonce-1",
    "started_at": time.time() - 34.5,
    "effective_budget_s": 120.0,
    "monotonic_verified": True,
    "guardian_remaining_s": 85.5,
    "budget_source": "guardian_monotonic",
}))

# 3. schema_unknown
unk_dir = base_dir / "schema_unknown"
unk_state = unk_dir / "state"
unk_ws = unk_dir / "workspace"
unk_ws.mkdir(parents=True, exist_ok=True)
write_file(unk_dir / "credentials" / "observer.token", "OBSERVER_TOKEN_UNKNOWN_03\\n")

unk_db = unk_state / "tasks.sqlite3"
unk_state.mkdir(parents=True, exist_ok=True)
if unk_db.exists():
    unk_db.unlink()
conn3 = sqlite3.connect(str(unk_db))
conn3.execute("CREATE TABLE broken_table (foo TEXT)")
conn3.execute("INSERT INTO broken_table (foo) VALUES ('corrupted_val')")
conn3.commit()
conn3.close()

# 4. empty
emp_dir = base_dir / "empty"
emp_state = emp_dir / "state"
emp_ws = emp_dir / "workspace"
emp_state.mkdir(parents=True, exist_ok=True)
emp_ws.mkdir(parents=True, exist_ok=True)
write_file(emp_dir / "credentials" / "observer.token", "OBSERVER_TOKEN_EMPTY_04\\n")

print("FIXTURES_GENERATED_OK")
`;

  execFileSync(pythonExe, ['-c', pyScript, runtimeDir], {
    cwd: worktreeDir,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
}

function insertExtraJournalV2Events(pythonExe, runtimeDir, worktreeDir, events) {
  const v2Db = path.join(runtimeDir, 'journal_v2', 'state', 'tasks.sqlite3');
  const pyCode = `
import json
import sqlite3
import sys

db_path = sys.argv[1]
events_json = json.loads(sys.argv[2])

conn = sqlite3.connect(db_path)
for ev in events_json:
    conn.execute(
        "INSERT INTO events (sequence, event_id, task_id, session_id, kind, provenance, created_at, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (ev["sequence"], ev["event_id"], ev.get("task_id"), ev.get("session_id"), ev["kind"], ev["provenance"], ev.get("created_at", 1700000200.0), json.dumps(ev.get("payload", {})))
    )
conn.commit()
conn.close()
print("EVENTS_INSERTED_OK")
`;
  execFileSync(pythonExe, ['-c', pyCode, v2Db, JSON.stringify(events)], {
    cwd: worktreeDir,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
}

class ServerProcessManager {
  constructor({ pythonExe, cliEntry, guiExe, wheelSite, worktreeDir, logsDir }) {
    this.pythonExe = pythonExe;
    this.cliEntry = cliEntry;
    this.guiExe = guiExe;
    this.wheelSite = wheelSite;
    this.worktreeDir = worktreeDir;
    this.logsDir = logsDir;
    this.activeProcesses = [];
    this.killedPids = [];
  }

  async startServer({ name, stateDir, workspace, tokenFile }) {
    ensureDirectory(this.logsDir);
    const logPath = path.join(this.logsDir, `server_${name}.log`);
    const logStream = fs.createWriteStream(logPath, { flags: 'a' });

    let spawnCmd;
    let spawnArgs = [];

    if (this.guiExe) {
      spawnCmd = this.guiExe;
      spawnArgs = [
        'gui',
        '--state-dir', stateDir,
        '--workspace', workspace,
        '--token-file', tokenFile,
        '--host', '127.0.0.1',
        '--port', '0',
      ];
    } else {
      spawnCmd = this.pythonExe;
      if (this.cliEntry.startsWith('-m ')) {
        const parts = this.cliEntry.split(/\s+/);
        spawnArgs = [parts[0], parts[1], 'gui'];
      } else {
        spawnArgs = [this.cliEntry, 'gui'];
      }
      spawnArgs.push(
        '--state-dir', stateDir,
        '--workspace', workspace,
        '--token-file', tokenFile,
        '--host', '127.0.0.1',
        '--port', '0'
      );
    }

    const env = {
      ...process.env,
      PYTHONUNBUFFERED: '1',
    };
    if (this.guiExe) {
      delete env.PYTHONPATH;
    } else if (this.wheelSite) {
      env.PYTHONPATH = path.resolve(this.wheelSite);
    } else {
      env.PYTHONPATH = this.worktreeDir;
    }

    const childCwd = (this.guiExe || this.wheelSite) ? path.dirname(stateDir) : this.worktreeDir;
    const child = spawn(spawnCmd, spawnArgs, {
      cwd: childCwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const procRecord = {
      name,
      pid: child.pid,
      port: null,
      url: null,
      child,
      logStream,
    };
    this.activeProcesses.push(procRecord);

    const readyRegex = /Router Agent Mesh Inspector listening on (https?:\/\/127\.0\.0\.1:\d+\/)/i;

    return new Promise((resolve, reject) => {
      let resolved = false;
      let stdoutBuffer = '';

      const onData = (chunk) => {
        const text = chunk.toString();
        stdoutBuffer += text;
        logStream.write(text);

        const match = stdoutBuffer.match(readyRegex);
        if (match && !resolved) {
          resolved = true;
          procRecord.url = match[1];
          const portMatch = procRecord.url.match(/:(\d+)\//);
          procRecord.port = portMatch ? parseInt(portMatch[1], 10) : null;
          resolve({
            name,
            pid: procRecord.pid,
            port: procRecord.port,
            url: procRecord.url,
          });
        }
      };

      child.stdout.on('data', onData);
      child.stderr.on('data', (chunk) => {
        logStream.write(chunk.toString());
      });

      child.on('error', (err) => {
        if (!resolved) {
          resolved = true;
          reject(new Error(`Failed to spawn server process [${name}]: ${err.message}`));
        }
      });

      child.on('exit', (code, signal) => {
        if (!resolved) {
          resolved = true;
          reject(new Error(`Server process [${name}] exited prematurely with code ${code} (signal ${signal}). Stdout: ${stdoutBuffer}`));
        }
      });

      // 12 second readiness timeout
      setTimeout(() => {
        if (!resolved) {
          resolved = true;
          reject(new Error(`Timeout waiting for server [${name}] to listen. Stdout: ${stdoutBuffer}`));
        }
      }, 12000);
    });
  }

  stopServer(pid) {
    const idx = this.activeProcesses.findIndex((p) => p.pid === pid);
    if (idx === -1) return;
    const proc = this.activeProcesses[idx];
    this.activeProcesses.splice(idx, 1);

    try {
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/F', '/T', '/PID', String(proc.pid)], { stdio: 'ignore' });
      } else {
        proc.child.kill('SIGKILL');
      }
    } catch (_) {}

    try {
      proc.logStream.end();
    } catch (_) {}

    this.killedPids.push(proc.pid);
  }

  cleanupAll() {
    const toKill = [...this.activeProcesses];
    this.activeProcesses = [];
    for (const proc of toKill) {
      try {
        if (process.platform === 'win32') {
          spawnSync('taskkill', ['/F', '/T', '/PID', String(proc.pid)], { stdio: 'ignore' });
        } else {
          proc.child.kill('SIGKILL');
        }
      } catch (_) {}
      try {
        proc.logStream.end();
      } catch (_) {}
      this.killedPids.push(proc.pid);
    }
  }
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    printHelp();
    process.exit(0);
  }

  const worktreeDir = path.resolve(__dirname, '..', '..');
  const outDir = path.resolve(worktreeDir, args.out);
  const toolsDir = args.toolsDir
    ? path.resolve(worktreeDir, args.toolsDir)
    : path.resolve(worktreeDir, 'artifacts', 'mesh_gui', 'tools');
  const runtimeDir = path.join(outDir, 'runtime');
  const screenshotsDir = path.join(outDir, 'screenshots');
  const logsDir = path.join(outDir, 'logs');

  ensureDirectory(outDir);
  ensureDirectory(runtimeDir);
  ensureDirectory(screenshotsDir);
  ensureDirectory(logsDir);

  const reportPath = path.join(outDir, 'browser_report.json');

  // Step 1: Detect browser
  const { browserPath, candidatesChecked } = findHostBrowser(args.browserPath);
  if (!browserPath) {
    const blockedReport = {
      status: 'BLOCKED',
      summary: 'Real Chromium or Microsoft Edge browser executable not found on host.',
      browser_executable: null,
      candidates_checked: candidatesChecked,
      completed_checks: [],
      failures: ['Host browser discovery failed: no executable found.'],
      cleanup_receipt: { killed_pids: [], browser_closed: false },
      timestamp: new Date().toISOString(),
    };
    fs.writeFileSync(reportPath, JSON.stringify(blockedReport, null, 2), 'utf-8');
    console.error(`[runner] BLOCKED: Host browser not found. Report saved to ${reportPath}`);
    process.exit(2);
  }

  console.log(`[runner] Found browser: ${browserPath}`);

  // Step 2: Bootstrap playwright-core
  let playwrightCore;
  try {
    playwrightCore = ensurePlaywrightCore(toolsDir, worktreeDir);
  } catch (err) {
    const blockedReport = {
      status: 'BLOCKED',
      summary: `Failed to initialize playwright-core tooling: ${err.message}`,
      browser_executable: browserPath,
      completed_checks: [],
      failures: [err.message],
      cleanup_receipt: { killed_pids: [], browser_closed: false },
      timestamp: new Date().toISOString(),
    };
    fs.writeFileSync(reportPath, JSON.stringify(blockedReport, null, 2), 'utf-8');
    console.error(`[runner] BLOCKED: Playwright tooling failure: ${err.message}`);
    process.exit(2);
  }

  // Step 3: Generate runtime fixtures
  console.log(`[runner] Generating isolated runtime fixtures in ${runtimeDir}...`);
  try {
    generateRuntimeFixtures(args.pythonExe, runtimeDir, worktreeDir);
    execFileSync(args.pythonExe, [path.join(worktreeDir, 'scripts/acceptance/gui_core_v3_fixture.py'), path.join(runtimeDir, 'core_v3')], {cwd: worktreeDir, stdio: 'pipe'});
  } catch (err) {
    const failReport = {
      status: 'FAIL',
      summary: `Failed to generate runtime fixtures: ${err.message}`,
      browser_executable: browserPath,
      completed_checks: [],
      failures: [err.message],
      cleanup_receipt: { killed_pids: [], browser_closed: false },
      timestamp: new Date().toISOString(),
    };
    fs.writeFileSync(reportPath, JSON.stringify(failReport, null, 2), 'utf-8');
    console.error(`[runner] FAIL: Fixture generation error: ${err.message}`);
    process.exit(1);
  }

  // Step 4: Setup process manager
  const serverMgr = new ServerProcessManager({
    pythonExe: args.pythonExe,
    cliEntry: args.cliEntry,
    guiExe: args.guiExe,
    wheelSite: args.wheelSite,
    worktreeDir,
    logsDir,
  });

  let browser = null;
  let allPassed = false;
  let testResults = null;

  try {
    console.log(`[runner] Launching browser (headless=${args.headless})...`);
    browser = await playwrightCore.chromium.launch({
      executablePath: browserPath,
      headless: args.headless,
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-background-networking',
        '--disable-default-apps',
        '--disable-extensions',
      ],
    });

    const specPath = path.join(worktreeDir, 'tests', 'product', 'gui_browser.spec.js');
    if (!fs.existsSync(specPath)) {
      throw new Error(`Specification file not found at ${specPath}`);
    }

    const { runGuiBrowserSpecs } = require(specPath);

    const fixtureConfigs = {
      core_v3: {stateDir:path.join(runtimeDir,'core_v3','state'), workspace:path.join(runtimeDir,'core_v3','workspace'),tokenFile:path.join(runtimeDir,'core_v3','credentials','observer.token'),token:'OBSERVER_FIXTURE_CORE_V3'},
      legacy_c68: {
        stateDir: path.join(runtimeDir, 'legacy_c68', 'state'),
        workspace: path.join(runtimeDir, 'legacy_c68', 'workspace'),
        tokenFile: path.join(runtimeDir, 'legacy_c68', 'credentials', 'observer.token'),
        token: 'OBSERVER_TOKEN_LEGACY_01',
      },
      journal_v2: {
        stateDir: path.join(runtimeDir, 'journal_v2', 'state'),
        workspace: path.join(runtimeDir, 'journal_v2', 'workspace'),
        tokenFile: path.join(runtimeDir, 'journal_v2', 'credentials', 'observer.token'),
        token: 'OBSERVER_TOKEN_JOURNAL_02',
      },
      schema_unknown: {
        stateDir: path.join(runtimeDir, 'schema_unknown', 'state'),
        workspace: path.join(runtimeDir, 'schema_unknown', 'workspace'),
        tokenFile: path.join(runtimeDir, 'schema_unknown', 'credentials', 'observer.token'),
        token: 'OBSERVER_TOKEN_UNKNOWN_03',
      },
      empty: {
        stateDir: path.join(runtimeDir, 'empty', 'state'),
        workspace: path.join(runtimeDir, 'empty', 'workspace'),
        tokenFile: path.join(runtimeDir, 'empty', 'credentials', 'observer.token'),
        token: 'OBSERVER_TOKEN_EMPTY_04',
      },
    };

    console.log('[runner] Executing GUI browser specifications...');
    testResults = await runGuiBrowserSpecs({
      browser,
      fixtures: fixtureConfigs,
      outDir,
      screenshotsDir,
      startServer: (cfg) => serverMgr.startServer(cfg),
      stopServer: (pid) => serverMgr.stopServer(pid),
      transitionCoreV3: (action) => execFileSync(args.pythonExe, [path.join(worktreeDir,'scripts/acceptance/gui_fixture_transition.py'),path.join(runtimeDir,'core_v3'),action],{cwd:worktreeDir,stdio:'pipe'}),
      insertJournalV2Events: (events) =>
        insertExtraJournalV2Events(args.pythonExe, runtimeDir, worktreeDir, events),
    });

    allPassed = testResults.failures.length === 0;
  } catch (err) {
    console.error(`[runner] Specification execution exception: ${err.message}`);
    testResults = {
      completed_checks: (testResults && testResults.completed_checks) || [],
      failures: [...((testResults && testResults.failures) || []), err.stack || err.message],
    };
    allPassed = false;
  } finally {
    // Guaranteed cleanup (§7.5, §9)
    console.log('[runner] Executing cleanup of child processes and browser...');
    if (browser) {
      try {
        await browser.close();
      } catch (_) {}
    }
    serverMgr.cleanupAll();
  }

  const finalReport = {
    status: allPassed ? 'SUCCESS' : 'FAIL',
    summary: allPassed
      ? `All ${testResults.completed_checks.length} GUI browser checks passed successfully.`
      : `GUI browser checks failed with ${testResults.failures.length} errors.`,
    browser_executable: browserPath,
    playwright_core_version: '1.52.0',
    completed_checks: testResults.completed_checks,
    failures: testResults.failures,
    cleanup_receipt: {
      cleaned_pids: serverMgr.killedPids,
      browser_closed: true,
      timestamp: new Date().toISOString(),
    },
    timestamp: new Date().toISOString(),
  };

  fs.writeFileSync(reportPath, JSON.stringify(finalReport, null, 2), 'utf-8');
  console.log(`[runner] Final report written to ${reportPath}`);

  process.exit(allPassed ? 0 : 1);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[runner] Fatal unhandled error: ${err.stack || err}`);
    process.exit(1);
  });
}

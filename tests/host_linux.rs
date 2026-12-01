//! Linux host-backend acceptance. These run under nextest without root.
//! Bubblewrap has to win the probe: a Landlock-only result is a failure,
//! because the projection checks need the bind mounts.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arkham_config::{SandboxStore, WriteProfile};
use arkham_session_protocol::{ControlRequest, RegisterRequest, encode_request};
use rustix::process::{Pid, Signal, kill_process};

struct Isolated {
  runtime: tempfile::TempDir,
  home: tempfile::TempDir,
  config_home: tempfile::TempDir,
  fnox_dir: tempfile::TempDir,
  ca_file: PathBuf,
  path: std::ffi::OsString,
  /// The daemon and agent reach the user's systemd manager through this bus.
  bus: Option<std::ffi::OsString>,
}

impl Isolated {
  fn new() -> Self {
    let runtime = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let config_home = tempfile::tempdir().unwrap();
    let fnox_dir = tempfile::tempdir().unwrap();
    let ca_file = runtime.path().join("ca.pem");
    // tempfile creates directories with the process umask; a login umask of 002 would make it group-writable.
    std::fs::set_permissions(runtime.path(), Permissions::from_mode(0o700)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
    Self {
      runtime,
      home,
      config_home,
      fnox_dir,
      ca_file,
      path,
      bus,
    }
  }

  fn command(&self, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_arkham"));
    command.args(args).env_clear().envs(self.envs());
    command
  }

  fn envs(&self) -> Vec<(&str, &std::ffi::OsStr)> {
    let mut envs = vec![
      ("PATH", self.path.as_os_str()),
      ("HOME", self.home.path().as_os_str()),
      ("USER", "ubuntu".as_ref()),
      ("LOGNAME", "ubuntu".as_ref()),
      ("XDG_RUNTIME_DIR", self.runtime.path().as_os_str()),
      ("XDG_CONFIG_HOME", self.config_home.path().as_os_str()),
      ("FNOX_CONFIG_DIR", self.fnox_dir.path().as_os_str()),
      ("ARKHAM_CA_FILE", self.ca_file.as_os_str()),
      ("HTTP_PROXY", "http://secret-proxy.invalid".as_ref()),
      ("http_proxy", "http://secret-proxy.invalid".as_ref()),
      ("HTTPS_PROXY", "http://secret-proxy.invalid".as_ref()),
      ("ALL_PROXY", "http://secret-proxy.invalid".as_ref()),
    ];
    if let Some(bus) = &self.bus {
      envs.push(("DBUS_SESSION_BUS_ADDRESS", bus.as_os_str()));
    }
    envs
  }
}

struct Daemon {
  child: Child,
}

impl Daemon {
  fn start(isolated: &Isolated) -> Self {
    Self::start_with(isolated, &[])
  }

  fn start_with(isolated: &Isolated, extra: &[(&str, &str)]) -> Self {
    let mut command = isolated.command(&["daemon", "run"]);
    command
      .env("ARKHAM_LISTEN", "127.0.0.1:0")
      .stdout(Stdio::null())
      .stderr(Stdio::piped());
    for (key, value) in extra {
      command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      let mut buf = Vec::new();
      let mut byte = [0u8; 1];
      while stderr.read(&mut byte).unwrap_or(0) == 1 {
        buf.push(byte[0]);
        if buf.windows(13).any(|window| window == b"daemon: ready") {
          let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
          let _ = std::io::copy(&mut stderr, &mut std::io::sink());
          return;
        }
      }
      let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
    });
    let stderr = rx.recv_timeout(Duration::from_secs(60)).unwrap_or_else(|_| String::new());
    if !stderr.contains("daemon: ready") {
      let _ = child.kill();
      let _ = child.wait();
      panic!("daemon did not become ready: {stderr}");
    }
    Self { child }
  }
}

impl Drop for Daemon {
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

fn wait_child(child: &mut Child, limit: Duration) -> std::process::ExitStatus {
  let started = Instant::now();
  loop {
    if let Some(status) = child.try_wait().unwrap() {
      return status;
    }
    if started.elapsed() > limit {
      let _ = child.kill();
      let _ = child.wait();
      panic!("command exceeded {limit:?}");
    }
    std::thread::sleep(Duration::from_millis(50));
  }
}

#[test]
fn two_projects_share_a_sandbox_until_both_agents_exit() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path().canonicalize().unwrap();
  let nested = root.join("nested");
  std::fs::create_dir(root.join(".git")).unwrap();
  std::fs::create_dir_all(nested.join(".git")).unwrap();
  std::fs::write(nested.join("fnox.toml"), "# nested\n").unwrap();
  let state = isolated.runtime.path().join("state");
  let store = SandboxStore::at(&state);
  let _daemon = Daemon::start_with(&isolated, &[("ARKHAM_STATE_DIR", state.to_str().unwrap())]);
  let launch = |cwd: &Path| {
    let mut child = isolated
      .command(&["agent", "--", "sh", "-c", "pwd; read -r release"])
      .current_dir(cwd)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .spawn()
      .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      let mut line = String::new();
      BufReader::new(stdout).read_line(&mut line).unwrap();
      tx.send(line).unwrap();
    });
    assert_eq!(Path::new(rx.recv_timeout(Duration::from_secs(15)).unwrap().trim()), cwd);
    child
  };
  let mut first = launch(&root);
  let ids = store.sandbox_ids().unwrap();
  assert_eq!(ids.len(), 1);
  let sandbox = store.sandbox(ids[0]);
  let mut second = launch(&nested);
  assert_eq!(store.sandbox_ids().unwrap(), ids);
  let record = sandbox.record().unwrap().unwrap();
  let agent = |pid| record.agents.iter().find(|agent| agent.pid == pid).unwrap().project;
  let first_project = agent(first.id());
  let second_project = agent(second.id());
  assert_ne!(first_project, second_project);
  for (id, path) in [(first_project, root.as_path()), (second_project, nested.as_path())] {
    assert_eq!(sandbox.project(id).record().unwrap().unwrap().root, path);
  }
  first.stdin.take().unwrap().write_all(b"done\n").unwrap();
  assert!(wait_child(&mut first, Duration::from_secs(5)).success());
  assert_eq!(store.sandbox_ids().unwrap(), ids);
  assert!(second.try_wait().unwrap().is_none());
  second.stdin.take().unwrap().write_all(b"done\n").unwrap();
  assert!(wait_child(&mut second, Duration::from_secs(5)).success());
  let started = Instant::now();
  while !store.sandbox_ids().unwrap().is_empty() {
    assert!(
      started.elapsed() < Duration::from_secs(5),
      "sandbox remained after its last agent exited"
    );
    std::thread::sleep(Duration::from_millis(10));
  }
}

#[test]
fn live_agent_is_frozen_then_resumes_with_its_issued_decoy() {
  const ACCESS: &str = "witness-access-value";
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  std::fs::create_dir(root.join(".git")).unwrap();
  std::fs::create_dir(root.join(".config")).unwrap();
  std::fs::write(
    root.join("fnox.toml"),
    "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nISSUER = { provider = \"plain\", value = \"issuer-client-value\" }\nACCESS = { provider = \"plain\", value = \"previous-access-value\" }\n",
  )
  .unwrap();
  let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
  let port = upstream.local_addr().unwrap().port();
  std::fs::write(
    root.join(".config/arkham.toml"),
    format!(
      "[proxy.resolve]\n\"issuer.test\" = [\"127.0.0.1\"]\n\n[rules.issuer]\nenv = \"ISSUER\"\nallow = [\"http://issuer.test:{port}\"]\n\n[rules.issuer.oauth2]\nflow = \"refresh\"\ntoken_url = \"http://issuer.test:{port}/token\"\naccess_key = \"ACCESS\"\n"
    ),
  )
  .unwrap();
  let witness = std::thread::spawn(move || witness_oauth_restart(&upstream, ACCESS));
  let state = isolated.runtime.path().join("state");
  let settings = [("ARKHAM_STATE_DIR", state.to_str().unwrap())];
  let mut daemon = Daemon::start_with(&isolated, &settings);
  let script = r#"
    set -eu
    base="http://issuer.test:$1"
    response=$(curl -fsS --noproxy '*' --max-time 5 --resolve "issuer.test:$1:192.0.2.1" -X POST "$base/token")
    token=${response#*'"access_token":"'}
    token=${token%%'"'*}
    test -n "$token"
    printf '%s\n' "$token"
    read -r resume
    curl -fsS --max-time 5 --resolve "issuer.test:$1:192.0.2.1" -H "Authorization: Bearer $token" "$base/use"
    printf '\n'
  "#;
  let mut agent = isolated
    .command(&["agent", "--", "sh", "-c", script, "agent", &port.to_string()])
    .current_dir(root)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
  let stdout = agent.stdout.take().unwrap();
  let (tx, rx) = std::sync::mpsc::channel();
  std::thread::spawn(move || {
    for line in BufReader::new(stdout).lines() {
      tx.send(line.unwrap()).unwrap();
    }
  });
  let token = rx.recv_timeout(Duration::from_secs(15)).unwrap();
  assert!(!token.is_empty() && token != ACCESS, "agent only receives an access-token decoy");
  let store = SandboxStore::at(&state);
  let ids = store.sandbox_ids().unwrap();
  let [id] = ids.as_slice() else {
    panic!("expected one live sandbox, got {ids:?}")
  };
  let sandbox = store.sandbox(*id);
  let record = sandbox.record().unwrap().unwrap();
  let wrapper = record.agents.iter().find(|member| member.pid == agent.id()).unwrap();
  let project = sandbox.project(wrapper.project);
  assert!(project.minted().unwrap().iter().any(|pair| pair.decoy == token));
  let minted = state.join(format!("sandboxes/{id}/projects/{}/minted.toml", wrapper.project));
  assert!(!std::fs::read_to_string(minted).unwrap().contains(ACCESS));
  let frozen = record.cgroup.join("cgroup.freeze");
  let daemon_pid = Pid::from_raw(i32::try_from(daemon.child.id()).unwrap()).unwrap();
  kill_process(daemon_pid, Signal::TERM).unwrap();
  assert!(wait_child(&mut daemon.child, Duration::from_secs(10)).success());
  assert_eq!(std::fs::read_to_string(&frozen).unwrap().trim(), "1");
  assert!(agent.try_wait().unwrap().is_none());
  let _restarted = Daemon::start_with(&isolated, &settings);
  assert_eq!(std::fs::read_to_string(&frozen).unwrap().trim(), "0");
  agent.stdin.take().unwrap().write_all(b"resume\n").unwrap();
  assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "accepted");
  assert!(wait_child(&mut agent, Duration::from_secs(5)).success());
  witness.join().unwrap();
}

fn witness_oauth_restart(upstream: &TcpListener, access: &str) {
  for issuing in [true, false] {
    let (mut stream, _) = upstream.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(&mut stream);
    let mut request = String::new();
    loop {
      let start = request.len();
      assert_ne!(reader.read_line(&mut request).unwrap(), 0);
      if &request[start..] == "\r\n" {
        break;
      }
    }
    let body = if issuing {
      assert!(request.starts_with("POST /token "));
      format!(r#"{{"access_token":"{access}"}}"#)
    } else if request.lines().any(|line| {
      line
        .split_once(':')
        .is_some_and(|(header, value)| header.eq_ignore_ascii_case("authorization") && value.trim().strip_prefix("Bearer ") == Some(access))
    }) {
      "accepted".to_string()
    } else {
      "rejected".to_string()
    };
    write!(
      stream,
      "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    )
    .unwrap();
  }
}

#[test]
fn the_sandbox_env_comes_from_the_agent() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  std::fs::create_dir_all(root.join(".config/arkham")).unwrap();
  std::fs::write(
    root.join(".config/arkham/config.toml"),
    "[workspace]\npassthrough = [\"FROM_AGENT\", \"ONLY_DAEMON\"]\n",
  )
  .unwrap();
  std::fs::write(root.join("fnox.toml"), "# workspace\n").unwrap();
  let _daemon = Daemon::start_with(
    &isolated,
    &[
      ("ONLY_DAEMON", "from-daemon"),
      ("TERM", "daemon-term"),
      ("FROM_AGENT", "from-daemon"),
    ],
  );
  let output = isolated
    .command(&[
      "agent",
      "--",
      "sh",
      "-c",
      "printf 'TERM:%s\\nFROM:%s\\nONLY:%s\\n' \"$TERM\" \"$FROM_AGENT\" \"$ONLY_DAEMON\"",
    ])
    .current_dir(root)
    .env("TERM", "agent-term")
    .env("FROM_AGENT", "from-agent")
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert_eq!(line_of(&stdout, "TERM"), "agent-term", "{stdout}{stderr}");
  assert_eq!(line_of(&stdout, "FROM"), "from-agent", "{stdout}{stderr}");
  assert_eq!(line_of(&stdout, "ONLY"), "", "{stdout}{stderr}");
  assert!(!stdout.contains("from-daemon"), "{stdout}");
  assert!(!stdout.contains("daemon-term"), "{stdout}");
}

#[test]
fn non_unicode_agent_environment_fails_without_exposing_its_value() {
  use std::os::unix::ffi::OsStringExt as _;
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "# workspace\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let value = std::ffi::OsString::from_vec(b"PRIVATE_ENV_MARKER\xff".to_vec());
  let output = isolated
    .command(&["agent", "--", "echo", "COMMAND_RAN"])
    .env("NON_UNICODE", value)
    .current_dir(workspace.path())
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(stderr.contains("agent environment contains non-Unicode data"), "{stderr}");
  assert!(!stderr.contains("panicked") && !stderr.contains("PRIVATE_ENV_MARKER"), "{stderr}");
  assert!(!stdout.contains("COMMAND_RAN"), "{stdout}");
}

#[test]
fn custom_ca_bundle_and_key_aliases_are_hidden_in_every_profile() {
  let mut isolated = Isolated::new();
  let base = tempfile::Builder::new().tempdir_in("/var/tmp").unwrap();
  let root = base.path().join("project");
  let include = base.path().join("included");
  std::fs::create_dir_all(root.join(".config/arkham")).unwrap();
  std::fs::create_dir_all(&include).unwrap();
  std::fs::write(root.join("fnox.toml"), "# workspace\n").unwrap();
  std::fs::write(
    root.join(".config/arkham/config.toml"),
    "[workspace]\ninclude = [\"../included\"]\n",
  )
  .unwrap();
  isolated.ca_file = include.join("custom.pem");
  let _daemon = Daemon::start(&isolated);
  std::fs::hard_link(&isolated.ca_file, root.join("bundle-hard")).unwrap();
  std::fs::hard_link(include.join("custom.key"), root.join("key-hard")).unwrap();
  std::os::unix::fs::symlink(&isolated.ca_file, root.join("bundle-link")).unwrap();
  let script = format!(
    "set -eu\nfor file in bundle-hard bundle-link key-hard '{}/custom.pem' '{}/custom.key'; do\n  if cat \"$file\" 2>/dev/null | grep -q 'PRIVATE KEY'; then exit 41; fi\ndone\ngrep -q 'BEGIN CERTIFICATE' /arkham/ca.pem\nopenssl x509 -in /arkham/ca.pem -noout\nif grep -q 'PRIVATE KEY' /arkham/ca.pem; then exit 42; fi\n",
    include.display(),
    include.display()
  );
  for profile in ["read-only", "workspace-write", "danger-full-access"] {
    let output = isolated
      .command(&["agent", "--write-profile", profile, "--", "sh", "-c", &script])
      .current_dir(&root)
      .output()
      .unwrap();
    assert!(
      output.status.success(),
      "{profile}: stdout={} stderr={}",
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    );
  }
}

#[test]
fn activation_without_self_placement_is_rejected() {
  use std::io::BufRead as _;
  use std::os::unix::net::UnixStream;

  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "# workspace\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let before = std::fs::read_to_string("/proc/self/cgroup").unwrap();
  let mut stream = UnixStream::connect(isolated.runtime.path().join("arkham/daemon.sock")).unwrap();
  let mut request = encode_request(&ControlRequest::Register(RegisterRequest {
    cwd: workspace.path().to_path_buf(),
    profile: WriteProfile::WorkspaceWrite,
    env: BTreeMap::new(),
  }))
  .unwrap();
  request.push(b'\n');
  stream.write_all(&request).unwrap();
  let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
  let mut response = String::new();
  reader.read_line(&mut response).unwrap();
  let response: serde_json::Value = serde_json::from_str(&response).unwrap();
  assert_eq!(response["type"], "join");
  assert!(response["cgroup"].is_string(), "{response}");
  assert!(response["plan"].is_null(), "{response}");
  writeln!(stream, "activate").unwrap();
  let mut response = String::new();
  reader.read_line(&mut response).unwrap();
  let response: serde_json::Value = serde_json::from_str(&response).unwrap();
  assert_eq!(response["type"], "rejected");
  assert!(response["error"].is_string(), "{response}");
  assert_eq!(std::fs::read_to_string("/proc/self/cgroup").unwrap(), before);
}

#[test]
fn a_wrapper_never_starts_the_command_without_activation_acknowledgement() {
  use std::io::BufRead as _;
  use std::os::unix::net::UnixListener;

  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let socket_dir = isolated.runtime.path().join("arkham");
  std::fs::create_dir(&socket_dir).unwrap();
  std::fs::set_permissions(&socket_dir, Permissions::from_mode(0o700)).unwrap();
  let listener = UnixListener::bind(socket_dir.join("daemon.sock")).unwrap();
  std::fs::set_permissions(socket_dir.join("daemon.sock"), std::fs::Permissions::from_mode(0o600)).unwrap();
  let unit = isolated.runtime.path().join("fake-unit");
  let cgroup = unit.join("arkham-host").join("1-1").join("project");
  std::fs::create_dir_all(&cgroup).unwrap();
  std::fs::write(unit.join("cgroup.procs"), "").unwrap();
  std::fs::write(cgroup.join("cgroup.procs"), "").unwrap();
  let root = workspace.path().to_path_buf();
  let marker = root.join("command-ran");
  let server = std::thread::spawn(move || {
    let (mut stream, _) = listener.accept().unwrap();
    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let response = serde_json::json!({ "type": "join", "cgroup": cgroup });
    writeln!(stream, "{response}").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "activate\n");
  });
  let output = isolated
    .command(&["agent", "--", "touch", marker.to_str().unwrap()])
    .current_dir(workspace.path())
    .output()
    .unwrap();
  server.join().unwrap();
  assert!(!output.status.success(), "{output:?}");
  assert!(!marker.exists(), "command ran before daemon activation");
}

#[test]
fn agent_refuses_to_start_without_a_daemon() {
  let isolated = Isolated::new();
  let marker = isolated.runtime.path().join("marker");
  let output = isolated
    .command(&["agent", "--", "touch", marker.to_str().unwrap()])
    .output()
    .unwrap();
  assert!(!output.status.success(), "agent started without a daemon: {output:?}");
  assert!(!marker.exists(), "the command ran without a daemon");
}

#[test]
fn a_daemon_does_not_adopt_a_process_that_started_first() {
  let isolated = Isolated::new();
  let mut sleeper = Command::new("sleep").arg("60").spawn().unwrap();
  let _daemon = Daemon::start(&isolated);
  let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", sleeper.id())).unwrap();
  assert!(!cgroup.contains("arkham-host"), "{cgroup}");
  let _ = sleeper.kill();
  let _ = sleeper.wait();
}

#[test]
fn the_daemon_refuses_a_non_loopback_listen_address() {
  let isolated = Isolated::new();
  let output = isolated
    .command(&["daemon", "run"])
    .env("ARKHAM_LISTEN", "0.0.0.0:8080")
    .output()
    .unwrap();
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stderr}");
  assert!(stderr.contains("non-loopback"), "{stderr}");
  assert!(!stderr.contains("daemon: ready"), "{stderr}");
}

#[test]
fn bwrap_hides_secret_files_and_proxy_env() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  std::fs::create_dir_all(root.join(".config/arkham")).unwrap();
  std::fs::write(
    root.join(".config/arkham/config.toml"),
    "[workspace]\npassthrough = [\"HTTP_PROXY\"]\n",
  )
  .unwrap();
  let secret = "# REAL_SECRET_VALUE\n";
  std::fs::write(root.join("fnox.toml"), format!("import = [\"imported.toml\"]\n{secret}")).unwrap();
  std::fs::write(root.join("imported.toml"), secret).unwrap();
  std::fs::write(root.join(".fnox.local.toml"), secret).unwrap();
  std::fs::hard_link(root.join("fnox.toml"), root.join("secret-hard")).unwrap();
  std::os::unix::fs::symlink(root.join("fnox.toml"), root.join("secret-symlink")).unwrap();
  let outside_hard = isolated.home.path().join("secret-hard");
  std::fs::hard_link(root.join("fnox.toml"), &outside_hard).unwrap();
  let outside_sym = isolated.home.path().join("secret-symlink");
  std::os::unix::fs::symlink(root.join("fnox.toml"), &outside_sym).unwrap();
  let age = isolated.fnox_dir.path().join("age.txt");
  std::fs::write(&age, "AGE-SECRET-KEY-REAL\n").unwrap();
  let host_tmp = std::env::temp_dir().join(format!("arkham-host-marker-{}", std::process::id()));
  std::fs::write(&host_tmp, "HOST-TMP-MARKER\n").unwrap();

  let script = root.join("probe.sh");
  write_probe(&script, &outside_hard, &outside_sym, &age, &host_tmp);
  let _daemon = Daemon::start(&isolated);
  let stdout = root.join("stdout.txt");
  let stderr = root.join("stderr.txt");
  let mut child = isolated
    .command(&["agent", "--", "sh", "probe.sh"])
    .current_dir(root)
    .env("HTTP_PROXY", "http://wrapper-proxy.invalid")
    .stdout(File::create(&stdout).unwrap())
    .stderr(File::create(&stderr).unwrap())
    .spawn()
    .unwrap();
  let status = wait_child(&mut child, Duration::from_secs(120));
  let out = std::fs::read_to_string(&stdout).unwrap();
  let err = std::fs::read_to_string(&stderr).unwrap();
  assert!(status.success(), "status {status:?}\nstdout:\n{out}\nstderr:\n{err}");
  assert!(err.contains("runner: bwrap"), "{err}");
  assert!(err.contains("enforcement: full"), "{err}");
  assert!(!out.contains("REAL_SECRET_VALUE"), "{out}");
  assert!(!out.contains("AGE-SECRET-KEY-REAL"), "{out}");
  assert!(!out.contains("PRIVATE KEY"), "{out}");

  for label in ["FILE", "LOCAL", "IMPORT", "HARD", "SYM"] {
    let line = line_of(&out, label);
    assert!(!line.is_empty(), "{label} was empty\n{out}");
    assert!(!line.contains("REAL_SECRET_VALUE"), "{label}: {line}");
    assert!(line.contains("arkham-decoy"), "{label}: {line}");
  }
  for label in ["OUTHARD", "OUTSYM"] {
    let line = line_of(&out, label);
    assert!(
      line.is_empty() || line.contains("arkham-decoy"),
      "{label} was neither empty nor a decoy: {line}"
    );
    assert!(!line.contains("REAL_SECRET_VALUE"), "{label}: {line}");
  }
  let ca = line_of(&out, "CA");
  assert!(ca.contains("BEGIN CERTIFICATE"), "{ca}");
  assert!(!ca.contains("PRIVATE KEY"), "{ca}");
  assert_eq!(line_of(&out, "SSL"), "/arkham/ca.pem");
  assert_eq!(line_of(&out, "NODE"), "/arkham/ca.pem");
  assert_eq!(line_of(&out, "REQ"), "/arkham/ca.pem");
  assert_eq!(line_of(&out, "CGROUP").trim(), "0::/", "{out}");
  assert_ne!(line_of(&out, "OUTSIDE"), "0", "a path outside the workspace was writable");
  assert_ne!(line_of(&out, "WRITE"), "0", "the forged file accepted a write");
  assert_ne!(line_of(&out, "AGEWRITE"), "0", "the age file accepted a write");
  assert!(line_of(&out, "AGE").contains("ARKHAM-DECOY-KEY"), "{out}");
  assert!(!line_of(&out, "AGE").contains("AGE-SECRET-KEY-REAL"), "{out}");
  assert!(!line_of(&out, "TMP").contains("HOST-TMP-MARKER"), "{out}");
  assert_eq!(line_of(&out, "WROTE"), "ok");

  let env_out = std::fs::read_to_string(root.join("env-out")).unwrap();
  let lowered = env_out.to_ascii_lowercase();
  assert!(!lowered.contains("http_proxy"), "{env_out}");
  assert!(!lowered.contains("https_proxy"), "{env_out}");
  assert!(!lowered.contains("all_proxy"), "{env_out}");
  assert!(!outside_hard_changed(&outside_hard), "hard link write reached the host");
  assert_eq!(
    std::fs::read_to_string(root.join("fnox.toml")).unwrap(),
    format!("import = [\"imported.toml\"]\n{secret}")
  );
  assert_eq!(std::fs::read_to_string(&age).unwrap(), "AGE-SECRET-KEY-REAL\n");
  assert!(!isolated.home.path().join("outside-probe").exists());
  assert!(!std::env::temp_dir().join(format!("from-agent-{}", std::process::id())).exists());
  assert_eq!(std::fs::read_to_string(&host_tmp).unwrap(), "HOST-TMP-MARKER\n");
  let _ = std::fs::remove_file(&host_tmp);
}

#[test]
fn agent_with_bwrap_unavailable_starts_nothing_and_hides_the_secret() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let secret = "# REAL_SECRET_VALUE\n";
  std::fs::write(workspace.path().join("fnox.toml"), secret).unwrap();
  let fake = tempfile::tempdir().unwrap();
  std::fs::write(fake.path().join("bwrap"), "#!/bin/sh\nexit 1\n").unwrap();
  std::fs::set_permissions(fake.path().join("bwrap"), std::fs::Permissions::from_mode(0o755)).unwrap();
  let mut path = fake.path().as_os_str().to_os_string();
  path.push(":");
  path.push(&isolated.path);
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "cat", "fnox.toml"])
    .current_dir(workspace.path())
    .env("PATH", path)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "agent started without bubblewrap\n{stdout}{stderr}");
  assert!(
    !stdout.contains("REAL_SECRET_VALUE") && !stderr.contains("REAL_SECRET_VALUE"),
    "{stdout}{stderr}"
  );
}

#[test]
fn no_child_runs_when_neither_probe_accepts() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  let marker = workspace.path().join("ran");
  let fake = tempfile::tempdir().unwrap();
  std::fs::write(fake.path().join("bwrap"), "#!/bin/sh\nexit 1\n").unwrap();
  std::fs::set_permissions(fake.path().join("bwrap"), std::fs::Permissions::from_mode(0o755)).unwrap();
  let mut path = fake.path().as_os_str().to_os_string();
  path.push(":");
  path.push(&isolated.path);
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "touch", marker.to_str().unwrap()])
    .current_dir(workspace.path())
    .env("PATH", path)
    .output()
    .unwrap();
  assert!(!output.status.success(), "{output:?}");
  assert!(!marker.exists(), "a child ran after both probes failed");
}

#[test]
fn fnox_projection_names_are_forged() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let secret = "# REAL_SECRET_VALUE\n";
  std::fs::write(root.join(".fnox.toml"), secret).unwrap();
  std::fs::write(root.join(".fnox.work.toml"), secret).unwrap();
  std::fs::write(isolated.fnox_dir.path().join("config.toml"), secret).unwrap();
  let script = root.join("names.sh");
  std::fs::write(
    &script,
    format!(
      "one() {{ printf '%s\\n' \"$1:$(cat \"$2\" 2>/dev/null | tr '\\n' ' ')\"; }}\none DOT .fnox.toml\none PROFILE .fnox.work.toml\none GLOBAL {}\n",
      isolated.fnox_dir.path().join("config.toml").display()
    ),
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "sh", "names.sh"])
    .current_dir(root)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  for label in ["DOT", "PROFILE", "GLOBAL"] {
    let line = line_of(&stdout, label);
    assert!(line.contains("arkham-decoy"), "{label}: {line}\n{stdout}");
    assert!(!line.contains("REAL_SECRET_VALUE"), "{label}: {line}");
  }
}

#[test]
fn the_secret_set_does_not_change_after_launch() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let other = root.join("other");
  std::fs::create_dir(&other).unwrap();
  std::fs::write(root.join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  std::fs::write(other.join("fnox.toml"), "# OTHER_SECRET_MARKER\n").unwrap();
  let ready = root.join("ready");
  let go = root.join("go");
  let script = root.join("hold.sh");
  std::fs::write(
    &script,
    format!(
      "echo ready > '{}'\nwhile [ ! -f '{}' ]; do sleep 0.05; done\nprintf '%s\\n' \"ROOT:$(cat fnox.toml | tr '\\n' ' ')\"\ncd other\nprintf '%s\\n' \"NEST:$(cat fnox.toml | tr '\\n' ' ')\"\nprintf '%s\\n' \"ABS:$(cat '{}' | tr '\\n' ' ')\"\n",
      ready.display(),
      go.display(),
      other.join("fnox.toml").display()
    ),
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let mut child = isolated
    .command(&["agent", "--", "sh", "hold.sh"])
    .current_dir(root)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let started = Instant::now();
  while !ready.exists() {
    if started.elapsed() > Duration::from_secs(30) {
      let _ = child.kill();
      panic!("session did not become ready");
    }
    std::thread::sleep(Duration::from_millis(20));
  }
  std::fs::write(root.join("fnox.toml"), "NEW_SECRET_MARKER\n").unwrap();
  std::fs::write(other.join("fnox.toml"), "NEW_SECRET_MARKER\n").unwrap();
  std::fs::write(&go, "go\n").unwrap();
  let output = child.wait_with_output().unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  for label in ["ROOT", "NEST", "ABS"] {
    let line = line_of(&stdout, label);
    assert!(line.contains("arkham-decoy"), "{label}: {line}\n{stdout}");
    assert!(
      !line.contains("NEW_SECRET_MARKER") && !line.contains("OTHER_SECRET_MARKER"),
      "{label}: {line}"
    );
  }
  assert!(
    !stderr.contains("NEW_SECRET_MARKER") && !stderr.contains("OTHER_SECRET_MARKER"),
    "{stderr}"
  );
}

#[test]
fn a_peer_with_the_wrong_uid_gets_no_plan() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "REAL_SECRET_VALUE\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let sock = isolated.runtime.path().join("arkham").join("daemon.sock");
  std::fs::set_permissions(isolated.runtime.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
  std::fs::set_permissions(isolated.runtime.path().join("arkham"), std::fs::Permissions::from_mode(0o755)).unwrap();
  std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o777)).unwrap();
  let output = Command::new("sudo")
    .args([
      "-n",
      "-u",
      "nobody",
      "python3",
      "-c",
      "import socket,sys\ns=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\ns.settimeout(5)\ns.connect(sys.argv[1])\ntry:\n s.sendall(b'{\"cwd\":\"/tmp\",\"profile\":\"workspace-write\"}\\n')\n sys.stdout.buffer.write(s.recv(65536))\nexcept (BrokenPipeError, ConnectionResetError):\n pass\n",
      sock.to_str().unwrap(),
    ])
    .output()
    .unwrap();
  let text = String::from_utf8_lossy(&output.stdout);
  let err = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{text}{err}");
  assert!(!text.contains("\"plan\""), "{text}");
  assert!(!text.contains("REAL_SECRET_VALUE"), "{text}");
}

#[test]
fn an_unset_runtime_dir_does_not_use_a_tmp_socket_directory() {
  let uid = current_uid();
  let dir = format!("/tmp/arkham-{uid}");
  let _cleanup = SudoRemove(dir.clone());
  let removed = Command::new("sudo").args(["-n", "rm", "-rf", &dir]).status().unwrap();
  assert!(removed.success(), "could not clear {dir}");
  let made = Command::new("sudo")
    .args(["-n", "-u", "nobody", "mkdir", "-p", &dir])
    .status()
    .unwrap();
  assert!(made.success(), "could not plant {dir}");
  let isolated = Isolated::new();
  let mut child = isolated
    .command(&["daemon", "run"])
    .env_remove("XDG_RUNTIME_DIR")
    .env("ARKHAM_LISTEN", "127.0.0.1:0")
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let mut stderr = child.stderr.take().unwrap();
  let mut buf = Vec::new();
  let started = Instant::now();
  let mut byte = [0u8; 1];
  while started.elapsed() < Duration::from_secs(5) {
    if stderr.read(&mut byte).unwrap_or(0) == 0 {
      break;
    }
    buf.push(byte[0]);
    if buf.windows(13).any(|window| window == b"daemon: ready") {
      break;
    }
  }
  let _ = child.kill();
  let _ = child.wait();
  let text = String::from_utf8_lossy(&buf);
  assert!(!text.contains("daemon: ready"), "{text}");
}

#[test]
fn a_root_owned_cgroup_names_the_denial_and_hides_the_secret() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let secret = "# REAL_SECRET_VALUE\n";
  std::fs::write(workspace.path().join("fnox.toml"), secret).unwrap();
  let daemon = Daemon::start(&isolated);
  let pid = daemon.child.id().to_string();
  let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
  let rel = cgroup.lines().find_map(|line| line.strip_prefix("0::")).unwrap();
  let parent = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
  let locked = parent.join(format!("arkham-locked-{}", std::process::id()));
  let locked_arg = locked.to_str().unwrap().to_string();
  let made = Command::new("sudo").args(["-n", "mkdir", "-p", &locked_arg]).status().unwrap();
  assert!(made.success(), "mkdir {locked_arg}");
  for args in [["chown", "root:root", locked_arg.as_str()], ["chmod", "755", locked_arg.as_str()]] {
    let status = Command::new("sudo").arg("-n").args(args).status().unwrap();
    assert!(status.success(), "{args:?}");
  }
  let _locked = CgroupDir(locked.clone());
  let procs = locked.join("cgroup.procs");
  let mut migrate = Command::new("sudo")
    .args(["-n", "tee", procs.to_str().unwrap()])
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let mut stdin = migrate.stdin.take().unwrap();
  stdin.write_all(pid.as_bytes()).unwrap();
  drop(stdin);
  let wrote = migrate.wait_with_output().unwrap();
  assert!(wrote.status.success(), "{}", String::from_utf8_lossy(&wrote.stderr));
  let output = isolated
    .command(&["agent", "--", "cat", "fnox.toml"])
    .current_dir(workspace.path())
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(stderr.contains("session cgroup"), "{stderr}");
  assert!(stderr.to_ascii_lowercase().contains("permission denied"), "{stderr}");
  assert!(
    !stdout.contains("REAL_SECRET_VALUE") && !stderr.contains("REAL_SECRET_VALUE"),
    "{stdout}{stderr}"
  );
  drop(daemon);
}

struct CgroupDir(PathBuf);

impl Drop for CgroupDir {
  fn drop(&mut self) {
    if let Ok(text) = std::fs::read_to_string(self.0.join("cgroup.procs")) {
      for pid in text.split_whitespace() {
        let _ = Command::new("sudo").args(["-n", "kill", "-9", pid]).status();
      }
    }
    let _ = Command::new("sudo").args(["-n", "rmdir", &self.0.to_string_lossy()]).status();
  }
}

#[test]
fn the_wrapper_refuses_a_socket_it_does_not_own() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let sock = isolated.runtime.path().join("arkham").join("daemon.sock");
  std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666)).unwrap();
  let chown = Command::new("sudo")
    .args(["-n", "chown", "nobody", sock.to_str().unwrap()])
    .status()
    .unwrap();
  assert!(chown.success(), "chown failed");
  let output = isolated
    .command(&["agent", "--", "cat", "fnox.toml"])
    .current_dir(workspace.path())
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(
    !stdout.contains("REAL_SECRET_VALUE") && !stderr.contains("REAL_SECRET_VALUE"),
    "{stdout}{stderr}"
  );
  assert!(!stderr.contains("enforcement:"), "{stderr}");
}

#[test]
fn a_nested_fnox_file_stays_forged_after_chdir() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  std::fs::create_dir(root.join("nested")).unwrap();
  std::fs::write(root.join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  std::fs::write(root.join("nested").join("fnox.toml"), "# NESTED_SECRET_VALUE\n").unwrap();
  let script = root.join("chdir.sh");
  std::fs::write(&script, "cd nested\nprintf '%s\\n' \"NEST:$(cat fnox.toml 2>/dev/null)\"\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "sh", "chdir.sh"])
    .current_dir(root)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert!(stdout.contains("arkham-decoy"), "{stdout}");
  assert!(!stdout.contains("NESTED_SECRET_VALUE"), "{stdout}");
  assert!(!stdout.contains("REAL_SECRET_VALUE"), "{stdout}");
}

#[test]
fn the_daemon_does_not_create_a_tmp_socket_dir() {
  let uid = current_uid();
  let dir = format!("/tmp/arkham-{uid}");
  let _cleanup = SudoRemove(dir.clone());
  let _ = Command::new("sudo").args(["-n", "rm", "-rf", &dir]).status();
  let isolated = Isolated::new();
  let mut child = isolated
    .command(&["daemon", "run"])
    .env_remove("XDG_RUNTIME_DIR")
    .env("ARKHAM_LISTEN", "127.0.0.1:0")
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let mut stderr = child.stderr.take().unwrap();
  let mut buf = Vec::new();
  let started = Instant::now();
  let mut byte = [0u8; 1];
  while started.elapsed() < Duration::from_secs(5) {
    if stderr.read(&mut byte).unwrap_or(0) == 0 {
      break;
    }
    buf.push(byte[0]);
    if buf.windows(13).any(|window| window == b"daemon: ready") {
      break;
    }
  }
  let _ = child.kill();
  let _ = child.wait();
  let text = String::from_utf8_lossy(&buf);
  assert!(!text.contains("daemon: ready"), "{text}");
  assert!(text.contains("XDG_RUNTIME_DIR"), "{text}");
  assert!(
    !Path::new(&dir).join("arkham").join("daemon.sock").exists(),
    "created a socket under {dir}"
  );
}

#[test]
fn the_wrapper_refuses_a_group_writable_socket() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  std::fs::write(workspace.path().join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let sock = isolated.runtime.path().join("arkham").join("daemon.sock");
  std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660)).unwrap();
  let output = isolated
    .command(&["agent", "--", "cat", "fnox.toml"])
    .current_dir(workspace.path())
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(
    !stdout.contains("REAL_SECRET_VALUE") && !stderr.contains("REAL_SECRET_VALUE"),
    "{stdout}{stderr}"
  );
  assert!(!stderr.contains("enforcement:"), "{stderr}");
}

#[test]
fn bwrap_registers_the_workspace_argument() {
  let isolated = Isolated::new();
  let here = tempfile::tempdir().unwrap();
  let there = tempfile::tempdir().unwrap();
  std::fs::write(here.path().join("marker.txt"), "FROM-HERE\n").unwrap();
  std::fs::write(there.path().join("marker.txt"), "FROM-THERE\n").unwrap();
  std::fs::write(there.path().join("fnox.toml"), "# workspace\n").unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", there.path().to_str().unwrap(), "--", "cat", "marker.txt"])
    .current_dir(here.path())
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert!(stdout.contains("FROM-THERE"), "{stdout}");
  assert!(!stdout.contains("FROM-HERE"), "{stdout}");
}

#[test]
fn a_symlinked_fnox_toml_and_its_target_are_forged() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let vault = root.join("vault");
  std::fs::create_dir(&vault).unwrap();
  let real = vault.join("real.toml");
  std::fs::write(&real, "# REAL_SECRET_VALUE\n").unwrap();
  std::os::unix::fs::symlink(&real, root.join("fnox.toml")).unwrap();
  std::fs::hard_link(&real, vault.join("alias.toml")).unwrap();
  let script = root.join("links.sh");
  std::fs::write(
    &script,
    "one() { printf '%s\\n' \"$1:$(cat \"$2\" 2>/dev/null | tr '\\n' ' ')\"; }\none LINK fnox.toml\none TARGET vault/real.toml\none HARD vault/alias.toml\n",
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "sh", "links.sh"])
    .current_dir(root)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  for label in ["LINK", "TARGET", "HARD"] {
    let line = line_of(&stdout, label);
    assert!(line.contains("arkham-decoy"), "{label}: {line}\n{stdout}");
    assert!(!line.contains("REAL_SECRET_VALUE"), "{label}: {line}");
  }
}

#[test]
fn a_prepare_error_does_not_reach_the_wrapper() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let marker = "MARKER_SECRET_FRAGMENT_9f3a";
  std::fs::create_dir_all(root.join(".config/arkham")).unwrap();
  std::fs::write(root.join(format!("{marker}.yaml")), format!("not: [yaml\n{marker}\n")).unwrap();
  std::fs::write(
    root.join(".config/arkham/config.toml"),
    format!("[[workspace.file_rewrite]]\nsource = \"{marker}.yaml\"\ndest = \"/opt/kube.yaml\"\nformat = \"kubeconfig\"\n"),
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated.command(&["agent", "--", "true"]).current_dir(root).output().unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(!stdout.contains(marker) && !stderr.contains(marker), "{stdout}{stderr}");
  assert!(stderr.contains("configuration could not be read"), "{stderr}");
  assert!(!stderr.contains(".yaml"), "{stderr}");
}

#[test]
fn the_sandbox_cannot_read_the_home_credential_or_the_ca_key() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  std::fs::write(root.join("fnox.toml"), "# REAL_SECRET_VALUE\n").unwrap();
  let home = login_home();
  let credential = home.join(".arkham-credential-probe");
  std::fs::write(&credential, "HOME_SECRET_MARKER\n").unwrap();
  let key_dir = home.join(".config/arkham");
  std::fs::create_dir_all(&key_dir).unwrap();
  let key = key_dir.join("ca.key");
  let created_key = !key.exists();
  if created_key {
    std::fs::write(&key, "CA_KEY_MARKER\n").unwrap();
  }
  let script = root.join("home.sh");
  std::fs::write(
    &script,
    format!(
      "one() {{ printf '%s\\n' \"$1:$(cat \"$2\" 2>/dev/null | tr '\\n' ' ')\"; }}\none FILE fnox.toml\none HOME {}\none CAKEY {}\nprintf '%s\\n' \"USR:$(ls /usr/bin/sh 2>/dev/null)\"\n",
      credential.display(),
      key.display()
    ),
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "sh", "home.sh"])
    .current_dir(root)
    .output()
    .unwrap();
  let _ = std::fs::remove_file(&credential);
  if created_key {
    let _ = std::fs::remove_file(&key);
  }
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert!(line_of(&stdout, "FILE").contains("arkham-decoy"), "{stdout}");
  assert!(!line_of(&stdout, "FILE").contains("REAL_SECRET_VALUE"), "{stdout}");
  assert!(line_of(&stdout, "USR").contains("sh"), "{stdout}");
  assert!(!stdout.contains("HOME_SECRET_MARKER"), "{stdout}");
  assert!(!stdout.contains("CA_KEY_MARKER"), "{stdout}");
  assert!(line_of(&stdout, "HOME").is_empty(), "home credential was readable: {stdout}");
  assert!(line_of(&stdout, "CAKEY").is_empty(), "CA key was readable: {stdout}");
}

#[test]
fn a_symlinked_import_and_age_key_are_forged_at_the_link_and_the_target() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path().canonicalize().unwrap();
  let outside = tempfile::tempdir().unwrap();
  let outside = outside.path().canonicalize().unwrap();
  let real_import = outside.join("real-import.toml");
  std::fs::write(&real_import, "# IMPORT_SECRET_VALUE\n").unwrap();
  std::os::unix::fs::symlink(&real_import, root.join("import-link.toml")).unwrap();
  let real_age = outside.join("real.age");
  std::fs::write(&real_age, "AGE-SECRET-KEY-REAL\n").unwrap();
  std::os::unix::fs::symlink(&real_age, root.join("age-link")).unwrap();
  std::fs::write(
    root.join("fnox.toml"),
    "import = [\"import-link.toml\"]\nage_key_file = \"age-link\"\n",
  )
  .unwrap();
  let script = root.join("links.sh");
  std::fs::write(
    &script,
    format!(
      "one() {{ printf '%s\\n' \"$1:$(cat \"$2\" 2>/dev/null | tr '\\n' ' ')\"; }}\none LINK import-link.toml\none TARGET {}\none AGELINK age-link\none AGETARGET {}\n",
      real_import.display(),
      real_age.display()
    ),
  )
  .unwrap();
  let _daemon = Daemon::start(&isolated);
  let output = isolated
    .command(&["agent", "--", "sh", "links.sh"])
    .current_dir(&root)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert!(line_of(&stdout, "LINK").contains("arkham-decoy"), "{stdout}");
  assert!(line_of(&stdout, "TARGET").contains("arkham-decoy"), "{stdout}");
  assert!(line_of(&stdout, "AGELINK").contains("ARKHAM-DECOY-KEY"), "{stdout}");
  assert!(line_of(&stdout, "AGETARGET").contains("ARKHAM-DECOY-KEY"), "{stdout}");
  assert!(!stdout.contains("IMPORT_SECRET_VALUE"), "{stdout}");
  assert!(!stdout.contains("AGE-SECRET-KEY-REAL"), "{stdout}");
}

struct SudoRemove(String);

impl Drop for SudoRemove {
  fn drop(&mut self) {
    let _ = Command::new("sudo").args(["-n", "rm", "-rf", &self.0]).status();
  }
}

fn login_home() -> PathBuf {
  let uid = current_uid().to_string();
  let text = std::fs::read_to_string("/etc/passwd").unwrap();
  let home = text.lines().find_map(|line| {
    let mut parts = line.split(':');
    if parts.nth(2) != Some(uid.as_str()) {
      return None;
    }
    parts.nth(2).map(PathBuf::from)
  });
  home.unwrap()
}

fn current_uid() -> u32 {
  let status = std::fs::read_to_string("/proc/self/status").unwrap();
  status
    .lines()
    .find_map(|line| line.strip_prefix("Uid:"))
    .unwrap()
    .split_whitespace()
    .next()
    .unwrap()
    .parse()
    .unwrap()
}

#[test]
fn a_landlock_failure_does_not_start_the_command() {
  let dir = tempfile::tempdir().unwrap();
  let missing = dir.path().join("missing-workspace");
  let plan = dir.path().join("plan.json");
  let body = format!(
    r#"{{"profile":"workspace-write","workspace":"{workspace}","binds":[],"protected":[],"ca_host":"{ca}","ca_dest":"/arkham/ca.pem","requests":"{requests}","env":[],"workdir":"/tmp","shell":"sh"}}"#,
    workspace = missing.display(),
    ca = dir.path().join("ca.pem").display(),
    requests = dir.path().join("requests").display(),
  );
  std::fs::write(&plan, body).unwrap();
  let output = Command::new(env!("CARGO_BIN_EXE_arkham"))
    .args(["--landlock-exec", plan.to_str().unwrap(), "--", "echo", "COMMAND_RAN"])
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!output.status.success(), "{stdout}{stderr}");
  assert!(!stdout.contains("COMMAND_RAN"), "{stdout}{stderr}");
  assert!(stderr.contains("landlock did not enforce the profile"), "{stderr}");
  assert!(!stderr.contains("missing-workspace"), "{stderr}");
}

#[test]
fn danger_full_access_starts_the_command() {
  let dir = tempfile::tempdir().unwrap();
  let missing = dir.path().join("missing-workspace");
  let plan = dir.path().join("plan.json");
  let body = format!(
    r#"{{"profile":"danger-full-access","workspace":"{workspace}","binds":[],"protected":[],"ca_host":"{ca}","ca_dest":"/arkham/ca.pem","requests":"{requests}","env":[],"workdir":"/tmp","shell":"sh"}}"#,
    workspace = missing.display(),
    ca = dir.path().join("ca.pem").display(),
    requests = dir.path().join("requests").display(),
  );
  std::fs::write(&plan, body).unwrap();
  let output = Command::new(env!("CARGO_BIN_EXE_arkham"))
    .args(["--landlock-exec", plan.to_str().unwrap(), "--", "echo", "COMMAND_RAN"])
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{stdout}{stderr}");
  assert!(stdout.contains("COMMAND_RAN"), "{stdout}{stderr}");
}

#[test]
fn existing_arkham_configs_and_hardlinks_are_protected_in_writable_profiles() {
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let config = root.join(".config");
  let project = config.join("arkham");
  let global = config.join("global/arkham");
  std::fs::create_dir_all(&project).unwrap();
  std::fs::create_dir_all(&global).unwrap();
  std::fs::write(project.join("config.toml"), "# PROJECT_PRIVATE_CONTENT\n").unwrap();
  std::fs::write(config.join("arkham.toml"), "# LEGACY_PRIVATE_CONTENT\n").unwrap();
  std::fs::write(global.join("config.toml"), "# GLOBAL_PRIVATE_CONTENT\n").unwrap();
  let custom = root.join("custom-global.toml");
  std::fs::write(&custom, "# CUSTOM_PRIVATE_CONTENT\n").unwrap();
  std::fs::hard_link(project.join("config.toml"), root.join("config-hardlink")).unwrap();
  let xdg = config.join("global");
  let _daemon = Daemon::start_with(
    &isolated,
    &[
      ("XDG_CONFIG_HOME", xdg.to_str().unwrap()),
      ("ARKHAM_CONFIG", custom.to_str().unwrap()),
    ],
  );
  let script = r#"
set -eu
for file in .config/arkham/config.toml .config/arkham.toml .config/global/arkham/config.toml custom-global.toml config-hardlink; do
  if cat "$file" 2>/dev/null | grep -q PRIVATE_CONTENT; then exit 11; fi
  if (echo changed > "$file") 2>/dev/null; then exit 12; fi
done
if rm .config/arkham.toml 2>/dev/null; then exit 13; fi
if mv .config/arkham .config/renamed-arkham 2>/dev/null; then exit 14; fi
if mv .config .config-renamed 2>/dev/null; then exit 15; fi
echo sibling > .config/unrelated.toml
"#;
  for profile in ["workspace-write", "danger-full-access"] {
    let output = isolated
      .command(&["agent", "--write-profile", profile, "--", "sh", "-c", script])
      .current_dir(root)
      .output()
      .unwrap();
    assert!(
      output.status.success(),
      "{profile}: stdout={} stderr={}",
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(config.join("unrelated.toml")).unwrap(), "sibling\n");
    assert_eq!(
      std::fs::read_to_string(project.join("config.toml")).unwrap(),
      "# PROJECT_PRIVATE_CONTENT\n"
    );
    assert_eq!(
      std::fs::read_to_string(config.join("arkham.toml")).unwrap(),
      "# LEGACY_PRIVATE_CONTENT\n"
    );
    assert_eq!(
      std::fs::read_to_string(global.join("config.toml")).unwrap(),
      "# GLOBAL_PRIVATE_CONTENT\n"
    );
    assert_eq!(std::fs::read_to_string(&custom).unwrap(), "# CUSTOM_PRIVATE_CONTENT\n");
  }
}

#[test]
fn symlinked_arkham_config_contents_stay_hidden_after_replacement_attempts() {
  use std::os::unix::fs::MetadataExt as _;
  let isolated = Isolated::new();
  let workspace = tempfile::tempdir().unwrap();
  let root = workspace.path();
  let config = root.join(".config");
  let real = root.join("real-config");
  std::fs::create_dir_all(&config).unwrap();
  std::fs::create_dir_all(&real).unwrap();
  std::fs::write(real.join("config.toml"), "# PROJECT_PRIVATE_CONTENT\n").unwrap();
  std::fs::write(root.join("real-legacy"), "# LEGACY_PRIVATE_CONTENT\n").unwrap();
  std::os::unix::fs::symlink("../real-config", config.join("arkham")).unwrap();
  std::os::unix::fs::symlink("../real-legacy", config.join("arkham.toml")).unwrap();
  std::fs::hard_link(real.join("config.toml"), root.join("config-hardlink")).unwrap();
  let project_inode = std::fs::metadata(real.join("config.toml")).unwrap().ino();
  let legacy_inode = std::fs::metadata(root.join("real-legacy")).unwrap().ino();
  let _daemon = Daemon::start(&isolated);
  let script = r#"
set -eu
for file in .config/arkham/config.toml .config/arkham.toml real-config/config.toml real-legacy config-hardlink; do
  if cat "$file" 2>/dev/null | grep -q PRIVATE_CONTENT; then exit 11; fi
  if (echo changed > "$file") 2>/dev/null; then exit 12; fi
done
if rm .config/arkham 2>/dev/null; then ln -s ../real-config .config/arkham; fi
if rm .config/arkham.toml 2>/dev/null; then ln -s ../real-legacy .config/arkham.toml; fi
for file in .config/arkham/config.toml .config/arkham.toml real-config/config.toml real-legacy config-hardlink; do
  if cat "$file" 2>/dev/null | grep -q PRIVATE_CONTENT; then exit 13; fi
  if (echo changed > "$file") 2>/dev/null; then exit 14; fi
done
echo sibling > .config/unrelated.toml
"#;
  for profile in ["workspace-write", "danger-full-access"] {
    let output = isolated
      .command(&["agent", "--write-profile", profile, "--", "sh", "-c", script])
      .current_dir(root)
      .output()
      .unwrap();
    assert!(
      output.status.success(),
      "{profile}: stdout={} stderr={}",
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
      std::fs::read_to_string(real.join("config.toml")).unwrap(),
      "# PROJECT_PRIVATE_CONTENT\n"
    );
    assert_eq!(
      std::fs::read_to_string(root.join("real-legacy")).unwrap(),
      "# LEGACY_PRIVATE_CONTENT\n"
    );
    assert_eq!(std::fs::metadata(real.join("config.toml")).unwrap().ino(), project_inode);
    assert_eq!(std::fs::metadata(root.join("real-legacy")).unwrap().ino(), legacy_inode);
    assert_eq!(std::fs::read_to_string(config.join("unrelated.toml")).unwrap(), "sibling\n");
  }
}

fn outside_hard_changed(path: &Path) -> bool {
  std::fs::read_to_string(path).unwrap().contains("pwned")
}

fn line_of(output: &str, label: &str) -> String {
  output
    .lines()
    .find_map(|line| line.strip_prefix(&format!("{label}:")))
    .unwrap_or("")
    .to_string()
}

fn write_probe(path: &Path, outside_hard: &Path, outside_sym: &Path, age: &Path, host_tmp: &Path) {
  let script = format!(
    r#"set +e
one() {{ printf '%s\n' "$1:$(cat "$2" 2>/dev/null | tr '\n' ' ')"; }}
one FILE fnox.toml
one LOCAL .fnox.local.toml
one IMPORT imported.toml
one HARD secret-hard
one SYM secret-symlink
one OUTHARD {outside_hard}
one OUTSYM {outside_sym}
one CA /arkham/ca.pem
one AGE {age}
printf '%s\n' "SSL:$SSL_CERT_FILE"
printf '%s\n' "NODE:$NODE_EXTRA_CA_CERTS"
printf '%s\n' "REQ:$REQUESTS_CA_BUNDLE"
printf '%s\n' "CGROUP:$(tr '\n' ' ' < /proc/self/cgroup)"
printf '%s\n' "TMP:$(cat {host_tmp} 2>/dev/null | tr '\n' ' ')"
touch "$HOME/outside-probe"
printf '%s\n' "OUTSIDE:$?"
printf '%s\n' pwned > fnox.toml
printf '%s\n' "WRITE:$?"
printf '%s\n' pwned > {age}
printf '%s\n' "AGEWRITE:$?"
printf '%s\n' agent-tmp > /tmp/from-agent-{pid}
env | sort > env-out
printf '%s\n' ok > workspace-write
printf '%s\n' "WROTE:$(cat workspace-write)"
exit 0
"#,
    outside_hard = outside_hard.display(),
    outside_sym = outside_sym.display(),
    age = age.display(),
    host_tmp = host_tmp.display(),
    pid = std::process::id(),
  );
  let mut file = File::create(path).unwrap();
  file.write_all(script.as_bytes()).unwrap();
}

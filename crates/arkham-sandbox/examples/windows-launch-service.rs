//! Test-only SCM fixture. It starts a restricted workload, not a driver.

#[cfg(windows)]
fn main() -> windows::Result<()> {
  windows::dispatch()
}

#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
  Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(windows)]
mod windows {
  use std::error::Error;
  use std::ffi::{OsStr, OsString};
  use std::fs;
  use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
  use std::net::{SocketAddr, TcpStream, UdpSocket};
  use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
  use std::path::PathBuf;
  use std::process::{Child, Command, Stdio};
  use std::ptr::null_mut;
  use std::sync::{OnceLock, mpsc};
  use std::time::Duration;

  use arkham_config::WriteProfile;
  use arkham_launch_plan::LaunchPlan;
  use arkham_sandbox::{WindowsCapability, WindowsDesktop, WindowsJob, WindowsRestrictedToken};
  use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
  use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
  use windows_service::{define_windows_service, service_dispatcher};
  use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
  use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE, TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
  };
  use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
  };

  pub(super) type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

  struct Request {
    name: OsString,
    report: PathBuf,
    operator: u32,
  }

  static REQUEST: OnceLock<Request> = OnceLock::new();
  define_windows_service!(ffi_service_main, service_main);

  pub(super) fn dispatch() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.as_slice() == [OsStr::new("--workload")] {
      return workload();
    }
    if args.as_slice() == [OsStr::new("--installed-workload")] {
      return installed_workload();
    }
    if args.as_slice() == [OsStr::new("--verify-replace")] {
      deny_fnox_replacement()?;
      print!("replacement denied");
      return Ok(());
    }
    if let [mode, source, output] = args.as_slice()
      && mode == "--verify-copy"
    {
      fs::write(output, fs::read(source)?)?;
      return Ok(());
    }
    if let [mode, finish, address, path, protected] = args.as_slice()
      && mode == "--verify-http-after"
    {
      verify_denied_open(protected)?;
      let mut output = io::stdout().lock();
      writeln!(output, "ready")?;
      output.flush()?;
      drop(output);
      while !std::path::Path::new(finish).try_exists()? {
        std::thread::park_timeout(Duration::from_millis(50));
      }
      let decoy = std::env::var("GITHUB_TOKEN")?;
      println!("env:{decoy}");
      println!("http:{}", request_http(address, path, &decoy)?);
      return Ok(());
    }
    if let [mode, ordinary, first, rest @ ..] = args.as_slice()
      && mode == "--verify-protected-open"
    {
      let ordinary = fs::read(ordinary).map_err(|error| io::Error::other(format!("ordinary fixture: {error}")))?;
      if ordinary != b"ordinary fixture" {
        return Err(io::Error::other("ordinary fixture was not readable").into());
      }
      let mut violations = Vec::new();
      for path in std::iter::once(first).chain(rest) {
        if let Err(error) = verify_denied_open(path) {
          violations.push(format!("{}: {error}", path.to_string_lossy()));
        }
      }
      if !violations.is_empty() {
        return Err(io::Error::other(violations.join("; ")).into());
      }
      return Ok(());
    }
    if let [mode, executable, context] = args.as_slice()
      && mode == "--verify-talos-switch"
    {
      return verify_talos_switch(executable, context);
    }
    if let [mode, address, path] = args.as_slice() {
      if mode == "--verify-http" {
        let decoy = std::env::var("GITHUB_TOKEN")?;
        println!("env:{decoy}");
        println!("http:{}", request_http(address, path, &decoy)?);
        return Ok(());
      }
      if mode == "--verify-udp" {
        return verify_udp(address, path == "--blocked");
      }
      if mode == "--verify-http-root" {
        return http_root(address, path);
      }
      if mode == "--verify-http-descendant" {
        return http_descendant(address, path);
      }
    }
    if args.as_slice() == [OsStr::new("--check-child-init")] {
      std::process::exit(77);
    }
    if args.as_slice() == [OsStr::new("--descendant")] {
      let mut output = io::stdout().lock();
      writeln!(output, "ready")?;
      output.flush()?;
      drop(output);
      std::thread::sleep(Duration::from_secs(25));
      return Ok(());
    }
    let [name, report, operator] = args.as_slice() else {
      return Err(io::Error::other("expected service name, private report path, and test operator PID").into());
    };
    let operator = operator.to_str().ok_or_else(|| io::Error::other("invalid operator PID"))?.parse()?;
    let request = Request {
      name: name.clone(),
      report: report.into(),
      operator,
    };
    if REQUEST.set(request).is_err() {
      return Err(io::Error::other("fixture already initialized").into());
    }
    service_dispatcher::start(name, ffi_service_main)?;
    Ok(())
  }

  fn service_main(_: Vec<OsString>) {
    let Some(request) = REQUEST.get() else { return };
    if let Err(error) = report_test(request) {
      let _ = fs::write(&request.report, format!("FAIL: {error}"));
    }
  }

  fn report_test(request: &Request) -> Result<()> {
    let (stop, stopped) = mpsc::sync_channel(1);
    let handle = service_control_handler::register(&request.name, move |control| match control {
      ServiceControl::Stop | ServiceControl::Shutdown => {
        let _ = stop.try_send(());
        ServiceControlHandlerResult::NoError
      }
      ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
      _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    status(handle, ServiceState::Running, 0)?;
    let result = exercise(
      request.operator,
      request.report.parent().ok_or_else(|| io::Error::other("no report directory"))?,
    );
    let message = match &result {
      Ok(()) => "PASS: restricted launch, prepared environment, and process-tree termination".to_owned(),
      Err(error) => format!("FAIL: {error}"),
    };
    let pending = request.report.with_extension("pending");
    fs::write(&pending, message)?;
    fs::rename(pending, &request.report)?;
    // Keep the fixture available for explicit SCM cleanup after publishing the result.
    let _ = stopped.recv_timeout(Duration::from_secs(35));
    status(handle, ServiceState::Stopped, u32::from(result.is_err()))?;
    Ok(())
  }

  fn status(handle: ServiceStatusHandle, current_state: ServiceState, code: u32) -> Result<()> {
    let controls_accepted = if current_state == ServiceState::Running {
      ServiceControlAccept::STOP
    } else {
      ServiceControlAccept::empty()
    };
    handle.set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state,
      controls_accepted,
      exit_code: ServiceExitCode::Win32(code),
      checkpoint: 0,
      wait_hint: Duration::ZERO,
      process_id: None,
    })?;
    Ok(())
  }

  fn workload() -> Result<()> {
    let marker = std::env::var("ARKHAM_LAUNCH_TEST")?;
    let executable = std::env::current_exe().map_err(|error| io::Error::other(format!("locating the fixture executable: {error}")))?;
    let direct = Command::new(&executable).arg("--check-child-init").status()?;
    if direct.code() != Some(77) {
      return Err(io::Error::other(format!("the unredirected child did not finish initialization: {direct}")).into());
    }
    let (mut reader, mut writer) = io::pipe()?;
    writer.write_all(b"ipc")?;
    let mut payload = [0; 3];
    reader.read_exact(&mut payload)?;
    if &payload != b"ipc" {
      return Err(io::Error::other("anonymous pipe did not return the written payload").into());
    }
    let mut child = spawn_descendant(executable)?;
    let mut output = io::stdout().lock();
    writeln!(output, "{marker}")?;
    writeln!(output, "{}", child.id())?;
    output.flush()?;
    drop(output);
    if !child.wait()?.success() {
      return Err(io::Error::other("the fixture descendant did not exit successfully").into());
    }
    Ok(())
  }

  fn installed_workload() -> Result<()> {
    let decoy = std::env::var("GITHUB_TOKEN")?;
    let cwd = std::env::current_dir()?;
    let fnox = cwd.join("fnox.toml");
    eprintln!("reading projected fnox.toml");
    let projected = fs::read(&fnox).map_err(|source| io::Error::other(format!("reading projected fnox.toml: {source}")))?;
    eprintln!("writing ordinary workspace files");
    fs::write(cwd.join("projected.txt"), projected)?;
    deny_fnox_replacement()?;
    fs::write(cwd.join("decoy.txt"), decoy)?;
    eprintln!("starting descendant with redirected output");
    let mut child = spawn_descendant(std::env::current_exe()?)?;
    let mut output = io::stdout().lock();
    writeln!(output, "tree:{}:{}", std::process::id(), child.id())?;
    output.flush()?;
    drop(output);
    let status = child.wait()?;
    Err(io::Error::other(format!("the fixture descendant exited before the daemon stopped: {status}")).into())
  }

  fn verify_denied_open(path: &OsStr) -> io::Result<()> {
    match fs::File::open(path) {
      Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
      Err(error) => Err(io::Error::other(format!("protected fixture: {error}"))),
      Ok(_) => Err(io::Error::other("the protected fixture opened inside a sandbox")),
    }
  }

  fn deny_fnox_replacement() -> Result<()> {
    fs::write("replacement.toml", b"replacement")?;
    match fs::rename("replacement.toml", "fnox.toml") {
      Err(error) if error.kind() == io::ErrorKind::PermissionDenied || error.raw_os_error() == Some(32) => Ok(()),
      Err(error) => Err(error.into()),
      Ok(()) => Err(io::Error::other("the workload replaced fnox.toml").into()),
    }
  }

  fn http_root(address: &OsStr, path: &OsStr) -> Result<()> {
    println!("root-pid:{}", std::process::id());
    io::stdout().flush()?;
    let status = Command::new(std::env::current_exe()?)
      .arg("--verify-http-descendant")
      .arg(address)
      .arg(path)
      .status()?;
    Err(io::Error::other(format!("the HTTP descendant exited before SCM stop: {status}")).into())
  }

  fn http_descendant(address: &OsStr, path: &OsStr) -> Result<()> {
    let mut administrators = [0u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];
    let mut size = SECURITY_MAX_SID_SIZE;
    let mut enabled = 0;
    let sid = administrators.as_mut_ptr().cast();
    // SAFETY: The aligned SID buffer and size are writable and the second call
    // receives the initialized SID. A null token checks the effective token.
    unsafe {
      if CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid, &raw mut size) == 0
        || CheckTokenMembership(null_mut(), sid, &raw mut enabled) == 0
      {
        return Err(io::Error::last_os_error().into());
      }
    }
    if enabled != 0 {
      return Err(io::Error::other("the confined workload retained administrator access").into());
    }
    let whoami =
      PathBuf::from(std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?).join("System32/whoami.exe");
    let identity = Command::new(whoami).args(["/user", "/fo", "csv", "/nh"]).output()?;
    if !identity.status.success() {
      return Err(io::Error::other(format!("whoami failed: {}", identity.status)).into());
    }
    let identity = String::from_utf8_lossy(&identity.stdout);
    let (_, user) = identity
      .trim()
      .rsplit_once(',')
      .ok_or_else(|| io::Error::other("whoami did not report a user SID"))?;
    let decoy = std::env::var("GITHUB_TOKEN")?;
    let projected = fs::read_to_string("fnox.toml")?;
    println!("sid:{}", user.trim_matches('"'));
    println!("env:{decoy}");
    println!("fnox-begin\n{projected}\nfnox-end");
    io::stdout().flush()?;
    println!("http:{}", request_http(address, path, &decoy)?);
    println!("child-ready:{}", std::process::id());
    io::stdout().flush()?;
    std::thread::sleep(Duration::from_secs(120));
    Err(io::Error::other("the HTTP descendant did not receive SCM shutdown").into())
  }

  fn request_http(address: &OsStr, path: &OsStr, decoy: &str) -> Result<String> {
    let address: SocketAddr = address.to_str().ok_or_else(|| io::Error::other("non-Unicode address"))?.parse()?;
    let path = path.to_str().ok_or_else(|| io::Error::other("non-Unicode request path"))?;
    let limit = Duration::from_secs(8);
    let mut stream = TcpStream::connect_timeout(&address, limit)?;
    stream.set_read_timeout(Some(limit))?;
    stream.set_write_timeout(Some(limit))?;
    write!(
      stream,
      "GET {path} HTTP/1.0\r\nHost: {address}\r\nAuthorization: Bearer {decoy}\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.take(4096).read_to_string(&mut response)?;
    let (head, body) = response
      .split_once("\r\n\r\n")
      .ok_or_else(|| io::Error::other("upstream sent no HTTP response"))?;
    if head.split_whitespace().nth(1) != Some("200") {
      return Err(io::Error::other("upstream did not return HTTP 200").into());
    }
    Ok(body.to_owned())
  }

  fn verify_udp(address: &OsStr, blocked: bool) -> Result<()> {
    let address: SocketAddr = address.to_str().ok_or_else(|| io::Error::other("non-Unicode address"))?.parse()?;
    let socket = UdpSocket::bind(if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut reply = [0; 64];
    let result = socket
      .connect(address)
      .and_then(|()| socket.send(b"arkham-wfp-probe"))
      .and_then(|_| socket.recv(&mut reply));
    match result {
      Ok(size) if !blocked && reply.get(..size) == Some(b"arkham-wfp-probe") => Ok(()),
      Err(error) if blocked && matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::TimedOut) => Ok(()),
      Err(error) => Err(error.into()),
      Ok(_) => Err(io::Error::other("unexpected UDP reply").into()),
    }
  }

  fn verify_talos_switch(executable: &OsStr, context: &OsStr) -> Result<()> {
    let copy = "switched.yaml";
    fs::write(copy, fs::read("talosconfig")?)?;
    let update = Command::new(executable)
      .args(["--talosconfig", copy, "config", "context"])
      .arg(context)
      .status()?;
    if !update.success() {
      return Err(io::Error::other(format!("changing the Talos context failed: {update}")).into());
    }
    let check = Command::new(executable).args(["--talosconfig", copy, "version"]).status()?;
    if !check.success() {
      return Err(io::Error::other(format!("the switched Talos context failed: {check}")).into());
    }
    Ok(())
  }

  fn spawn_descendant(executable: PathBuf) -> Result<Child> {
    let mut child = Command::new(executable)
      .arg("--descendant")
      .stdout(Stdio::piped())
      .spawn()
      .map_err(|error| io::Error::other(format!("starting the fixture descendant with redirected output: {error}")))?;
    let child_stdout = child
      .stdout
      .take()
      .ok_or_else(|| io::Error::other("the descendant has no output pipe"))?;
    let mut ready = String::new();
    BufReader::new(child_stdout).read_line(&mut ready)?;
    if ready.trim() != "ready" {
      let status = child.wait()?;
      return Err(io::Error::other(format!("the fixture descendant failed before startup: {status}")).into());
    }
    Ok(child)
  }

  fn exercise(operator: u32, workdir: &std::path::Path) -> Result<()> {
    let primary = operator_token(operator)?;
    let private = WindowsCapability::derive("Arkham-Launcher-Smoke-Test")?;
    let token = WindowsRestrictedToken::new(primary.as_handle(), &private, &[])?;
    let desktop = WindowsDesktop::new(&token, &private)?;
    let job = WindowsJob::new()?;

    let root = std::env::var("SystemRoot")?;
    let executable = std::env::current_exe()?;
    let plan = LaunchPlan {
      profile: WriteProfile::ReadOnly,
      workspace: workdir.to_path_buf(),
      binds: Vec::new(),
      protected: Vec::new(),
      ca_host: workdir.join("ca.crt"),
      ca_dest: workdir.join("ca.crt"),
      requests: workdir.to_path_buf(),
      env: vec![("SystemRoot".into(), root), ("ARKHAM_LAUNCH_TEST".into(), "sandbox-output".into())],
      workdir: workdir.to_path_buf(),
      shell: String::new(),
    };
    let args = [OsStr::new("--workload")];
    let (suspended, stdio) = token.suspend(&executable, &args, &plan, desktop, job)?;
    require_wait(suspended.as_handle(), 0, WAIT_TIMEOUT)?;
    let running = suspended.resume()?;

    let (lines, result) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
      let mut output = BufReader::new(stdio.output);
      let mut marker = String::new();
      let mut pid = String::new();
      let read = output.read_line(&mut marker).and_then(|_| output.read_line(&mut pid));
      let _ = lines.send(read.map(|_| (marker, pid)));
    });
    let (marker, pid) = result.recv_timeout(Duration::from_secs(12))??;
    if marker.trim() != "sandbox-output" || pid.is_empty() {
      let process = running.as_handle().try_clone_to_owned()?;
      let mut code = 0;
      // SAFETY: The workload handle is valid, and the status output is writable.
      if unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) } == 0 {
        return Err(io::Error::last_os_error().into());
      }
      drop(running);
      require_wait(process.as_handle(), 3_000, WAIT_OBJECT_0)?;
      let mut stderr = String::new();
      stdio.error.take(1024).read_to_string(&mut stderr)?;
      return Err(io::Error::other(format!("workload smoke failed, exit {code:#010x}: {}", stderr.trim())).into());
    }
    let child = open_process(pid.trim().parse()?, PROCESS_SYNCHRONIZE)?;
    require_wait(child.as_handle(), 0, WAIT_TIMEOUT)?;
    let process = running.waiter()?;
    drop(running);
    if process.wait_for(Duration::from_secs(3))?.is_none() {
      return Err(io::Error::other("the workload was still running after the job closed").into());
    }
    require_wait(child.as_handle(), 3_000, WAIT_OBJECT_0)?;
    Ok(())
  }

  fn require_wait(process: BorrowedHandle<'_>, timeout: u32, expected: u32) -> Result<()> {
    // SAFETY: The caller holds a live process handle granting synchronization.
    let observed = unsafe { WaitForSingleObject(process.as_raw_handle(), timeout) };
    if observed != expected {
      return Err(io::Error::other(format!("unexpected workload wait status: {observed:#x}, expected {expected:#x}")).into());
    }
    Ok(())
  }

  fn open_process(pid: u32, access: u32) -> Result<OwnedHandle> {
    // SAFETY: OpenProcess checks the access mask and returns a fresh handle or null.
    let process = unsafe { OpenProcess(access, 0, pid) };
    if process.is_null() {
      return Err(io::Error::last_os_error().into());
    }
    // SAFETY: A successful OpenProcess transfers its handle to the caller.
    Ok(unsafe { OwnedHandle::from_raw_handle(process) })
  }

  fn operator_token(pid: u32) -> Result<OwnedHandle> {
    let operator = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut raw = null_mut();
    // SAFETY: The pinned operator is live and the output slot is writable.
    if unsafe { OpenProcessToken(operator.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut raw) } == 0 {
      return Err(io::Error::last_os_error().into());
    }
    // SAFETY: OpenProcessToken transferred one handle on success.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
  }
}

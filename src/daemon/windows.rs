//! Windows service lifecycle and SCM readiness reporting.
//!
//! The host runs as `LocalSystem` to manage the capture device. Any workload
//! must run as its authenticated user, never as the service account. SCM does
//! not store a user password. Administrators must deploy both binaries to a
//! directory that unprivileged users cannot modify.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use eyre::{Result, WrapErr, bail};
use tokio::sync::oneshot;
use windows_service::service::{
  Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceInfo,
  ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{Error, define_windows_service, service_dispatcher};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::DiInstallDriverW;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GENERIC_ALL, GENERIC_WRITE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::WinTrust::{
  WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
  WTD_REVOKE_NONE, WTD_UI_NONE, WinVerifyTrust,
};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce, INHERIT_ONLY_ACE, IsWellKnownSid,
  OWNER_SECURITY_INFORMATION, PSID, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
  DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
  FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, GetDriveTypeW, READ_CONTROL, WRITE_DAC,
  WRITE_OWNER,
};
use windows_sys::Win32::System::Services::{ChangeServiceConfigW, SERVICE_NO_CHANGE};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};

use super::DaemonCommand;

const HOST: &str = "Arkham";
const DRIVER: &str = "ArkhamWfp";
const DRIVER_IMAGE: &str = "arkham-wfp.sys";
const DRIVER_INF: &str = "arkham-wfp.inf";
const DRIVER_CATALOG: &str = "arkham-wfp.cat";
const TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(200);
const HOST_FAILURE: u32 = 1;
/// Win32 `GetDriveTypeW` return value for a fixed disk.
const DRIVE_FIXED: u32 = 3;

/// Internal command placed in the SCM image path.
pub(super) const SERVICE_SUBCOMMAND: &str = "service-run";

define_windows_service!(ffi_service_main, service_main);

/// Run the selected Windows daemon operation.
pub(super) async fn run(command: DaemonCommand) -> Result<()> {
  let operation: fn() -> Result<()> = match command {
    DaemonCommand::Run { background: false } => return foreground().await,
    DaemonCommand::ServiceRun => dispatch,
    DaemonCommand::Install => install,
    DaemonCommand::Run { background: true } | DaemonCommand::Start => {
      || with_host(ServiceAccess::START | ServiceAccess::QUERY_STATUS, start)
    }
    DaemonCommand::Stop => || with_host(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS, stop),
    DaemonCommand::Restart => || {
      with_host(ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS, |host| {
        stop(host)?;
        start(host)
      })
    },
    DaemonCommand::Status => || with_host(ServiceAccess::QUERY_STATUS, status),
    DaemonCommand::Enable => || {
      with_host(ServiceAccess::CHANGE_CONFIG, |host| {
        set_start_type(host, ServiceStartType::AutoStart)
      })
    },
    DaemonCommand::Disable => || {
      with_host(ServiceAccess::CHANGE_CONFIG, |host| {
        set_start_type(host, ServiceStartType::OnDemand)
      })
    },
  };
  tokio::task::spawn_blocking(operation).await?
}

async fn foreground() -> Result<()> {
  let mut interrupt = tokio::signal::windows::ctrl_c().wrap_err("registering the daemon Ctrl+C handler")?;
  crate::windows_host::run(
    async move {
      let _ = interrupt.recv().await;
    },
    || Ok(()),
  )
  .await
}

fn install() -> Result<()> {
  let scm = scm_result(
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE),
    "opening SCM to install Arkham",
  )?;
  let exe = std::env::current_exe().wrap_err("resolving the Arkham executable path")?;
  let image = exe.with_file_name(DRIVER_IMAGE);
  let inf = exe.with_file_name(DRIVER_INF);
  let catalog = exe.with_file_name(DRIVER_CATALOG);
  let _protected_paths = verify_install_location(&exe, [&image, &inf, &catalog])?;
  verify_catalog_signature(&catalog)?;
  let needs_reboot = install_driver_package(&inf)?;

  scm_result(
    scm.create_service(
      &ServiceInfo {
        name: HOST.into(),
        display_name: "Arkham Host Daemon".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["daemon".into(), SERVICE_SUBCOMMAND.into()],
        dependencies: vec![ServiceDependency::Service(DRIVER.into())],
        account_name: None,
        account_password: None,
      },
      ServiceAccess::QUERY_STATUS,
    ),
    "registering the Arkham host service after installing its driver package",
  )?;
  if needs_reboot {
    eprintln!("Restart Windows before starting the Arkham service.");
  }
  Ok(())
}

fn install_driver_package(inf: &Path) -> Result<bool> {
  let path = wide(inf.as_os_str());
  let mut reboot = 0;
  // SAFETY: The pathname is absolute and null terminated. `reboot` is live
  // writable storage. Flags zero requests a normal signed-package installation.
  if unsafe { DiInstallDriverW(null_mut(), path.as_ptr(), 0, &raw mut reboot) } == 0 {
    return Err(io::Error::last_os_error()).wrap_err("installing the signed Arkham minifilter package");
  }
  Ok(reboot != 0)
}

fn verify_install_location(exe: &Path, driver_package: [&Path; 3]) -> Result<Vec<File>> {
  let directory = exe
    .parent()
    .ok_or_else(|| eyre::eyre!("cannot resolve the Arkham install directory"))?;
  let Some(Component::Prefix(input)) = directory.components().next() else {
    bail!("cannot identify the Arkham installation drive");
  };
  let Prefix::Disk(drive) = input.kind() else {
    bail!("install Arkham in an administrator-protected directory on a local Windows volume");
  };
  if !directory.is_absolute() || directory.parent().is_none() {
    bail!("install Arkham in a directory below the Windows volume root");
  }
  let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
  // SAFETY: `root` is a null-terminated DOS drive root.
  if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
    bail!("install Arkham on a fixed local Windows volume");
  }

  // TrustedInstaller owns some standard Windows installation directories.
  let mut installer = LocalMemory(null_mut());
  let installer_sid = wide(OsStr::new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
  // SAFETY: `installer_sid` is null-terminated and `installer` releases the returned allocation.
  if unsafe { ConvertStringSidToSidW(installer_sid.as_ptr(), &raw mut installer.0) } == 0 {
    return Err(io::Error::last_os_error()).wrap_err("resolving the Windows TrustedInstaller SID");
  }

  let parent_rights = DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
  let leaf_rights = parent_rights | FILE_APPEND_DATA | FILE_WRITE_DATA;
  // Walk from root to leaf. Keep verified objects open without write/delete
  // sharing through the SCM registration, and never follow reparse points.
  let ancestors: Vec<_> = directory.ancestors().collect();
  let mut verified = Vec::new();
  for ancestor in ancestors.into_iter().rev() {
    let rights = if ancestor == directory { leaf_rights } else { parent_rights };
    verified.push(open_protected_path(ancestor, installer.0, rights, FileKind::Directory)?);
  }
  for file in std::iter::once(exe).chain(driver_package) {
    verified.push(open_protected_path(file, installer.0, leaf_rights, FileKind::File)?);
  }

  // Check drive aliases after validating the path components without following
  // reparse points. SCM must be able to resolve the same drive without our session.
  let canonical = directory
    .canonicalize()
    .wrap_err("resolving the physical Arkham installation directory")?;
  let Some(Component::Prefix(physical)) = canonical.components().next() else {
    bail!("cannot identify the Arkham installation volume");
  };
  if !matches!(physical.kind(), Prefix::VerbatimDisk(physical_drive) if physical_drive.eq_ignore_ascii_case(&drive)) {
    bail!("install Arkham through its physical local drive path, not a network or drive alias");
  }
  Ok(verified)
}

#[derive(Clone, Copy)]
enum FileKind {
  Directory,
  File,
}

fn open_protected_path(path: &Path, installer: PSID, write_rights: u32, kind: FileKind) -> Result<File> {
  let file = OpenOptions::new()
    .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
    .share_mode(FILE_SHARE_READ)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
    .open(path)
    .wrap_err_with(|| format!("opening protected path {}", path.display()))?;
  let metadata = file.metadata().wrap_err_with(|| format!("inspecting {}", path.display()))?;
  if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
    bail!("Arkham SCM installation cannot use a reparse point: {}", path.display());
  }
  let expected_kind = match kind {
    FileKind::Directory => metadata.is_dir(),
    FileKind::File => metadata.is_file(),
  };
  if !expected_kind {
    bail!("unexpected file type at {}", path.display());
  }

  let mut owner = null_mut();
  let mut acl = null_mut();
  let mut descriptor = LocalMemory(null_mut());
  // SAFETY: `file` owns an open handle. All non-null outputs are valid
  // writable pointers, and the descriptor owns the returned owner and ACL.
  let status = unsafe {
    GetSecurityInfo(
      file.as_raw_handle(),
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      &raw mut owner,
      null_mut(),
      &raw mut acl,
      null_mut(),
      &raw mut descriptor.0,
    )
  };
  if status != 0 {
    return Err(io::Error::from_raw_os_error(i32::try_from(status)?))
      .wrap_err_with(|| format!("reading installation ACL for {}", path.display()));
  }

  if acl.is_null() || !trusted_sid(owner, installer) {
    bail!("Arkham requires a restricted ACL and a trusted owner at {}", path.display());
  }

  // SAFETY: The successful query returned a non-null ACL in `descriptor`.
  for index in 0..u32::from(unsafe { (*acl).AceCount }) {
    let mut entry = null_mut();
    // SAFETY: `acl` stays live and `entry` is writable for the returned pointer.
    if unsafe { GetAce(acl, index, &raw mut entry) } == 0 {
      return Err(io::Error::last_os_error()).wrap_err_with(|| format!("reading an ACL entry for {}", path.display()));
    }
    // SAFETY: GetAce succeeded; each ACE starts with its header.
    let header = unsafe { &*entry.cast::<ACE_HEADER>() };
    let ace_type = u32::from(header.AceType);
    if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || ace_type == ACCESS_DENIED_ACE_TYPE {
      continue;
    }
    if ace_type != ACCESS_ALLOWED_ACE_TYPE {
      bail!("cannot verify the ACL entry type {ace_type} at {}", path.display());
    }
    // SAFETY: The ACE type identifies this as an ACCESS_ALLOWED_ACE with an
    // inline SID at SidStart, both valid while `descriptor` stays live.
    let (mask, sid) = unsafe {
      let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
      ((*ace).Mask, (&raw mut (*ace).SidStart).cast())
    };
    if mask & (write_rights | GENERIC_ALL | GENERIC_WRITE) != 0 && !trusted_sid(sid, installer) {
      bail!(
        "Arkham cannot install a SYSTEM service from an untrusted writable path: {}",
        path.display()
      );
    }
  }
  Ok(file)
}

fn trusted_sid(sid: PSID, installer: PSID) -> bool {
  // SAFETY: Non-null SIDs come from a live security descriptor or from
  // ConvertStringSidToSidW. The Windows comparison APIs only read them.
  !sid.is_null()
    && unsafe {
      IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0 || EqualSid(sid, installer) != 0
    }
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
  fn drop(&mut self) {
    // SAFETY: The pointer is either null or was returned by a Windows API
    // that transfers a LocalFree allocation.
    unsafe { LocalFree(self.0) };
  }
}

fn wide(value: &OsStr) -> Vec<u16> {
  value.encode_wide().chain(std::iter::once(0)).collect()
}

fn verify_catalog_signature(path: &Path) -> Result<()> {
  let name = wide(path.as_os_str());
  let mut file = WINTRUST_FILE_INFO {
    cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>())?,
    pcwszFilePath: name.as_ptr(),
    ..Default::default()
  };
  let mut trust = WINTRUST_DATA {
    cbStruct: u32::try_from(size_of::<WINTRUST_DATA>())?,
    dwUIChoice: WTD_UI_NONE,
    fdwRevocationChecks: WTD_REVOKE_NONE,
    dwUnionChoice: WTD_CHOICE_FILE,
    Anonymous: WINTRUST_DATA_0 { pFile: &raw mut file },
    dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
    ..Default::default()
  };
  let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  // SAFETY: The action and trust data have the required ABI, and `file` and
  // `name` remain live until the synchronous call returns.
  let result = unsafe { WinVerifyTrust(null_mut(), &raw mut action, (&raw mut trust).cast()) };
  if result != 0 {
    return Err(io::Error::from_raw_os_error(result))
      .wrap_err_with(|| format!("verifying the driver catalog signature on {}", path.display()));
  }
  Ok(())
}

fn with_host(access: ServiceAccess, operation: fn(&Service) -> Result<()>) -> Result<()> {
  let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).wrap_err("connecting to SCM")?;
  let host = scm_result(scm.open_service(HOST, access), "opening the Arkham host service")?;
  operation(&host)
}

fn scm_result<T>(result: windows_service::Result<T>, operation: &'static str) -> Result<T> {
  if matches!(&result, Err(Error::Winapi(error)) if win32_code(error, ERROR_ACCESS_DENIED)) {
    result.wrap_err_with(|| format!("{operation}: run service-management commands from an elevated terminal"))
  } else {
    result.wrap_err(operation)
  }
}

fn win32_code(error: &io::Error, code: u32) -> bool {
  error.raw_os_error().and_then(|raw| u32::try_from(raw).ok()) == Some(code)
}

fn set_start_type(host: &Service, start_type: ServiceStartType) -> Result<()> {
  // Change only the start type, preserving the account, command line, and dependencies.
  // SAFETY: `host` owns a live SCM handle. Null parameters and SERVICE_NO_CHANGE
  // instruct SCM to leave all other configuration unchanged.
  let success = unsafe {
    ChangeServiceConfigW(
      host.raw_handle(),
      SERVICE_NO_CHANGE,
      start_type.to_raw(),
      SERVICE_NO_CHANGE,
      null(),
      null(),
      null_mut(),
      null(),
      null(),
      null(),
      null(),
    )
  };
  if success == 0 {
    return scm_result(Err(Error::Winapi(io::Error::last_os_error())), "changing Arkham automatic startup");
  }
  Ok(())
}

fn start(host: &Service) -> Result<()> {
  let mut state = host.query_status().wrap_err("querying Arkham before startup")?;
  if state.current_state == ServiceState::StopPending {
    state = wait_for_transition(host, ServiceState::StopPending)?;
  }
  if state.current_state == ServiceState::Stopped {
    scm_result(host.start::<&OsStr>(&[]), "starting Arkham and its WFP dependency")?;
  }
  if matches!(state.current_state, ServiceState::Stopped | ServiceState::StartPending) {
    state = wait_for_transition(host, ServiceState::StartPending)?;
  }
  require_state(&state, ServiceState::Running)
}

fn stop(host: &Service) -> Result<()> {
  let mut state = host.query_status().wrap_err("querying Arkham before shutdown")?;
  if state.current_state == ServiceState::StartPending {
    state = wait_for_transition(host, ServiceState::StartPending)?;
  }
  if !matches!(state.current_state, ServiceState::Stopped | ServiceState::StopPending) {
    state = scm_result(host.stop(), "requesting Arkham shutdown")?;
  }
  if state.current_state == ServiceState::StopPending {
    state = wait_for_transition(host, ServiceState::StopPending)?;
  }
  require_state(&state, ServiceState::Stopped)
}

fn status(host: &Service) -> Result<()> {
  let state = host.query_status().wrap_err("querying Arkham service status")?;
  if state.current_state == ServiceState::Running {
    println!("Arkham: running");
  }
  require_state(&state, ServiceState::Running)
}

fn wait_for_transition(host: &Service, pending: ServiceState) -> Result<ServiceStatus> {
  let started = Instant::now();
  loop {
    let status = host.query_status().wrap_err("waiting for an Arkham service state change")?;
    if status.current_state != pending {
      return Ok(status);
    }
    if started.elapsed() >= TRANSITION_TIMEOUT {
      bail!("timed out waiting for Arkham to leave {pending:?}");
    }
    thread::sleep(STATUS_POLL_INTERVAL);
  }
}

fn require_state(status: &ServiceStatus, expected: ServiceState) -> Result<()> {
  let actual = status.current_state;
  if actual != expected {
    bail!(
      "Arkham is {actual:?}, expected {expected:?} (SCM exit code: {:?})",
      status.exit_code
    );
  }
  Ok(())
}

fn dispatch() -> Result<()> {
  match service_dispatcher::start(HOST, ffi_service_main) {
    Err(Error::Winapi(error)) if win32_code(&error, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) => {
      bail!("the Arkham service entrypoint must be started by SCM; use `arkham daemon start`");
    }
    result => result.wrap_err("dispatching the Arkham Windows service"),
  }
}

fn service_main(_arguments: Vec<OsString>) {
  if let Err(error) = run_service() {
    tracing::error!(error = %format_args!("{error:#}"), "Arkham Windows service failed");
  }
}

fn run_service() -> Result<()> {
  let (shutdown_tx, shutdown_rx) = oneshot::channel();
  let mut shutdown = Some(shutdown_tx);
  let assigned_status = Arc::<OnceLock<ServiceStatusHandle>>::default();
  let control_status = Arc::clone(&assigned_status);
  let status = service_control_handler::register(HOST, move |control| match control {
    ServiceControl::Stop | ServiceControl::Shutdown => {
      // SCM only delivers these controls once Running is reported.
      if let Some(status) = control_status.get()
        && let Err(error) = report_status(*status, ServiceState::StopPending, ServiceExitCode::Win32(0))
      {
        tracing::error!(%error, "could not report Arkham shutdown to SCM");
      }
      if let Some(sender) = shutdown.take() {
        let _ = sender.send(());
      }
      ServiceControlHandlerResult::NoError
    }
    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
    _ => ServiceControlHandlerResult::NotImplemented,
  })
  .wrap_err("registering the Arkham SCM control handler")?;
  assigned_status.get_or_init(|| status);

  let result = run_service_host(status, shutdown_rx);
  let exit_code = if result.is_ok() {
    ServiceExitCode::Win32(0)
  } else {
    ServiceExitCode::ServiceSpecific(HOST_FAILURE)
  };
  let stopped = report_status(status, ServiceState::Stopped, exit_code);
  match (result, stopped) {
    (Err(host), Err(scm)) => Err(host.wrap_err(format!("could not report Arkham stopped to SCM: {scm:#}"))),
    (Err(error), _) | (_, Err(error)) => Err(error),
    (Ok(()), Ok(())) => Ok(()),
  }
}

fn run_service_host(status: ServiceStatusHandle, shutdown: oneshot::Receiver<()>) -> Result<()> {
  report_status(status, ServiceState::StartPending, ServiceExitCode::Win32(0))?;
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .build()
    .wrap_err("starting the Arkham service runtime")?;
  runtime.block_on(crate::windows_host::run(
    async move {
      let _ = shutdown.await;
    },
    move || report_status(status, ServiceState::Running, ServiceExitCode::Win32(0)),
  ))
}

fn report_status(handle: ServiceStatusHandle, state: ServiceState, exit_code: ServiceExitCode) -> Result<()> {
  let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
  let controls_accepted = if state == ServiceState::Running {
    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
  } else {
    ServiceControlAccept::empty()
  };
  handle
    .set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: state,
      controls_accepted,
      exit_code,
      checkpoint: u32::from(pending),
      wait_hint: if pending { TRANSITION_TIMEOUT } else { Duration::ZERO },
      process_id: None,
    })
    .wrap_err_with(|| format!("reporting Arkham {state:?} to SCM"))
}

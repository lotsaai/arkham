use std::path::PathBuf;

use windows_sys::Win32::System::Threading::{CreateProcessW, DETACHED_PROCESS, TerminateProcess};

use super::*;

#[test]
fn closing_the_job_kills_a_root_that_has_never_run() {
  let job = WindowsJob::new().unwrap();
  let (stdin, _parent_input) = io::pipe().unwrap();
  let (_parent_output, stdout) = io::pipe().unwrap();
  let (_parent_error, stderr) = io::pipe().unwrap();
  let stdin = inheritable(stdin.as_handle()).unwrap();
  let stdout = inheritable(stdout.as_handle()).unwrap();
  let stderr = inheritable(stderr.as_handle()).unwrap();
  let mut handles = [stdin.as_raw_handle(), stdout.as_raw_handle(), stderr.as_raw_handle()];
  let mut jobs = [job.0.as_raw_handle()];
  let mut attrs = LaunchAttributes::new(&mut handles, &mut jobs).unwrap();
  let mut startup = STARTUPINFOEXW::default();
  startup.StartupInfo.cb = u32::try_from(size_of_val(&startup)).unwrap();
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = stdin.as_raw_handle();
  startup.StartupInfo.hStdOutput = stdout.as_raw_handle();
  startup.StartupInfo.hStdError = stderr.as_raw_handle();
  startup.lpAttributeList = attrs.ptr();

  let exe = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
  let exe = utf16z(exe.as_os_str()).unwrap();
  let mut info = PROCESS_INFORMATION::default();
  // SAFETY: The executable name, startup attributes, and output structure are live.
  let created = unsafe {
    CreateProcessW(
      exe.as_ptr(),
      null_mut(),
      null(),
      null(),
      1,
      DETACHED_PROCESS | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
      null(),
      null(),
      &raw const startup.StartupInfo,
      &raw mut info,
    )
  };
  assert_ne!(created, 0, "{}", io::Error::last_os_error());
  // SAFETY: Successful creation transfers two independent handles to the caller.
  let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
  // SAFETY: The initial thread handle is owned independently.
  let _thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
  drop(attrs);

  // SAFETY: The process handle supports waiting and is live throughout the call.
  let before = unsafe { WaitForSingleObject(process.as_raw_handle(), 0) };
  drop(job);
  // SAFETY: The process handle remains live after its job has closed.
  let after = unsafe { WaitForSingleObject(process.as_raw_handle(), 3_000) };
  if after != WAIT_OBJECT_0 {
    // SAFETY: The created handle can terminate the suspended fixture on test failure.
    unsafe { TerminateProcess(process.as_raw_handle(), 1) };
  }
  assert_eq!(before, WAIT_TIMEOUT);
  assert_eq!(after, WAIT_OBJECT_0);
}

#[test]
fn a_signaled_process_can_exit_with_the_still_active_code() {
  let mut child = std::process::Command::new("cmd.exe")
    .args(["/d", "/c", "exit", "259"])
    .spawn()
    .unwrap();
  let waiter = WindowsProcessWait(child.as_handle().try_clone_to_owned().unwrap());
  assert_eq!(waiter.wait().unwrap(), 259);
  assert_eq!(child.wait().unwrap().code(), Some(259));
}

#[test]
fn windows_rejects_case_insensitive_environment_duplicates() {
  let duplicate = [("É".into(), "first".into()), ("é".into(), "second".into())];
  assert!(matches!(environment_block(&duplicate), Err(Error::StartAgent(_))));
}

use std::fs::{File, OpenOptions};
use std::io::{self, Cursor};
use std::num::NonZeroU64;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle, BorrowedHandle, FromRawHandle as _, IntoRawHandle as _, OwnedHandle};
use std::pin::Pin;
use std::ptr::null_mut;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
  DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_TOKEN, ERROR_SUCCESS, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
  ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
  EqualSid, GetSidSubAuthority, GetTokenInformation, IsTokenRestricted, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
  RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
  TOKEN_STATISTICS, TokenAppContainerSid, TokenElevationType, TokenHasRestrictions, TokenIntegrityLevel, TokenSessionId, TokenStatistics,
  TokenUser, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, GetFileType,
  READ_CONTROL, SECURITY_IDENTIFICATION, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PeekNamedPipe};
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
use windows_sys::Win32::System::Threading::{
  GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, PROCESS_DUP_HANDLE,
  PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::{Error, Result, read_line};

mod admission;
mod stdio;

pub use admission::{
  WindowsAdmissionHello, WindowsAdmissionReply, WindowsBuilderRequest, WindowsClientIdentity, WindowsLaunchRequest, WindowsPinnedLaunch,
  WindowsReadyAck, accept_windows_launch, read_windows_message, read_windows_payload, write_windows_message, write_windows_payload,
};
pub use stdio::{WindowsStdio, WindowsStdioHandles};

const PIPE_NAME: &str = r"\\.\pipe\arkham-control";
const INITIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
// FILE_APPEND_DATA is also FILE_CREATE_PIPE_INSTANCE. Never use GENERIC_WRITE for the client.
const CLIENT_ACCESS: u32 = READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;

/// Local control listener for the `LocalSystem` daemon.
#[derive(Debug)]
pub struct WindowsControlListener {
  pipe: NamedPipeServer,
  name: String,
  descriptor: LocalDescriptor,
}

impl WindowsControlListener {
  /// Claim the fixed local control pipe exclusively as `LocalSystem`.
  ///
  /// # Errors
  ///
  /// Fails if the pipe already exists, Windows cannot apply the security policy,
  /// or the caller is not running in a Tokio runtime with I/O enabled.
  pub fn bind() -> Result<Self> {
    let descriptor = LocalDescriptor::parse(&format!("O:SYD:P(A;;GA;;;SY)(A;;0x{CLIENT_ACCESS:x};;;AU)"))?;
    let listener = Self::bind_at(PIPE_NAME.to_owned(), descriptor)?;
    require_system_owner(&listener.pipe)?;
    Ok(listener)
  }

  fn bind_at(name: String, descriptor: LocalDescriptor) -> Result<Self> {
    let pipe = descriptor.create_pipe(&name, true)?;
    Ok(Self { pipe, name, descriptor })
  }

  /// Accept a client and verify its identity before returning the stream.
  ///
  /// # Errors
  ///
  /// Returns an error if the instance cannot be replaced, the first frame is
  /// missing or invalid as a frame, or the process and token cannot be authenticated.
  pub async fn accept(&mut self) -> Result<(WindowsControlPipe, WindowsPeer)> {
    self.accept_pending().await?.authenticate().await
  }

  /// Accept a connection, arming the next instance before waiting for its first frame.
  ///
  /// Run [`WindowsPendingControl::authenticate`] in a separate task to continue
  /// accepting connections while a client sends its first frame.
  ///
  /// # Errors
  ///
  /// Returns an error if the connection or replacement instance cannot be created.
  pub async fn accept_pending(&mut self) -> Result<WindowsPendingControl> {
    self.pipe.connect().await?;
    let next = self.descriptor.create_pipe(&self.name, false)?;
    let pipe = std::mem::replace(&mut self.pipe, next);
    Ok(WindowsPendingControl { pipe })
  }
}

/// A connected control pipe that has not yet authenticated the client.
#[derive(Debug)]
pub struct WindowsPendingControl {
  pipe: NamedPipeServer,
}

impl WindowsPendingControl {
  /// Authenticate using the kernel security context of the initial JSON frame.
  ///
  /// The frame is replayed to the reader; no authentication message is added to
  /// the protocol. This must run on a Tokio runtime with time enabled.
  ///
  /// # Errors
  ///
  /// Returns an error on timeout, framing or I/O failure, or untrusted identity.
  pub async fn authenticate(mut self) -> Result<(WindowsControlPipe, WindowsPeer)> {
    let pid = client_pid(&self.pipe)?;
    // SAFETY: Windows supplied the PID. The process remains pinned until its
    // primary token can be correlated to the pipe token.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE, 0, pid) };
    if process.is_null() {
      return Err(io::Error::last_os_error().into());
    }
    // SAFETY: OpenProcess returned a fresh non-inheritable handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let frame = tokio::time::timeout(INITIAL_FRAME_TIMEOUT, read_line(&mut self.pipe))
      .await
      .map_err(Error::WindowsControlTimeout)??;
    let token = pipe_token(&self.pipe)?;
    if client_pid(&self.pipe)? != pid {
      return Err(Error::WindowsPeer);
    }
    let primary = process_token(&process)?;
    verify_peer(&token, &primary)?;
    let pipe = WindowsControlPipe {
      pipe: self.pipe,
      initial_frame: Some(Cursor::new(frame)),
    };
    Ok((
      pipe,
      WindowsPeer {
        pid,
        process,
        token,
        primary,
      },
    ))
  }
}

/// File handles owned by the authenticated session builder. No service-side
/// pathname lookup is needed to install this rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WindowsProjectionHandles {
  /// Deny access to the original file.
  Deny {
    /// Open original in the builder's handle table.
    original: NonZeroU64,
  },
  /// Show the forged file at the original path.
  Project {
    /// Open original in the builder's handle table.
    original: NonZeroU64,
    /// Open forged file in the builder's handle table.
    forged: NonZeroU64,
  },
}

/// The opened objects from a builder's projection rule, owned by the receiving service.
#[derive(Debug)]
pub enum WindowsProjectionFiles {
  /// Deny access to the original file.
  Deny {
    /// Pinned original.
    original: File,
  },
  /// Show the forged file at the original path.
  Project {
    /// Pinned original.
    original: File,
    /// Pinned forged file.
    forged: File,
  },
}

/// The authenticated operator's pinned process and tokens.
#[derive(Debug)]
pub struct WindowsPeer {
  pid: u32,
  process: OwnedHandle,
  token: OwnedHandle,
  primary: OwnedHandle,
}

impl WindowsPeer {
  /// Return the PID reported by the pipe. Use the pinned handle for process operations.
  #[must_use]
  pub fn pid(&self) -> u32 {
    self.pid
  }

  /// Borrow the pinned process handle with query-limited and handle-duplication access.
  #[must_use]
  pub fn process(&self) -> BorrowedHandle<'_> {
    self.process.as_handle()
  }

  /// Borrow the actual identification-level client token with query access only.
  #[must_use]
  pub fn token(&self) -> BorrowedHandle<'_> {
    self.token.as_handle()
  }

  /// Borrow the primary token correlated with the pipe token at admission.
  ///
  /// It has query and duplication access, but cannot be assigned to a process
  /// or changed through this handle.
  #[must_use]
  pub fn primary_token(&self) -> BorrowedHandle<'_> {
    self.primary.as_handle()
  }

  /// Pin both ends of a projection rule before handing it to the driver.
  ///
  /// # Errors
  ///
  /// Returns an error if any handle is no longer an open disk file in the
  /// authenticated builder. On failure no partially pinned rule is returned.
  pub fn pin_projection(&self, rule: WindowsProjectionHandles) -> Result<WindowsProjectionFiles> {
    match rule {
      WindowsProjectionHandles::Deny { original } => Ok(WindowsProjectionFiles::Deny {
        original: self.pin_projection_file(original)?,
      }),
      WindowsProjectionHandles::Project { original, forged } => Ok(WindowsProjectionFiles::Project {
        original: self.pin_projection_file(original)?,
        forged: self.pin_projection_file(forged)?,
      }),
    }
  }

  /// Pin a directory's existing handle without reopening its path.
  ///
  /// # Errors
  ///
  /// Rejects handles that do not identify a live disk directory.
  pub fn pin_directory(&self, handle: NonZeroU64) -> Result<OwnedHandle> {
    let file = self.pin_disk(handle)?;
    if !file.metadata().map_err(Error::WindowsProjectionFile)?.is_dir() {
      return Err(invalid_projection_handle());
    }
    Ok(file.into())
  }

  /// Pin a file handle supplied by this authenticated builder.
  ///
  /// The service uses the exact object the builder opened, with the builder's
  /// access rights. It never reopens the pathname with service privileges.
  /// The builder must keep its handle open until registration is acknowledged.
  ///
  /// # Errors
  ///
  /// Returns an error for an invalid, closed, or non-file handle. The driver
  /// separately verifies whether the file can participate in a projection.
  pub fn pin_projection_file(&self, handle: NonZeroU64) -> Result<File> {
    let file = self.pin_disk(handle)?;
    if !file.metadata().map_err(Error::WindowsProjectionFile)?.is_file() {
      return Err(invalid_projection_handle());
    }
    Ok(file)
  }

  fn pin_disk(&self, handle: NonZeroU64) -> Result<File> {
    let source = isize::try_from(handle.get()).map_err(|error| Error::WindowsProjectionFile(io::Error::other(error)))?;
    let mut pinned = null_mut();
    // SAFETY: Windows validates the untrusted handle in the pinned builder
    // process. The destination is this process, and pinned is a writable slot.
    let duplicated = unsafe {
      DuplicateHandle(
        self.process.as_raw_handle(),
        source as _,
        GetCurrentProcess(),
        &raw mut pinned,
        0,
        0,
        DUPLICATE_SAME_ACCESS,
      )
    };
    if duplicated == 0 {
      return Err(Error::WindowsProjectionFile(io::Error::last_os_error()));
    }
    // SAFETY: DuplicateHandle succeeded and returned one owned handle.
    let pinned = unsafe { OwnedHandle::from_raw_handle(pinned) };
    // SAFETY: The duplicated handle is live and owned locally.
    if unsafe { GetFileType(pinned.as_raw_handle()) } != FILE_TYPE_DISK {
      return Err(invalid_projection_handle());
    }
    Ok(File::from(pinned))
  }
}

fn invalid_projection_handle() -> Error {
  Error::WindowsProjectionFile(io::ErrorKind::InvalidInput.into())
}

/// A Windows server stream preserving the existing newline-framed control protocol.
#[derive(Debug)]
pub struct WindowsControlPipe {
  pipe: NamedPipeServer,
  initial_frame: Option<Cursor<Vec<u8>>>,
}

impl WindowsControlPipe {
  /// Accept the wrapper's stdio acknowledgement and check it has not disconnected.
  ///
  /// Call after sending [`WindowsAdmissionReply::Ready`], immediately before
  /// resuming the workload.
  ///
  /// # Errors
  ///
  /// Returns an error for a missing or malformed acknowledgement or a closed pipe.
  pub async fn wait_for_ready_ack(&mut self) -> Result<()> {
    let WindowsReadyAck::StdioReady = read_windows_message(self).await?;
    // An acknowledgement may still be buffered after the wrapper closes its end.
    // SAFETY: The overlapped server pipe is live. A null buffer and null outputs
    // request only the connection status without consuming any data.
    if unsafe { PeekNamedPipe(self.pipe.as_raw_handle(), null_mut(), 0, null_mut(), null_mut(), null_mut()) } == 0 {
      return Err(io::Error::last_os_error().into());
    }
    Ok(())
  }
}

impl AsyncRead for WindowsControlPipe {
  fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
    if let Some(frame) = &mut self.initial_frame {
      if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
      }
      let filled = buf.filled().len();
      std::task::ready!(Pin::new(frame).poll_read(cx, buf))?;
      if buf.filled().len() == filled {
        // read_line removed the delimiter. Replay it without growing the frame buffer.
        buf.put_slice(b"\n");
        self.initial_frame = None;
      }
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.pipe).poll_read(cx, buf)
  }
}

impl AsyncWrite for WindowsControlPipe {
  fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.pipe).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.pipe).poll_flush(cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.pipe).poll_shutdown(cx)
  }
}

/// Open the local daemon pipe and check that its actual owner is `LocalSystem`.
///
/// # Errors
///
/// Returns an error if no daemon pipe is available, the owner is not `LocalSystem`,
/// or Tokio cannot register the handle with its I/O driver. No data is sent.
pub fn connect_windows_daemon() -> Result<NamedPipeClient> {
  connect_at(PIPE_NAME)
}

fn connect_at(name: &str) -> Result<NamedPipeClient> {
  let pipe = client_options().open(name).map_err(|error| {
    if error.raw_os_error() == Some(i32::from_ne_bytes(ERROR_FILE_NOT_FOUND.to_ne_bytes())) {
      Error::NoDaemon
    } else {
      error.into()
    }
  })?;
  require_system_owner(&pipe)?;
  into_client(pipe)
}

fn client_options() -> OpenOptions {
  let mut options = OpenOptions::new();
  // Leaving SECURITY_CONTEXT_TRACKING clear captures the security context at open.
  options
    .access_mode(CLIENT_ACCESS)
    .share_mode(0)
    .custom_flags(FILE_FLAG_OVERLAPPED)
    .security_qos_flags(SECURITY_IDENTIFICATION);
  options
}

fn into_client(pipe: File) -> Result<NamedPipeClient> {
  // SAFETY: The overlapped client handle is transferred exclusively to Tokio,
  // which closes it even if registration fails.
  Ok(unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }?)
}

#[derive(Debug)]
struct LocalDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: This uniquely owned descriptor is immutable after creation and may
// be passed to CreateNamedPipe or freed independently of the allocating thread.
unsafe impl Send for LocalDescriptor {}

impl LocalDescriptor {
  fn parse(sddl: &str) -> Result<Self> {
    let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: sddl is NUL-terminated and the descriptor output slot is writable.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &raw mut descriptor, null_mut()) } == 0
    {
      return Err(io::Error::last_os_error().into());
    }
    Ok(Self(descriptor))
  }

  fn create_pipe(&self, name: &str, first: bool) -> Result<NamedPipeServer> {
    let mut attrs = SECURITY_ATTRIBUTES {
      nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
      lpSecurityDescriptor: self.0,
      bInheritHandle: 0,
    };
    // SAFETY: attrs and the descriptor are live and initialized throughout creation.
    Ok(unsafe {
      ServerOptions::new()
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .create_with_security_attributes_raw(name, (&raw mut attrs).cast())
    }?)
  }
}

impl Drop for LocalDescriptor {
  fn drop(&mut self) {
    // SAFETY: Our descriptor came from a Windows API that allocates with LocalAlloc.
    unsafe { LocalFree(self.0) };
  }
}

fn require_system_owner(pipe: &impl AsRawHandle) -> Result<()> {
  let mut descriptor = null_mut();
  let mut owner = null_mut();
  // SAFETY: The borrowed handle is live and both requested outputs are writable.
  let status = unsafe {
    GetSecurityInfo(
      pipe.as_raw_handle(),
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION,
      &raw mut owner,
      null_mut(),
      null_mut(),
      null_mut(),
      &raw mut descriptor,
    )
  };
  if status != ERROR_SUCCESS {
    return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(status.to_ne_bytes())).into());
  }
  let _descriptor = LocalDescriptor(descriptor);
  // SAFETY: The non-null owner SID is in the live returned descriptor.
  if owner.is_null() || unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } == 0 {
    return Err(Error::WindowsPipeOwner);
  }
  Ok(())
}

fn client_pid(pipe: &NamedPipeServer) -> Result<u32> {
  let mut pid = 0;
  // SAFETY: The pipe handle is live and pid is a writable output slot.
  if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
    return Err(io::Error::last_os_error().into());
  }
  Ok(pid)
}

fn process_token(process: &OwnedHandle) -> Result<OwnedHandle> {
  let mut token = null_mut();
  // SAFETY: The process handle is live and the token output slot is writable.
  if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut token) } == 0 {
    return Err(io::Error::last_os_error().into());
  }
  // SAFETY: OpenProcessToken returned an owned token handle.
  Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn thread_token() -> io::Result<OwnedHandle> {
  let mut token = null_mut();
  // SAFETY: The pseudo-handle designates this thread and the output slot is writable.
  if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } == 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: OpenThreadToken returned an owned token handle.
  Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

struct RevertImpersonation;

impl Drop for RevertImpersonation {
  fn drop(&mut self) {
    // SAFETY: This guard is scoped to the synchronous call that impersonated.
    if unsafe { RevertToSelf() } == 0 {
      // Returning to the executor under a client identity is unsafe even on error.
      std::process::abort();
    }
  }
}

fn pipe_token(pipe: &NamedPipeServer) -> Result<OwnedHandle> {
  // Never overwrite an existing thread token. We cannot restore it with query access.
  match thread_token() {
    Err(error) if error.raw_os_error() == Some(i32::from_ne_bytes(ERROR_NO_TOKEN.to_ne_bytes())) => {}
    Err(error) => return Err(error.into()),
    Ok(_) => return Err(Error::WindowsPeer),
  }
  // SAFETY: The live server instance has read the client's first frame.
  if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
    return Err(io::Error::last_os_error().into());
  }
  let _revert = RevertImpersonation;
  // No parsing, user callbacks, awaits, or privileged operations on this thread
  // while impersonating. OpenAsSelf checks the query grant as the server.
  Ok(thread_token()?)
}

// Two header DWORDs and a maximum of 15 subauthority DWORDs.
#[derive(Default)]
#[repr(C)]
struct TokenSid {
  entry: SID_AND_ATTRIBUTES,
  storage: [u32; 17],
}

impl TokenSid {
  fn query(&mut self, token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<()> {
    // SAFETY: The call sites use SID-bearing classes, whose leading SID pointer
    // and any returned SID fit this aligned, writable buffer.
    unsafe { query_token(token, class, self) }
  }
}

#[derive(Default)]
struct TokenIdentity {
  statistics: TOKEN_STATISTICS,
  user: TokenSid,
  integrity: u32,
  session: u32,
  elevation: u32,
  filtered: u32,
}

impl TokenIdentity {
  fn query(&mut self, token: &OwnedHandle) -> Result<()> {
    // UAC can mark ordinary desktop tokens as filtered. A restricting SID
    // list, not that marker, identifies a write-restricted sandbox token.
    // SAFETY: The handle is live and open with TOKEN_QUERY.
    if unsafe { IsTokenRestricted(token.as_raw_handle()) } != 0 {
      return Err(Error::WindowsPeer);
    }
    self.filtered = token_dword(token, TokenHasRestrictions)?;
    // Unlike TokenIsAppContainer, this queries the actual SID, even on an
    // identification-level impersonation token.
    let mut container = TokenSid::default();
    container.query(token, TokenAppContainerSid)?;
    if !container.entry.Sid.is_null() {
      return Err(Error::WindowsPeer);
    }
    let mut label = TokenSid::default();
    label.query(token, TokenIntegrityLevel)?;
    if label.entry.Sid.is_null() {
      return Err(Error::WindowsPeer);
    }
    // SAFETY: Windows returned a live mandatory label SID whose first RID is its integrity level.
    self.integrity = unsafe { *GetSidSubAuthority(label.entry.Sid, 0) };
    if self.integrity < SECURITY_MANDATORY_MEDIUM_RID.unsigned_abs() {
      return Err(Error::WindowsPeer);
    }
    // SAFETY: TokenStatistics writes a TOKEN_STATISTICS into the matching slot.
    unsafe { query_token(token, TokenStatistics, &mut self.statistics) }?;
    self.elevation = token_dword(token, TokenElevationType)?;
    self.session = token_dword(token, TokenSessionId)?;
    self.user.query(token, TokenUser)?;
    Ok(())
  }
}

fn verify_peer(token: &OwnedHandle, primary_token: &OwnedHandle) -> Result<()> {
  let mut peer = TokenIdentity::default();
  peer.query(token)?;
  if peer.statistics.ImpersonationLevel != SecurityIdentification {
    return Err(Error::WindowsPeer);
  }
  let mut primary = TokenIdentity::default();
  primary.query(primary_token)?;
  let peer_logon = peer.statistics.AuthenticationId;
  let primary_logon = primary.statistics.AuthenticationId;
  if peer_logon.LowPart != primary_logon.LowPart
    || peer_logon.HighPart != primary_logon.HighPart
    || peer.integrity != primary.integrity
    || peer.elevation != primary.elevation
    || peer.filtered != primary.filtered
    || peer.session != primary.session
    || peer.user.entry.Sid.is_null()
    || primary.user.entry.Sid.is_null()
    // SAFETY: The non-null SIDs reference the two live, unmoved token buffers.
    || unsafe { EqualSid(peer.user.entry.Sid, primary.user.entry.Sid) } == 0
  {
    return Err(Error::WindowsPeer);
  }
  Ok(())
}

fn token_dword(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<u32> {
  let mut value = 0;
  // SAFETY: The call sites select token information classes with DWORD-sized results.
  unsafe { query_token(token, class, &mut value) }?;
  Ok(value)
}

/// # Safety
/// The information class must write a layout valid for `T` into the supplied buffer.
unsafe fn query_token<T>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS, out: &mut T) -> Result<()> {
  let len = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
  let mut returned = 0;
  // SAFETY: The caller establishes the output layout and the token is open for TOKEN_QUERY.
  if unsafe { GetTokenInformation(token.as_raw_handle(), class, std::ptr::from_mut(out).cast(), len, &raw mut returned) } == 0 {
    return Err(io::Error::last_os_error().into());
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{ControlRequest, ReloadScope, decode_request, encode_request, write_line};
  use std::io::{Read as _, Write as _};
  use std::ptr::null;
  use std::sync::atomic::{AtomicU32, Ordering};
  use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, SID, TokenImpersonationLevel, TokenPrimary,
    TokenType, WinRestrictedCodeSid,
  };
  use windows_sys::Win32::Storage::FileSystem::SECURITY_IMPERSONATION;
  use windows_sys::Win32::System::Threading::GetProcessId;

  fn test_pipe() -> WindowsControlListener {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
      r"\\.\pipe\arkham-control-test-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    );
    // Use the current owner and let a restricted token reach the authentication
    // check. Production grants no restricting SID permission on the pipe.
    let descriptor = LocalDescriptor::parse(&format!(
      "D:P(A;;GA;;;OW)(A;;0x{CLIENT_ACCESS:x};;;AU)(A;;0x{CLIENT_ACCESS:x};;;RC)"
    ))
    .unwrap();
    WindowsControlListener::bind_at(name, descriptor).unwrap()
  }

  #[tokio::test]
  async fn rejects_a_user_owned_daemon_pipe() {
    let listener = test_pipe();
    assert!(matches!(connect_at(&listener.name), Err(Error::WindowsPipeOwner)));
  }

  #[tokio::test]
  async fn authenticates_the_kernel_peer_and_preserves_the_existing_request() {
    let mut listener = test_pipe();
    let silent_client = into_client(client_options().open(&listener.name).unwrap()).unwrap();
    let silent_pending = listener.accept_pending().await.unwrap();
    let mut client = into_client(client_options().open(&listener.name).unwrap()).unwrap();
    let request = ControlRequest::Reload {
      scope: ReloadScope::Global,
    };
    write_line(&mut client, &encode_request(&request).unwrap()).await.unwrap();
    let (mut pipe, peer) = listener.accept().await.unwrap();
    assert_eq!(peer.pid(), std::process::id());
    // SAFETY: The peer supplies a live, borrowed process handle.
    assert_eq!(unsafe { GetProcessId(peer.process().as_raw_handle()) }, std::process::id());
    assert_eq!(token_dword(&peer.primary, TokenType).unwrap(), TokenPrimary.unsigned_abs());
    assert_eq!(
      token_dword(&peer.token, TokenImpersonationLevel).unwrap(),
      SecurityIdentification.unsigned_abs()
    );
    assert_eq!(
      thread_token().unwrap_err().raw_os_error(),
      Some(i32::from_ne_bytes(ERROR_NO_TOKEN.to_ne_bytes()))
    );
    assert_eq!(decode_request(&read_line(&mut pipe).await.unwrap()).unwrap(), request);
    drop((silent_client, silent_pending));
  }

  #[tokio::test]
  async fn projection_registration_pins_only_the_builders_existing_file_access() {
    let mut listener = test_pipe();
    let mut client = into_client(client_options().open(&listener.name).unwrap()).unwrap();
    let request = ControlRequest::Reload {
      scope: ReloadScope::Global,
    };
    write_line(&mut client, &encode_request(&request).unwrap()).await.unwrap();
    let (_server, peer) = listener.accept().await.unwrap();

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("settings");
    std::fs::write(&path, b"prepared bytes").unwrap();
    let forged_path = temp.path().join("forged");
    std::fs::write(&forged_path, b"forged bytes").unwrap();
    let builder_file = File::open(&path).unwrap();
    let builder_forged = File::open(&forged_path).unwrap();
    let original = NonZeroU64::new(builder_file.as_raw_handle() as usize as u64).unwrap();
    let forged = NonZeroU64::new(builder_forged.as_raw_handle() as usize as u64).unwrap();
    let rule = WindowsProjectionHandles::Project { original, forged };
    let encoded = serde_json::to_vec(&rule).unwrap();
    let pinned = peer.pin_projection(serde_json::from_slice(&encoded).unwrap()).unwrap();
    let WindowsProjectionFiles::Project { mut original, mut forged } = pinned else {
      panic!("projection changed into a denial");
    };
    drop((builder_file, builder_forged));

    let mut content = Vec::new();
    original.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"prepared bytes");
    content.clear();
    forged.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"forged bytes");
    assert_eq!(original.write_all(b"replaced").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(forged.write_all(b"replaced").unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    let (pipe, _writer) = io::pipe().unwrap();
    let pipe = NonZeroU64::new(pipe.as_raw_handle() as usize as u64).unwrap();
    assert!(matches!(peer.pin_projection_file(pipe), Err(Error::WindowsProjectionFile(_))));
    assert!(matches!(
      peer.pin_projection_file(NonZeroU64::MAX),
      Err(Error::WindowsProjectionFile(_))
    ));
  }

  #[tokio::test]
  async fn the_authenticated_wrapper_owns_its_three_pipe_ends() {
    let mut listener = test_pipe();
    let mut client = into_client(client_options().open(&listener.name).unwrap()).unwrap();
    let request = ControlRequest::Reload {
      scope: ReloadScope::Global,
    };
    write_line(&mut client, &encode_request(&request).unwrap()).await.unwrap();
    let (_pipe, peer) = listener.accept().await.unwrap();
    let (mut workload_input, input) = io::pipe().unwrap();
    let (output, mut workload_output) = io::pipe().unwrap();
    let (error, mut workload_error) = io::pipe().unwrap();
    let handles = peer.duplicate_stdio(&input, &output, &error).unwrap();
    drop((input, output, error));

    // SAFETY: The authenticated test peer duplicated unique pipe handles into
    // this process immediately above, and none have an owner yet.
    let mut stdio = unsafe { WindowsStdio::take_handles(handles) }.unwrap();
    stdio.input.write_all(b"in").unwrap();
    workload_output.write_all(b"out").unwrap();
    workload_error.write_all(b"err").unwrap();
    let mut input_bytes = [0; 2];
    let mut output_bytes = [0; 3];
    let mut error_bytes = [0; 3];
    workload_input.read_exact(&mut input_bytes).unwrap();
    stdio.output.read_exact(&mut output_bytes).unwrap();
    stdio.error.read_exact(&mut error_bytes).unwrap();
    assert_eq!((&input_bytes, &output_bytes, &error_bytes), (b"in", b"out", b"err"));
  }

  #[tokio::test]
  async fn ready_ack_requires_a_live_wrapper_and_the_acknowledgement_frame() {
    async fn admission_pipe() -> (NamedPipeClient, WindowsControlPipe) {
      let mut listener = test_pipe();
      let mut client = into_client(client_options().open(&listener.name).unwrap()).unwrap();
      write_line(&mut client, b"{}").await.unwrap();
      let (mut server, _) = listener.accept().await.unwrap();
      read_line(&mut server).await.unwrap();
      (client, server)
    }

    let (mut client, mut server) = admission_pipe().await;
    write_windows_message(&mut client, &WindowsBuilderRequest::Commit).await.unwrap();
    assert!(matches!(server.wait_for_ready_ack().await, Err(Error::WindowsAdmissionMessage(_))));

    let (client, mut server) = admission_pipe().await;
    drop(client);
    assert!(matches!(server.wait_for_ready_ack().await, Err(Error::Io(_))));

    let (mut client, mut server) = admission_pipe().await;
    write_windows_message(&mut client, &WindowsReadyAck::StdioReady).await.unwrap();
    drop(client);
    assert!(matches!(server.wait_for_ready_ack().await, Err(Error::Io(_))));

    let (mut client, mut server) = admission_pipe().await;
    write_windows_message(&mut client, &WindowsReadyAck::StdioReady).await.unwrap();
    server.wait_for_ready_ack().await.unwrap();
  }

  #[tokio::test]
  async fn rejects_a_client_that_allows_full_impersonation() {
    let mut listener = test_pipe();
    let file = client_options()
      .security_qos_flags(SECURITY_IMPERSONATION)
      .open(&listener.name)
      .unwrap();
    let mut client = into_client(file).unwrap();
    let request = ControlRequest::Reload {
      scope: ReloadScope::Global,
    };
    write_line(&mut client, &encode_request(&request).unwrap()).await.unwrap();
    assert!(matches!(listener.accept().await, Err(Error::WindowsPeer)));
    assert_eq!(
      thread_token().unwrap_err().raw_os_error(),
      Some(i32::from_ne_bytes(ERROR_NO_TOKEN.to_ne_bytes()))
    );
  }

  #[tokio::test]
  async fn rejects_a_restricted_pipe_token_even_when_the_process_is_unrestricted() {
    fn open_as_restricted_user(name: &str) -> File {
      let mut primary = null_mut();
      // SAFETY: The process pseudo-handle is live and the token slot is writable.
      let success = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut primary) };
      assert_ne!(success, 0, "opening current token: {}", io::Error::last_os_error());
      // SAFETY: OpenProcessToken transferred ownership of the primary token.
      let primary = unsafe { OwnedHandle::from_raw_handle(primary) };
      let mut sid = SID::default();
      let mut size = u32::try_from(size_of_val(&sid)).unwrap();
      // SAFETY: The restricted-code SID has one subauthority and fits in SID.
      let created = unsafe { CreateWellKnownSid(WinRestrictedCodeSid, null_mut(), (&raw mut sid).cast(), &raw mut size) };
      assert_ne!(created, 0);
      let restriction = SID_AND_ATTRIBUTES {
        Sid: (&raw mut sid).cast(),
        Attributes: 0,
      };
      let mut filtered = null_mut();
      // SAFETY: The token is open for duplication, the SID is live, and the
      // restricted token output slot is writable.
      let success = unsafe {
        CreateRestrictedToken(
          primary.as_raw_handle(),
          DISABLE_MAX_PRIVILEGE,
          0,
          null(),
          0,
          null(),
          1,
          &raw const restriction,
          &raw mut filtered,
        )
      };
      assert_ne!(success, 0, "filtering current token: {}", io::Error::last_os_error());
      // SAFETY: CreateRestrictedToken transferred ownership of its result.
      let filtered = unsafe { OwnedHandle::from_raw_handle(filtered) };
      // SAFETY: This is a valid token for this process's own user.
      let success = unsafe { ImpersonateLoggedOnUser(filtered.as_raw_handle()) };
      assert_ne!(success, 0, "impersonating filtered user: {}", io::Error::last_os_error());
      let _revert = RevertImpersonation;
      client_options().open(name).unwrap()
    }

    let mut listener = test_pipe();
    let mut client = into_client(open_as_restricted_user(&listener.name)).unwrap();
    let request = ControlRequest::Reload {
      scope: ReloadScope::Global,
    };
    write_line(&mut client, &encode_request(&request).unwrap()).await.unwrap();
    assert!(matches!(listener.accept().await, Err(Error::WindowsPeer)));
  }

  #[tokio::test]
  async fn cannot_claim_an_existing_control_pipe() {
    let listener = test_pipe();
    let result = listener.descriptor.create_pipe(&listener.name, true);
    let denied = windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    assert!(matches!(result, Err(Error::Io(error)) if error.raw_os_error().map(i32::cast_unsigned) == Some(denied)));
  }
}

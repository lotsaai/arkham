//! File-system enforcement for the registered process object, independent of the service lifetime.

use core::{
  mem, ptr,
  sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicUsize, Ordering},
};

use crate::{
  Result, check,
  filter::guid,
  projection::{Destination, Identity, Name, PinnedFile, Projection},
  scope, sys as w,
};

static FILTER: AtomicPtr<w::_FLT_FILTER> = AtomicPtr::new(ptr::null_mut());
static START_STATUS: AtomicI32 = AtomicI32::new(w::AK_NOT_READY);
static ATTACHED: AtomicUsize = AtomicUsize::new(0);

pub(super) fn filter() -> Result<w::PFLT_FILTER> {
  let filter = FILTER.load(Ordering::Acquire);
  if filter.is_null() {
    return Err(START_STATUS.load(Ordering::Acquire));
  }
  Ok(filter)
}

pub(super) fn attached() -> bool {
  ATTACHED.load(Ordering::Acquire) != 0
}

struct InstanceState {
  instance: w::PFLT_INSTANCE,
  attached: AtomicBool,
}

const INSTANCE_CONTEXT: w::FLT_CONTEXT_TYPE = w::AK_INSTANCE_CONTEXT as _;
const INSTANCE_CONTEXT_SIZE: u64 = mem::size_of::<InstanceState>() as u64;

/// Owns a nonpaged context reference, not an instance rundown reference. An
/// attached instance can start teardown while a projection retains this state.
pub(super) struct Coverage(w::PFLT_CONTEXT);

impl Coverage {
  /// # Safety
  /// Filter Manager must pin `instance`, at <= APC_LEVEL.
  pub(super) unsafe fn get(instance: w::PFLT_INSTANCE) -> Result<Self> {
    let mut raw = ptr::null_mut();
    // SAFETY: This driver installed an InstanceState on this instance, if it has any context.
    check(unsafe { w::FltGetInstanceContext(instance, &mut raw) })?;
    Ok(Self(raw))
  }

  fn state(&self) -> &InstanceState {
    // SAFETY: This reference pins the initialized, nonpaged context.
    unsafe { &*self.0.cast::<InstanceState>() }
  }

  pub(super) fn valid(&self) -> bool {
    self.state().attached.load(Ordering::Acquire)
  }

  pub(super) fn invalidate(&self) {
    self.state().attached.store(false, Ordering::Release);
  }

  pub(super) fn matches(&self, instance: w::PFLT_INSTANCE) -> bool {
    self.state().instance == instance && self.valid()
  }

  pub(super) fn same(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

impl Drop for Coverage {
  fn drop(&mut self) {
    // SAFETY: This is the reference acquired by context allocation or lookup.
    unsafe { w::FltReleaseContext(self.0) };
  }
}

const fn instance_context(kind: w::FLT_CONTEXT_TYPE, size: u64) -> w::FLT_CONTEXT_REGISTRATION {
  w::FLT_CONTEXT_REGISTRATION {
    ContextType: kind,
    Flags: 0,
    ContextCleanupCallback: None,
    Size: size,
    PoolTag: scope::POOL_TAG,
    ContextAllocateCallback: None,
    ContextFreeCallback: None,
    Reserved1: ptr::null_mut(),
  }
}

const CONTEXTS: &[w::FLT_CONTEXT_REGISTRATION] = &[
  instance_context(INSTANCE_CONTEXT, INSTANCE_CONTEXT_SIZE),
  instance_context(w::AK_CONTEXT_END as _, 0),
];

const fn operation(
  major: u32,
  pre: w::PFLT_PRE_OPERATION_CALLBACK,
  post: w::PFLT_POST_OPERATION_CALLBACK,
) -> w::FLT_OPERATION_REGISTRATION {
  w::FLT_OPERATION_REGISTRATION {
    MajorFunction: major as u8,
    Flags: 0,
    PreOperation: pre,
    PostOperation: post,
    Reserved1: ptr::null_mut(),
  }
}

const OPERATIONS: &[w::FLT_OPERATION_REGISTRATION] = &[
  operation(w::IRP_MJ_CREATE, Some(pre_create), Some(post_create)),
  operation(w::AK_NETWORK_QUERY_OPEN as _, Some(pre_query_open), None),
  operation(w::AK_QUERY_OPEN as _, Some(pre_query_open), None),
  operation(w::IRP_MJ_SET_INFORMATION, Some(pre_set_information), None),
  operation(w::IRP_MJ_FILE_SYSTEM_CONTROL, Some(pre_control), None),
  operation(w::IRP_MJ_DEVICE_CONTROL, Some(pre_control), None),
  operation(w::AK_OPERATION_END as _, None, None),
];

const REGISTRATION: w::FLT_REGISTRATION = w::FLT_REGISTRATION {
  Size: mem::size_of::<w::FLT_REGISTRATION>() as _,
  Version: w::FLT_REGISTRATION_VERSION as _,
  Flags: w::FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
  ContextRegistration: CONTEXTS.as_ptr(),
  OperationRegistration: OPERATIONS.as_ptr(),
  FilterUnloadCallback: None,
  InstanceSetupCallback: Some(setup),
  InstanceQueryTeardownCallback: Some(reject_manual_detach),
  InstanceTeardownStartCallback: Some(teardown),
  InstanceTeardownCompleteCallback: None,
  GenerateFileNameCallback: None,
  NormalizeNameComponentCallback: None,
  NormalizeContextCleanupCallback: None,
  TransactionNotificationCallback: None,
  NormalizeNameComponentExCallback: None,
  SectionNotificationCallback: None,
};

/// # Safety
/// Called once from DriverEntry with a live driver, after all mandatory startup succeeds.
pub(super) unsafe fn start(driver: w::PDRIVER_OBJECT) {
  // SAFETY: The caller supplies the live driver object during mandatory driver initialization.
  if let Err(status) = unsafe { start_filter(driver) } {
    START_STATUS.store(status, Ordering::Release);
  }
}

/// # Safety
/// The driver is live during DriverEntry; no PROJECT can run before this returns.
unsafe fn start_filter(driver: w::PDRIVER_OBJECT) -> Result<()> {
  let mut filter = ptr::null_mut();
  // SAFETY: DriverEntry supplies the driver object and the registration tables are immutable.
  check(unsafe { w::FltRegisterFilter(driver, &REGISTRATION, &mut filter) })?;
  // SAFETY: The registered filter handle belongs to this driver.
  if let Err(status) = check(unsafe { w::FltStartFiltering(filter) }) {
    // SAFETY: No policy was admitted before filtering started; tear down this failed registration.
    unsafe { w::FltUnregisterFilter(filter) };
    return Err(status);
  }
  FILTER.store(filter, Ordering::Release);
  Ok(())
}

/// # Safety
/// Filter Manager calls this at attachment and owns the supplied volume state.
unsafe extern "C" fn setup(
  objects: w::PCFLT_RELATED_OBJECTS,
  flags: w::FLT_INSTANCE_SETUP_FLAGS,
  device: w::ULONG,
  fs: w::FLT_FILESYSTEM_TYPE,
) -> w::NTSTATUS {
  let supported = device == w::FILE_DEVICE_DISK_FILE_SYSTEM && fs == w::FLT_FSTYPE_NTFS;
  // Redirector paths such as a local SMB share might eventually reach a protected
  // file as a server-owned open, so contained clients cannot use redirector volumes.
  if (!supported && device != w::FILE_DEVICE_NETWORK_FILE_SYSTEM) || flags & w::FLTFL_INSTANCE_SETUP_MANUAL_ATTACHMENT != 0 {
    return w::AK_NO_ATTACH;
  }
  if supported {
    // SAFETY: Setup runs at PASSIVE_LEVEL with the filter and instance pinned.
    // Attach even if allocation fails: existing sandboxes must still be filtered.
    // The missing context prevents a new projection from relying on this instance.
    unsafe { attach_coverage(&*objects) };
  }
  w::AK_SUCCESS
}

/// # Safety
/// `objects` describes the instance being attached and is valid at PASSIVE_LEVEL.
unsafe fn attach_coverage(objects: &w::_FLT_RELATED_OBJECTS) {
  let mut raw = ptr::null_mut();
  // SAFETY: This registers a nonpaged context of the size declared in CONTEXTS.
  let status = unsafe { w::FltAllocateContext(objects.Filter, INSTANCE_CONTEXT, INSTANCE_CONTEXT_SIZE, w::NonPagedPoolNx, &mut raw) };
  if status < 0 {
    return;
  }
  // SAFETY: The allocation is exclusively ours until FltSetInstanceContext.
  unsafe {
    raw.cast::<InstanceState>().write(InstanceState {
      instance: objects.Instance,
      attached: AtomicBool::new(true),
    });
  }
  let coverage = Coverage(raw);
  // SAFETY: Filter Manager pins the new instance, and coverage owns its initialized context.
  let status = unsafe { w::FltSetInstanceContext(objects.Instance, w::FLT_SET_CONTEXT_KEEP_IF_EXISTS, coverage.0, ptr::null_mut()) };
  if status >= 0 {
    ATTACHED.fetch_add(1, Ordering::Release);
  }
}

/// # Safety
/// Filter Manager calls this only for a manual detach of our live instance.
unsafe extern "C" fn reject_manual_detach(_: w::PCFLT_RELATED_OBJECTS, _: w::FLT_INSTANCE_QUERY_TEARDOWN_FLAGS) -> w::NTSTATUS {
  w::AK_DETACH_DENIED
}

/// # Safety
/// Filter Manager supplies the instance once when a mandatory detach starts.
unsafe extern "C" fn teardown(objects: w::PCFLT_RELATED_OBJECTS, _: w::FLT_INSTANCE_TEARDOWN_FLAGS) {
  // SAFETY: TeardownStart supplies this instance before Filter Manager removes its context.
  if let Ok(coverage) = unsafe { Coverage::get((*objects).Instance) } {
    scope::invalidate_coverage(&coverage);
    ATTACHED.fetch_sub(1, Ordering::AcqRel);
  }
}

/// # Safety
/// `volume` is live and the caller is at <= APC_LEVEL.
pub(super) unsafe fn local_ntfs(volume: w::PFLT_VOLUME) -> bool {
  let mut fs = w::FLT_FSTYPE_UNKNOWN;
  // SAFETY: The caller pins this Filter Manager volume for the type query.
  (unsafe { w::FltGetFileSystemType(volume.cast(), &mut fs) }) == w::AK_SUCCESS && fs == w::FLT_FSTYPE_NTFS
}

/// # Safety
/// The data and its originating thread are pinned by Filter Manager for this callback.
unsafe fn caller(data: w::PFLT_CALLBACK_DATA) -> Option<Projection> {
  // SAFETY: An originating ETHREAD remains valid for the callback. Prefer its owning
  // process to a worker's attached address space when Windows issues a request on its behalf.
  let thread = unsafe { (*data).Thread };
  if !thread.is_null() {
    // SAFETY: The supplied request thread is live for this invocation.
    let creator = unsafe { w::IoThreadToProcess(thread) };
    // SAFETY: The thread pins this object while we resolve membership by object and ID.
    if let Some(projection) = unsafe { scope::projection(creator) } {
      return Some(projection);
    }
  }
  // SAFETY: Filter Manager pins the process associated with the live callback data.
  unsafe { scope::projection(w::FltGetRequestorProcess(data)) }
}

/// # Safety
/// Only a callback that owns pre/post mutation of this request may complete it.
unsafe fn complete(data: w::PFLT_CALLBACK_DATA, status: w::NTSTATUS, information: usize) -> w::FLT_PREOP_CALLBACK_STATUS {
  // SAFETY: The enclosing callback owns these status fields; no callout holds a Rust reference.
  unsafe {
    (*data).IoStatus.__bindgen_anon_1.Status = status;
    (*data).IoStatus.Information = information as _;
  }
  w::FLT_PREOP_COMPLETE
}

fn can_query_files() -> bool {
  // SAFETY: These inspection routines are valid on the current callback thread.
  unsafe { u32::from(w::KeGetCurrentIrql()) == w::PASSIVE_LEVEL && w::KeAreAllApcsDisabled() == 0 && w::IoGetTopLevelIrp().is_null() }
}

/// # Safety
/// `data` is the live callback supplied by Filter Manager.
unsafe extern "C" fn pre_query_open(
  data: w::PFLT_CALLBACK_DATA,
  _: w::PCFLT_RELATED_OBJECTS,
  _: *mut w::PVOID,
) -> w::FLT_PREOP_CALLBACK_STATUS {
  // SAFETY: Only the live callback and its referenced requestor are inspected.
  if unsafe { caller(data) }.is_none() {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  }
  // SAFETY: The callback flags select the documented retry path for each fast query form.
  if unsafe { (*data).Flags } & w::FLTFL_CALLBACK_DATA_FS_FILTER_OPERATION != 0 {
    w::FLT_PREOP_DISALLOW_FSFILTER_IO
  } else {
    w::FLT_PREOP_DISALLOW_FASTIO
  }
}

/// # Safety
/// Filter Manager pins both callback arguments and supplies a writable completion slot.
unsafe extern "C" fn pre_create(
  data: w::PFLT_CALLBACK_DATA,
  objects: w::PCFLT_RELATED_OBJECTS,
  context: *mut w::PVOID,
) -> w::FLT_PREOP_CALLBACK_STATUS {
  // SAFETY: The live callback pins its requestor object.
  let Some(policy) = (unsafe { caller(data) }) else {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  };
  // SAFETY: Filter Manager pins the callback operation and these opaque objects.
  let (objects, iopb, flags) = unsafe { (&*objects, &*(*data).Iopb, (*data).Flags) };
  if flags & w::FLTFL_CALLBACK_DATA_FAST_IO_OPERATION != 0 {
    return w::FLT_PREOP_DISALLOW_FASTIO;
  }
  // SAFETY: This is the create opcode; both the create parameter and live target are valid.
  let (options, file_flags) = unsafe { (iopb.Parameters.Create.Options, (*objects.FileObject).Flags) };
  if !policy.valid() || !can_query_files()
    // SAFETY: The create callback pins the volume and `can_query_files` checked PASSIVE_LEVEL.
    || !unsafe { local_ntfs(objects.Volume) }
  {
    // SAFETY: No lower driver has opened a file for this request.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  }
  if !objects.Transaction.is_null()
    || file_flags & w::FO_VOLUME_OPEN != 0
    || options & (w::FILE_OPEN_BY_FILE_ID | w::FILE_DELETE_ON_CLOSE) != 0
  {
    // SAFETY: These create forms cannot establish an ordinary safe file identity.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  }
  // SAFETY: ECP operations run in the originating IRP create callback at PASSIVE_LEVEL.
  let expected = match unsafe { expected(data, objects.Filter) } {
    Ok(expected) => expected,
    // SAFETY: This preoperation callback owns failure completion.
    Err(status) => return unsafe { complete(data, status, 0) },
  };
  // Recheck identities even on another NTFS volume: a shadow copy or another
  // mount can expose the same volume serial and file ID through a different instance.
  // SAFETY: Name lookup uses the live create data at PASSIVE_LEVEL; unsupported queries fail closed.
  let name = match unsafe { Name::for_operation(data) } {
    Ok(name) => name,
    // SAFETY: This preoperation callback owns failure completion.
    Err(status) => return unsafe { complete(data, status, 0) },
  };
  // NTFS sharing is per stream. A destructive create on a named stream could
  // take effect through a hard link before a post-create identity check.
  if name.stream() != 0 {
    // SAFETY: No stream has been opened or modified.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  }
  // SAFETY: Major function CREATE selects this initialized security context pointer.
  let security = unsafe { iopb.Parameters.Create.SecurityContext };
  // SAFETY: A supplied create security context remains live for this operation.
  let read_only = options >> 24 == w::FILE_OPEN
    && options & (w::FILE_DIRECTORY_FILE | w::FILE_OPEN_REPARSE_POINT) == 0
    && u32::from(iopb.OperationFlags) & w::SL_OPEN_TARGET_DIRECTORY == 0
    && unsafe { security.as_ref() }.is_some_and(|s| s.DesiredAccess & !READ_ONLY_ACCESS == 0);
  if let Some(expected) = expected {
    // Reject a redirect that crosses to any path or file other than the descriptor's target.
    if expected.tag != policy.tag().get()
      || !read_only
      || !policy
        .forged_name(&name)
        .is_some_and(|file| file.identity() == expected.id && file.on_instance(objects.Instance))
    {
      // SAFETY: This redirect has not reached the filesystem.
      return unsafe { complete(data, w::AK_DENIED, 0) };
    }
  } else if let Some(target) = policy.destination(&name) {
    if let Destination::Project(target) = target
      && read_only
    {
      // SAFETY: These are the current pre-create file object and its trusted pinned target.
      return unsafe { redirect(data, objects, &policy, target) };
    }
    // SAFETY: Original destination opens are never sent to the filesystem as a fallback.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  } else if policy.forged_name(&name).is_some() && !read_only {
    // SAFETY: Direct opens cannot obtain write or delete access to a forged target.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  }
  // Every sandbox, including one without local rules, participates in the
  // global identity check and in admission of any future protection.
  // SAFETY: Filter Manager provides a single completion-context slot and consumes it on post-create.
  unsafe { context.write(name.into_context()) };
  w::FLT_PREOP_SUCCESS_WITH_CALLBACK
}

const READ_ONLY_ACCESS: u32 = w::FILE_READ_DATA
  | w::FILE_READ_ATTRIBUTES
  | w::FILE_EXECUTE
  | w::AK_READ_EA as u32
  | w::READ_CONTROL
  | w::SYNCHRONIZE
  | w::GENERIC_READ
  | w::GENERIC_EXECUTE;

/// # Safety
/// Filter Manager supplies the completed create and the context transferred by `pre_create`.
unsafe extern "C" fn post_create(
  data: w::PFLT_CALLBACK_DATA,
  objects: w::PCFLT_RELATED_OBJECTS,
  context: w::PVOID,
  flags: w::FLT_POST_OPERATION_FLAGS,
) -> w::FLT_POSTOP_CALLBACK_STATUS {
  // SAFETY: This callback receives ownership of the context even when the instance is draining.
  let name = unsafe { Name::from_context(context) };
  if flags & w::FLTFL_POST_OPERATION_DRAINING != 0 {
    return w::FLT_POSTOP_FINISHED_PROCESSING;
  }
  // SAFETY: At post-create Filter Manager owns the data and the live file-object slot.
  let (status, objects) = unsafe { ((*data).IoStatus.__bindgen_anon_1.Status, &*objects) };
  if status < 0 {
    return w::FLT_POSTOP_FINISHED_PROCESSING;
  }
  // SAFETY: Post-create runs at PASSIVE_LEVEL in the original request thread.
  let expected = unsafe { expected(data, objects.Filter) };
  // SAFETY: The create is completing on its originating thread. The process
  // may have left scope only if it exited; missing attribution fails closed.
  let policy = unsafe { caller(data) };
  if status == w::AK_REPARSE {
    if !policy.as_ref().is_some_and(Projection::valid) || !matches!(expected, Ok(None)) {
      // SAFETY: STATUS_REPARSE has no open to cancel. Disallow a second redirect of a forged path.
      unsafe { complete(data, w::AK_DENIED, 0) };
    }
    return w::FLT_POSTOP_FINISHED_PROCESSING;
  }
  // SAFETY: On successful post-create the file is open, but there is no user handle yet.
  let verdict = policy.ok_or(w::AK_DENIED).and_then(|policy| {
    expected.and_then(|expected| {
      // SAFETY: Filter Manager pins the not-yet-published, successful create and its matching instance.
      unsafe { verify_open(data, objects, &policy, &name, expected) }
    })
  });
  if verdict.is_err() {
    // SAFETY: Filter Manager pins this successfully opened file. Never attempt to cancel
    // an open after any other kernel component has created a handle to the file object.
    unsafe {
      if (*objects.FileObject).Flags & w::FO_HANDLE_CREATED == 0 {
        w::FltCancelFileOpen(objects.Instance, objects.FileObject);
      }
    }
    // SAFETY: Filter Manager uses the callback's updated IoStatus before issuing a handle.
    unsafe { complete(data, w::AK_DENIED, 0) };
  }
  w::FLT_POSTOP_FINISHED_PROCESSING
}

/// # Safety
/// Post-create must be at PASSIVE_LEVEL with an open file and attached instance.
unsafe fn verify_open(
  data: w::PFLT_CALLBACK_DATA,
  objects: &w::_FLT_RELATED_OBJECTS,
  policy: &Projection,
  name: &Name,
  expected: Option<Expected>,
) -> Result<()> {
  if !policy.valid() || !can_query_files() {
    return Err(w::AK_DENIED);
  }
  // SAFETY: The successful create pins this file object until completion.
  if unsafe { (*objects.FileObject).Flags } & w::FO_VOLUME_OPEN != 0 {
    return Err(w::AK_DENIED);
  }
  // SAFETY: The successful create has opened this file on this live instance.
  let id = unsafe { Identity::query(objects.Instance, objects.FileObject) }?;
  // SAFETY: Post-create is the only place where Filter Manager can validate the pre-create name against tunneling.
  let tunneled = unsafe { name.tunneled(data) }?;
  let name = tunneled.as_ref().unwrap_or(name);
  if name.stream() != 0
    || policy.destination(name).is_some()
    || expected.is_some_and(|marker| marker.tag != policy.tag().get() || marker.id != id)
    || policy
      .forged_name(name)
      .is_some_and(|file| file.identity() != id || !file.on_instance(objects.Instance))
  {
    return Err(w::AK_DENIED);
  }
  scope::admit_open(policy, id)
}

const ECP_GUID: w::GUID = guid(0x545f53da, 0xf465, 0x4625, 0x8dbc_ac15fb4bc1b7);

#[derive(Clone, Copy)]
struct Expected {
  tag: u64,
  id: Identity,
}

/// # Safety
/// This must be a live IRP_MJ_CREATE callback at <= APC_LEVEL, with the registered filter.
unsafe fn expected(data: w::PFLT_CALLBACK_DATA, filter: w::PFLT_FILTER) -> Result<Option<Expected>> {
  let mut list = ptr::null_mut();
  // SAFETY: The callback pins the IRP and its ECP list through this query.
  check(unsafe { w::FltGetEcpListFromCallbackData(filter, data, &mut list) })?;
  if list.is_null() {
    return Ok(None);
  }
  let mut found = ptr::null_mut();
  let mut size = 0;
  // SAFETY: This IRP owns the list and the two output pointers are valid.
  let status = unsafe { w::FltFindExtraCreateParameter(filter, list, &ECP_GUID, &mut found, &mut size) };
  if status == w::AK_NOT_FOUND {
    return Ok(None);
  }
  check(status)?;
  // SAFETY: `found` points to an ECP on the current IRP list after a successful lookup.
  if found.is_null() || size as usize != mem::size_of::<Expected>() || unsafe { w::FltIsEcpFromUserMode(filter, found) } != 0 {
    return Err(w::AK_DENIED);
  }
  // SAFETY: The kernel-only ECP of our GUID contains this immutable counted payload.
  Ok(Some(unsafe { found.cast::<Expected>().read_unaligned() }))
}

/// # Safety
/// This must be a live IRP_MJ_CREATE callback at <= APC_LEVEL, with the registered filter.
unsafe fn mark_redirect(data: w::PFLT_CALLBACK_DATA, filter: w::PFLT_FILTER, marker: Expected) -> Result<()> {
  let mut list = ptr::null_mut();
  // SAFETY: The IRP owns the list; if none exists, Filter Manager can allocate and attach one.
  check(unsafe { w::FltGetEcpListFromCallbackData(filter, data, &mut list) })?;
  if list.is_null() {
    // SAFETY: The resident filter and writable output meet the allocator contract.
    check(unsafe { w::FltAllocateExtraCreateParameterList(filter, 0, &mut list) })?;
    // SAFETY: Attaching the list transfers ownership to the callback on success only.
    if let Err(status) = check(unsafe { w::FltSetEcpListIntoCallbackData(filter, data, list) }) {
      // SAFETY: Attachment failed and ownership remains with this caller.
      unsafe { w::FltFreeExtraCreateParameterList(filter, list) };
      return Err(status);
    }
  }
  let mut context = ptr::null_mut();
  // SAFETY: Filter Manager allocates room for the immutable in-kernel value, with no destructor required.
  check(unsafe {
    w::FltAllocateExtraCreateParameter(
      filter,
      &ECP_GUID,
      mem::size_of::<Expected>() as _,
      0,
      None,
      scope::POOL_TAG,
      &mut context,
    )
  })?;
  // SAFETY: The owned ECP allocation is writable; insertion transfers it to the IRP on success.
  unsafe { context.cast::<Expected>().write_unaligned(marker) };
  // SAFETY: The IRP pins this ECP list and the new entry isn't yet linked.
  if let Err(status) = check(unsafe { w::FltInsertExtraCreateParameter(filter, list, context) }) {
    // SAFETY: Insertion failed and this allocation is still uniquely owned.
    unsafe { w::FltFreeExtraCreateParameter(filter, context) };
    return Err(status);
  }
  Ok(())
}

/// # Safety
/// Called only before the current IRP_MJ_CREATE reaches the filesystem, at PASSIVE_LEVEL.
unsafe fn redirect(
  data: w::PFLT_CALLBACK_DATA,
  objects: &w::_FLT_RELATED_OBJECTS,
  policy: &Projection,
  file: &PinnedFile,
) -> w::FLT_PREOP_CALLBACK_STATUS {
  let target = file.name();
  let marker = Expected {
    tag: policy.tag().get(),
    id: file.identity(),
  };
  // SAFETY: The marker is installed in this live IRP and the target path is pinned throughout replacement.
  let result = unsafe { mark_redirect(data, objects.Filter, marker) }.and_then(|()| {
    // SAFETY: The target is a full normalized NT path pinned by an immutable descriptor.
    check(unsafe { w::IoReplaceFileObjectName(objects.FileObject, target.Buffer, target.Length) })
  });
  if let Err(status) = result {
    // SAFETY: Nothing from the original request has reached the filesystem.
    return unsafe { complete(data, status, 0) };
  }
  // SAFETY: This is the absolute-name STATUS_REPARSE protocol; the I/O manager
  // restarts name parsing and ignores any related directory from the first create.
  unsafe { complete(data, w::AK_REPARSE, w::AK_REPARSE_INFORMATION as usize) }
}

/// # Safety
/// Filter Manager supplies the live SET_INFORMATION request and its target instance.
unsafe extern "C" fn pre_set_information(
  data: w::PFLT_CALLBACK_DATA,
  objects: w::PCFLT_RELATED_OBJECTS,
  _: *mut w::PVOID,
) -> w::FLT_PREOP_CALLBACK_STATUS {
  // SAFETY: The callback pins its thread and associated requestor process.
  let Some(policy) = (unsafe { caller(data) }) else {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  };
  // SAFETY: These are the matching live I/O parameter block and Filter Manager objects.
  let (set, volume) = unsafe { ((*(*data).Iopb).Parameters.SetFileInformation, (*objects).Volume) };
  if !policy.valid() {
    // SAFETY: This preoperation callback owns the completion status.
    return unsafe { complete(data, w::AK_DENIED, 0) };
  }
  if !scope::covers(volume) {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  }
  let rename_or_link = matches!(
    set.FileInformationClass,
    w::FileRenameInformation
      | w::FileRenameInformationEx
      | w::FileRenameInformationBypassAccessCheck
      | w::FileRenameInformationExBypassAccessCheck
      | w::FileLinkInformation
      | w::FileLinkInformationEx
      | w::FileLinkInformationBypassAccessCheck
      | w::FileLinkInformationExBypassAccessCheck
  );
  if !rename_or_link
    && !matches!(
      set.FileInformationClass,
      w::FileDispositionInformation | w::FileDispositionInformationEx | w::FileShortNameInformation
    )
  {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  }
  // NTFS extended/POSIX renames can replace an open destination. Deny every
  // replace-existing rename/link on a covered volume: a target alias need not have a registered name.
  let replace = match set.FileInformationClass {
    w::FileRenameInformationEx
    | w::FileRenameInformationExBypassAccessCheck
    | w::FileLinkInformationEx
    | w::FileLinkInformationExBypassAccessCheck => {
      if set.Length < mem::size_of::<w::ULONG>() as u32 || set.InfoBuffer.is_null() {
        // SAFETY: Filter Manager supplies the buffer length; do not allow a malformed mutation.
        return unsafe { complete(data, w::AK_DENIED, 0) };
      }
      // Both WDK extended information structures begin with a ULONG Flags
      // union member, lying entirely inside the checked, captured input buffer.
      // SAFETY: The IRP-based set-information callback pins its system buffer.
      let flags = unsafe { set.InfoBuffer.cast::<w::ULONG>().read_unaligned() };
      let replace = if matches!(
        set.FileInformationClass,
        w::FileRenameInformationEx | w::FileRenameInformationExBypassAccessCheck
      ) {
        w::FILE_RENAME_REPLACE_IF_EXISTS
      } else {
        w::FILE_LINK_REPLACE_IF_EXISTS
      };
      flags & replace != 0
    }
    // SAFETY: For the ordinary rename/link classes this member is supplied by Filter Manager.
    _ => rename_or_link && unsafe { set.__bindgen_anon_1.__bindgen_anon_1.ReplaceIfExists } != 0,
  };
  let safe = !replace
    && can_query_files()
    // SAFETY: The live source is already open on this instance at PASSIVE_LEVEL.
    && unsafe { Identity::query((*objects).Instance, (*objects).FileObject) }.is_ok_and(|id| !scope::protects(id))
    // SAFETY: This callback holds the live source object and can query its normalized name here.
    && unsafe { Name::for_operation(data) }.is_ok_and(|name| !policy.affects_namespace(&name));
  if safe {
    w::FLT_PREOP_SUCCESS_NO_CALLBACK
  } else {
    // SAFETY: This namespace mutation has not reached the filesystem.
    unsafe { complete(data, w::AK_DENIED, 0) }
  }
}

/// # Safety
/// Filter Manager supplies a live filesystem/device control request on an attached volume.
unsafe extern "C" fn pre_control(
  data: w::PFLT_CALLBACK_DATA,
  objects: w::PCFLT_RELATED_OBJECTS,
  _: *mut w::PVOID,
) -> w::FLT_PREOP_CALLBACK_STATUS {
  // SAFETY: The callback pins its originating process and the attached volume.
  let Some(policy) = (unsafe { caller(data) }) else {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  };
  // SAFETY: The volume is valid in this callback.
  if policy.valid() && !scope::covers(unsafe { (*objects).Volume }) {
    return w::FLT_PREOP_SUCCESS_NO_CALLBACK;
  }
  // Volume and filesystem control codes can read records or mutate data without
  // opening the named file. These are not authorized by an ordinary projected open.
  // SAFETY: These flags belong to the live callback data.
  if unsafe { (*data).Flags } & w::FLTFL_CALLBACK_DATA_FAST_IO_OPERATION != 0 {
    return w::FLT_PREOP_DISALLOW_FASTIO;
  }
  // SAFETY: This control request has not reached the filesystem.
  unsafe { complete(data, w::AK_DENIED, 0) }
}

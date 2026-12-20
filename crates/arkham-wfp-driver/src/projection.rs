//! Kernel-owned, immutable projection descriptors shared by the whole process lineage.

use core::{
  alloc::Layout,
  ffi::c_void,
  mem,
  num::NonZeroU64,
  ptr, slice,
  sync::atomic::{AtomicUsize, Ordering},
};

use crate::{Result, check, minifilter, policy, scope::POOL_TAG, sys as w};

const FILE_ACCESS: u32 = w::FILE_READ_DATA | w::FILE_READ_ATTRIBUTES;
const NORMALIZED: u32 = w::FLT_FILE_NAME_NORMALIZED | w::FLT_FILE_NAME_QUERY_FILESYSTEM_ONLY;

pub(super) const HEADER_LEN: usize = 16;

pub(super) struct Install<'a> {
  pub(super) tag: NonZeroU64,
  entries: &'a [[u8; 16]],
}

impl<'a> Install<'a> {
  pub(super) fn parse(input: &'a [u8]) -> Result<Self> {
    let Some((header, entries)) = input.split_at_checked(HEADER_LEN) else {
      return Err(w::AK_BAD_LENGTH);
    };
    let &[a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = header else {
      return Err(w::AK_BAD_LENGTH);
    };
    let count = usize::try_from(u32::from_le_bytes([e, f, g, h])).map_err(|_| w::AK_BAD_LENGTH)?;
    let (entries, remainder) = entries.as_chunks::<16>();
    if entries.len() != count || !remainder.is_empty() {
      return Err(w::AK_BAD_LENGTH);
    }
    if u32::from_le_bytes([a, b, c, d]) != policy::VERSION {
      return Err(w::AK_INVALID);
    }
    let tag = NonZeroU64::new(u64::from_le_bytes([i, j, k, l, m, n, o, p])).ok_or(w::AK_INVALID)?;
    Ok(Self { tag, entries })
  }

  /// # Safety
  /// The service process and handle table must be current, at PASSIVE_LEVEL.
  pub(super) unsafe fn prepare(&self) -> Result<Projection> {
    let filter = minifilter::filter()?;
    let mut projection = Projection::allocate(self.tag, self.entries.len())?;
    for &[a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] in self.entries {
      let original = u64::from_le_bytes([a, b, c, d, e, f, g, h]);
      let forged = u64::from_le_bytes([i, j, k, l, m, n, o, p]);
      // SAFETY: Both handles are resolved synchronously in the validated service handle table.
      let original = unsafe { PinnedFile::open(filter, original) }?;
      let forged = if forged == 0 {
        None
      } else {
        // SAFETY: Same validated synchronous service context as the original.
        Some(unsafe { PinnedFile::open(filter, forged) }?)
      };
      let rule = Rule { original, forged };
      if rule.forged.as_ref().is_some_and(|file| file.id == rule.original.id)
        || projection.rules().iter().any(|old| {
          old.original.name.equal(&rule.original.name.full())
            || old.forged.as_ref().is_some_and(|file| file.id == rule.original.id)
            || rule.forged.as_ref().is_some_and(|file| file.id == old.original.id)
        })
      {
        return Err(w::AK_DUPLICATE);
      }
      // SAFETY: The allocation has one slot per parsed entry and this loop initializes each once.
      unsafe { projection.push(rule) };
    }
    // SAFETY: No reference to the initialized rule allocation has been published yet.
    unsafe { projection.index_coverage() };
    projection.check_coverage()?;
    Ok(projection)
  }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Identity {
  volume_serial: u64,
  file: [u8; 16],
}

impl Identity {
  /// # Safety
  /// `instance` and `file` must be live on the same volume; the file must already
  /// be open, at PASSIVE_LEVEL with special kernel APCs enabled.
  pub(super) unsafe fn query(instance: w::PFLT_INSTANCE, file: w::PFILE_OBJECT) -> Result<Self> {
    // SAFETY: Caller supplies the live, open file and matching instance.
    let value: w::FILE_ID_INFORMATION = unsafe { query(instance, file, w::FileIdInformation) }?;
    let id = Self {
      volume_serial: value.VolumeSerialNumber,
      file: value.FileId.Identifier,
    };
    if id.file == [0; 16] {
      return Err(w::AK_DENIED);
    }
    Ok(id)
  }

  pub(super) fn hash(self) -> usize {
    let file = u128::from_le_bytes(self.file);
    (self.volume_serial ^ file as u64 ^ (file >> 64) as u64) as usize
  }
}

/// # Safety
/// The information class must initialize a `T`; `file` must be open on `instance`
/// at PASSIVE_LEVEL with special kernel APCs enabled.
unsafe fn query<T>(instance: w::PFLT_INSTANCE, file: w::PFILE_OBJECT, class: w::FILE_INFORMATION_CLASS) -> Result<T> {
  let mut buffer = mem::MaybeUninit::<T>::zeroed();
  let mut returned = 0;
  let length = mem::size_of::<T>() as u32;
  // SAFETY: WDK information classes used here describe exactly this writable buffer.
  check(unsafe { w::FltQueryInformationFile(instance, file, buffer.as_mut_ptr().cast(), length, class, &mut returned) })?;
  if returned != length {
    return Err(w::AK_BAD_LENGTH);
  }
  // SAFETY: The successful query initialized the entire output.
  Ok(unsafe { buffer.assume_init() })
}

struct FileObject(w::PFILE_OBJECT);

impl FileObject {
  /// # Safety
  /// Caller must be in the originating service process at PASSIVE_LEVEL for `mode=UserMode`.
  unsafe fn reference(handle: w::HANDLE, mode: w::KPROCESSOR_MODE) -> Result<Self> {
    let mut file = ptr::null_mut();
    // SAFETY: Lookup checks the handle type, access rights, and the caller's handle table.
    check(unsafe { w::ObReferenceObjectByHandle(handle, FILE_ACCESS, *w::IoFileObjectType, mode as _, &mut file, ptr::null_mut()) })?;
    Ok(Self(file.cast()))
  }
}

impl Drop for FileObject {
  fn drop(&mut self) {
    // SAFETY: This guard owns the object reference.
    unsafe { w::ObDereferenceObjectDeferDelete(self.0.cast()) };
  }
}

struct FileHandle(w::HANDLE);

impl FileHandle {
  fn pin(mut name: w::UNICODE_STRING) -> Result<Self> {
    let mut attributes = w::OBJECT_ATTRIBUTES {
      Length: mem::size_of::<w::OBJECT_ATTRIBUTES>() as _,
      RootDirectory: ptr::null_mut(),
      ObjectName: &raw mut name,
      Attributes: w::OBJ_KERNEL_HANDLE | w::AK_CASE_INSENSITIVE as u32 | w::AK_DONT_REPARSE as u32,
      SecurityDescriptor: ptr::null_mut(),
      SecurityQualityOfService: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    // SAFETY: Kernel outputs and the pinned, counted NT path are valid across this synchronous call.
    let mut status = unsafe { mem::zeroed::<w::IO_STATUS_BLOCK>() };
    // A file-object reference alone does not prevent IRP_MJ_CLEANUP or preserve share access.
    // A kernel-only handle with FILE_SHARE_READ preserves the original file and the forged bytes.
    // SAFETY: Called at PASSIVE_LEVEL with special kernel APCs enabled from service dispatch.
    check(unsafe {
      w::ZwCreateFile(
        &mut handle,
        FILE_ACCESS | w::SYNCHRONIZE,
        &mut attributes,
        &mut status,
        ptr::null_mut(),
        0,
        w::FILE_SHARE_READ,
        w::FILE_OPEN,
        w::FILE_NON_DIRECTORY_FILE | w::FILE_SYNCHRONOUS_IO_NONALERT | w::FILE_OPEN_REPARSE_POINT,
        ptr::null_mut(),
        0,
      )
    })?;
    Ok(Self(handle))
  }
}

impl Drop for FileHandle {
  fn drop(&mut self) {
    // SAFETY: This is a kernel-only handle, closed at PASSIVE_LEVEL (worker or service dispatch).
    let _ = unsafe { w::ZwClose(self.0) };
  }
}

struct Volume(w::PFLT_VOLUME);

impl Volume {
  fn for_file(filter: w::PFLT_FILTER, file: &FileObject) -> Result<Self> {
    let mut volume = ptr::null_mut();
    // SAFETY: The filter is resident and the typed file-object reference pins the open object.
    check(unsafe { w::FltGetVolumeFromFileObject(filter, file.0, &mut volume) })?;
    let volume = Self(volume);
    // SAFETY: This owns a Filter Manager reference and executes at PASSIVE_LEVEL.
    if !unsafe { minifilter::local_ntfs(volume.0) } {
      return Err(w::AK_DENIED);
    }
    Ok(volume)
  }

  fn instance(&self, filter: w::PFLT_FILTER) -> Result<Instance> {
    let mut instance = ptr::null_mut();
    // SAFETY: The filter is resident, this owns a volume reference, and the call is at <= APC_LEVEL.
    check(unsafe { w::FltGetVolumeInstanceFromName(filter, self.0, ptr::null(), &mut instance) })?;
    Ok(Instance(instance))
  }
}

impl Drop for Volume {
  fn drop(&mut self) {
    // SAFETY: Filter Manager transferred one reference to this wrapper.
    unsafe { w::FltObjectDereference(self.0.cast()) };
  }
}

struct Instance(w::PFLT_INSTANCE);
impl Drop for Instance {
  fn drop(&mut self) {
    // SAFETY: Filter Manager transferred one reference to this wrapper.
    unsafe { w::FltObjectDereference(self.0.cast()) };
  }
}

pub(super) struct Name(w::PFLT_FILE_NAME_INFORMATION);

impl Name {
  /// # Safety
  /// `data` must be a live Filter Manager callback at <= APC_LEVEL.
  pub(super) unsafe fn for_operation(data: w::PFLT_CALLBACK_DATA) -> Result<Self> {
    let mut info = ptr::null_mut();
    // SAFETY: Callback data remains valid and Filter Manager checks that a filesystem query is safe.
    check(unsafe { w::FltGetFileNameInformation(data, NORMALIZED, &mut info) })?;
    Self::parse(info)
  }

  fn for_file(file: &FileObject, instance: &Instance) -> Result<Self> {
    let mut info = ptr::null_mut();
    // SAFETY: Service dispatch is at PASSIVE_LEVEL outside I/O callbacks, with a referenced open
    // FILE_OBJECT and its matching attached instance, so querying the filesystem cannot recurse.
    check(unsafe { w::FltGetFileNameInformationUnsafe(file.0, instance.0, NORMALIZED, &mut info) })?;
    Self::parse(info)
  }

  fn parse(info: w::PFLT_FILE_NAME_INFORMATION) -> Result<Self> {
    let name = Self(info);
    // SAFETY: This guard owns a reference returned by the successful name query.
    check(unsafe { w::FltParseFileNameInformation(info) })?;
    // Pinning and redirection use this counted Windows byte length without narrowing it.
    let full = name.full();
    let stream = name.stream();
    if full.Buffer.is_null()
      || full.Length == 0
      || full.Length > full.MaximumLength
      || !full.Length.is_multiple_of(2)
      || !stream.is_multiple_of(2)
      || stream >= full.Length
    {
      return Err(w::AK_DENIED);
    }
    Ok(name)
  }

  fn full(&self) -> w::UNICODE_STRING {
    // SAFETY: The name reference pins the descriptor and its UTF-16 buffer.
    unsafe { (*self.0).Name }
  }

  pub(super) fn stream(&self) -> u16 {
    // SAFETY: The parser initialized this component before publishing the name.
    unsafe { (*self.0).Stream.Length }
  }

  fn base(&self) -> w::UNICODE_STRING {
    let mut base = self.full();
    base.Length = base.Length.saturating_sub(self.stream());
    base
  }

  /// # Safety
  /// `data` is the completing create from which this normalized name was queried.
  pub(super) unsafe fn tunneled(&self, data: w::PFLT_CALLBACK_DATA) -> Result<Option<Self>> {
    let mut info = ptr::null_mut();
    // SAFETY: The successful create and the retained pre-create name are supplied together.
    check(unsafe { w::FltGetTunneledName(data, self.0, &mut info) })?;
    if info.is_null() { Ok(None) } else { Self::parse(info).map(Some) }
  }

  pub(super) fn into_context(self) -> *mut c_void {
    let raw = self.0;
    mem::forget(self);
    raw.cast()
  }

  /// # Safety
  /// The caller owns an unconsumed completion context created by `into_context`.
  pub(super) unsafe fn from_context(raw: *mut c_void) -> Self {
    Self(raw.cast())
  }

  fn equal(&self, other: &w::UNICODE_STRING) -> bool {
    // SAFETY: Both counted strings are valid for the duration of this case-insensitive comparison.
    unsafe { w::RtlEqualUnicodeString(&self.full(), other, 1) != 0 }
  }

  fn at_or_below(&self, directory: &Self) -> bool {
    let parent = directory.base();
    let mut child = self.full();
    if child.Length < parent.Length {
      return false;
    }
    if child.Length > parent.Length {
      // SAFETY: `parent.Length` is even and is strictly inside the valid child UTF-16 buffer.
      if unsafe { child.Buffer.add(usize::from(parent.Length / 2)).read() } != u16::from(b'\\') {
        return false;
      }
      child.Length = parent.Length;
    }
    // SAFETY: The shortened counted string is still within the child name buffer.
    unsafe { w::RtlEqualUnicodeString(&child, &parent, 1) != 0 }
  }
}

impl Drop for Name {
  fn drop(&mut self) {
    // SAFETY: We own this Filter Manager name reference at <= APC_LEVEL.
    unsafe { w::FltReleaseFileNameInformation(self.0) };
  }
}

pub(super) struct PinnedFile {
  volume: Volume,
  coverage: minifilter::Coverage,
  name: Name,
  id: Identity,
  object: FileObject,
  _handle: FileHandle,
}

impl PinnedFile {
  /// # Safety
  /// Caller is the current service process at PASSIVE_LEVEL with special APCs enabled.
  unsafe fn open(filter: w::PFLT_FILTER, raw: u64) -> Result<Self> {
    if raw == 0 || raw > i64::MAX as u64 {
      return Err(w::AK_INVALID);
    }
    // SAFETY: The service address space is current and the handle is resolved as UserMode.
    let supplied = unsafe { FileObject::reference(ptr::with_exposed_provenance_mut(raw as usize), w::AK_USER_MODE as _) }?;
    let volume = Volume::for_file(filter, &supplied)?;
    let instance = volume.instance(filter)?;
    // SAFETY: This rundown reference protects the instance during context lookup.
    let coverage = unsafe { minifilter::Coverage::get(instance.0) }?;
    let name = Name::for_file(&supplied, &instance)?;
    if name.stream() != 0 {
      return Err(w::AK_INVALID);
    }
    // SAFETY: The supplied file is open on this attached instance for the identity query.
    let id = unsafe { Identity::query(instance.0, supplied.0) }?;
    let handle = FileHandle::pin(name.full())?;
    // SAFETY: This handle was created in the kernel handle table and has the requested access.
    let pinned = unsafe { FileObject::reference(handle.0, w::AK_KERNEL_MODE as _) }?;
    let pinned_volume = Volume::for_file(filter, &pinned)?;
    if pinned_volume.0 != volume.0 {
      return Err(w::AK_DENIED);
    }
    // SAFETY: This open is pinned on the same attached instance, at PASSIVE_LEVEL.
    let opened = unsafe { Identity::query(instance.0, pinned.0) }?;
    // SAFETY: The WDK class initializes this structure on the same live open.
    let attributes: w::FILE_ATTRIBUTE_TAG_INFORMATION = unsafe { query(instance.0, pinned.0, w::FileAttributeTagInformation) }?;
    if opened != id || attributes.FileAttributes & w::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return Err(w::AK_DENIED);
    }
    Ok(Self {
      volume,
      coverage,
      name,
      id,
      object: pinned,
      _handle: handle,
    })
  }

  pub(super) fn name(&self) -> w::UNICODE_STRING {
    self.name.full()
  }

  pub(super) fn identity(&self) -> Identity {
    self.id
  }

  pub(super) fn on_instance(&self, instance: w::PFLT_INSTANCE) -> bool {
    self.coverage.matches(instance)
  }

  fn check_sections(&self) -> Result<()> {
    // SAFETY: The kernel handle keeps the NTFS stream open, and its object is referenced.
    let sections = unsafe { (*self.object.0).SectionObjectPointer };
    // SAFETY: A nonnull pointer belongs to that live stream. This is a query, not a truncation.
    if sections.is_null() || unsafe { w::MmCanFileBeTruncated(sections, ptr::null_mut()) } == 0 {
      return Err(w::AK_BUSY);
    }
    Ok(())
  }
}

struct Rule {
  original: PinnedFile,
  forged: Option<PinnedFile>,
}

struct Installed {
  refs: AtomicUsize,
  work: w::WORK_QUEUE_ITEM,
  tag: NonZeroU64,
  rules: *mut Rule,
  len: usize,
  coverage: *mut *const PinnedFile,
  covered: usize,
}

/// A counted reference to the successfully prepared policy; mutations precede publication.
pub(super) struct Projection(*mut Installed);

impl Projection {
  fn allocate(tag: NonZeroU64, count: usize) -> Result<Self> {
    const { assert!(mem::align_of::<Installed>() <= 16 && mem::align_of::<Rule>() <= 16) };
    let rules = Layout::array::<Rule>(count).map_err(|_| w::AK_BAD_LENGTH)?;
    let files = count.checked_mul(2).ok_or(w::AK_BAD_LENGTH)?;
    let coverage = Layout::array::<*const PinnedFile>(files).map_err(|_| w::AK_BAD_LENGTH)?;
    let (allocation, rules_offset) = Layout::new::<Installed>().extend(rules).map_err(|_| w::AK_BAD_LENGTH)?;
    let (allocation, coverage_offset) = allocation.extend(coverage).map_err(|_| w::AK_BAD_LENGTH)?;
    // SAFETY: The header makes the allocation nonempty; the checked layout fits SIZE_T
    // and the x64 pool alignment. Preparation runs at PASSIVE_LEVEL.
    let allocation_ptr = unsafe { w::ExAllocatePool2(w::AK_NONPAGED as _, allocation.size() as _, POOL_TAG) };
    if allocation_ptr.is_null() {
      return Err(w::AK_NO_MEMORY);
    }
    let raw = allocation_ptr.cast::<Installed>();
    // SAFETY: `Layout::extend` aligned the trailing entries after the initialized header.
    unsafe {
      raw.write(Installed {
        refs: AtomicUsize::new(1),
        work: w::WORK_QUEUE_ITEM {
          List: w::LIST_ENTRY {
            Flink: ptr::null_mut(),
            Blink: ptr::null_mut(),
          },
          WorkerRoutine: Some(free_policy),
          Parameter: allocation_ptr,
        },
        tag,
        rules: allocation_ptr.cast::<u8>().add(rules_offset).cast(),
        len: 0,
        coverage: allocation_ptr.cast::<u8>().add(coverage_offset).cast(),
        covered: 0,
      });
    }
    Ok(Self(raw))
  }

  /// # Safety
  /// Preparation must still own the allocation exclusively, with a vacant trailing rule slot.
  unsafe fn push(&mut self, rule: Rule) {
    // SAFETY: Exactly `len` rules are initialized, so the next slot is vacant and in bounds.
    unsafe {
      let policy = &mut *self.0;
      policy.rules.add(policy.len).write(rule);
      policy.len = policy.len.saturating_add(1);
    }
  }

  /// # Safety
  /// Rules must be fully initialized and exclusively owned, with no published coverage pointers.
  unsafe fn index_coverage(&mut self) {
    // SAFETY: Both arrays are owned by this unpublished policy; the coverage table has
    // room for one entry per file, and only entries before `covered` are initialized.
    unsafe {
      let policy = &mut *self.0;
      slice::from_raw_parts_mut(policy.rules, policy.len).sort_unstable_by_key(|rule| rule.original.id);
      for rule in slice::from_raw_parts(policy.rules, policy.len) {
        for file in core::iter::once(&rule.original).chain(rule.forged.iter()) {
          let covered = slice::from_raw_parts(policy.coverage, policy.covered);
          if !covered.iter().any(|&other| (*other).coverage.same(&file.coverage)) {
            policy.coverage.add(policy.covered).write(ptr::from_ref(file));
            policy.covered = policy.covered.saturating_add(1);
          }
        }
      }
    }
  }

  fn rules(&self) -> &[Rule] {
    // SAFETY: This reference pins the allocation; exactly `len` consecutive entries are initialized.
    unsafe { slice::from_raw_parts((*self.0).rules, (*self.0).len) }
  }

  pub(super) fn share(&self) -> Self {
    // SAFETY: The current reference keeps the resident header live through the increment.
    unsafe { (*self.0).refs.fetch_add(1, Ordering::Relaxed) };
    Self(self.0)
  }

  pub(super) fn tag(&self) -> NonZeroU64 {
    // SAFETY: This reference pins the immutable header.
    unsafe { (*self.0).tag }
  }

  pub(super) fn same(&self, other: &Self) -> bool {
    self.0 == other.0
  }

  fn coverage(&self) -> impl Iterator<Item = &PinnedFile> {
    // SAFETY: The policy pins its initialized coverage table.
    unsafe { slice::from_raw_parts((*self.0).coverage, (*self.0).covered) }
      .iter()
      .map(|&file| {
        // SAFETY: Every table pointer targets a rule pinned by the same policy.
        unsafe { &*file }
      })
  }

  pub(super) fn valid(&self) -> bool {
    self.coverage().all(|file| file.coverage.valid())
  }

  pub(super) fn check_coverage(&self) -> Result<()> {
    if self.valid() { Ok(()) } else { Err(w::AK_NOT_READY) }
  }

  pub(super) fn check_sections(&self) -> Result<()> {
    // The suspended root can already have an executable image. In addition
    // to the live sandbox open history, refuse originals with existing
    // section handles or mappings; a minifilter cannot revoke those views.
    self.rules().iter().try_for_each(|rule| rule.original.check_sections())
  }

  pub(super) fn covers(&self, volume: w::PFLT_VOLUME) -> bool {
    // Keep denying controls already in flight on a covered volume at teardown.
    self.coverage().any(|file| file.volume.0 == volume)
  }

  pub(super) fn destination(&self, name: &Name) -> Option<Destination<'_>> {
    let base = name.base();
    let rule = self.rules().iter().find(|rule| rule.original.name.equal(&base))?;
    Some(match &rule.forged {
      Some(file) => Destination::Project(file),
      None => Destination::Deny,
    })
  }

  pub(super) fn forged_name(&self, name: &Name) -> Option<&PinnedFile> {
    let base = name.base();
    self
      .rules()
      .iter()
      .filter_map(|rule| rule.forged.as_ref())
      .find(|file| file.name.equal(&base))
  }

  pub(super) fn originals(&self) -> impl Iterator<Item = Identity> {
    self.rules().iter().map(|rule| rule.original.id)
  }

  pub(super) fn decoys(&self) -> impl Iterator<Item = Identity> {
    self.rules().iter().filter_map(|rule| rule.forged.as_ref().map(|file| file.id))
  }

  pub(super) fn protects(&self, id: Identity) -> bool {
    self.rules().binary_search_by_key(&id, |rule| rule.original.id).is_ok()
  }

  pub(super) fn affects_namespace(&self, name: &Name) -> bool {
    self
      .rules()
      .iter()
      .any(|rule| rule.original.name.at_or_below(name) || rule.forged.as_ref().is_some_and(|file| file.name.at_or_below(name)))
  }
}

pub(super) enum Destination<'a> {
  Project(&'a PinnedFile),
  Deny,
}

impl Drop for Projection {
  fn drop(&mut self) {
    // SAFETY: This reference pins the header. The unique last drop transfers it to the worker.
    unsafe {
      if (*self.0).refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        w::ExQueueWorkItem(&raw mut (*self.0).work, w::DelayedWorkQueue);
      }
    }
  }
}

/// # Safety
/// The work queue supplies the uniquely owned allocation after the last reference is dropped.
unsafe extern "C" fn free_policy(raw: *mut c_void) {
  // SAFETY: The worker runs at PASSIVE_LEVEL and only the initialized entries own file pins.
  unsafe {
    let policy = &mut *raw.cast::<Installed>();
    ptr::drop_in_place(ptr::slice_from_raw_parts_mut(policy.rules, policy.len));
    w::ExFreePoolWithTag(raw, POOL_TAG);
  }
}

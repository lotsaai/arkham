//! Process membership, controller ownership and exit synchronization.

use core::{cell::UnsafeCell, ffi::c_void, mem, num::NonZeroU64, ptr};

use crate::{
  Result, check,
  minifilter::Coverage,
  policy::{Endpoint, Ports, Registration},
  projection::{Identity, Install, Projection},
  sys as w,
};

pub(super) const POOL_TAG: u32 = u32::from_le_bytes(*b"AkWp");
const BUCKETS: usize = 64;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

struct Process(w::PEPROCESS);

impl Process {
  /// # Safety
  /// The process object must be live or already referenced by the caller.
  unsafe fn reference(process: w::PEPROCESS) -> Self {
    // SAFETY: The caller pins the object for this reference operation.
    unsafe { w::ObfReferenceObject(process.cast()) };
    Self(process)
  }

  /// # Safety
  /// Caller must run synchronously in the requesting process at PASSIVE_LEVEL.
  unsafe fn from_user_handle(handle: u64) -> Result<Self> {
    let mut process = ptr::null_mut();
    // SAFETY: User-mode, type checked lookup into the calling process's handle table.
    check(unsafe {
      w::ObReferenceObjectByHandle(
        ptr::with_exposed_provenance_mut(handle as usize),
        PROCESS_QUERY_LIMITED_INFORMATION,
        *w::PsProcessType,
        w::AK_USER_MODE as _,
        &mut process,
        ptr::null_mut(),
      )
    })?;
    Ok(Self(process.cast()))
  }

  fn id(&self) -> w::HANDLE {
    // SAFETY: This reference pins the process object.
    unsafe { w::PsGetProcessId(self.0) }
  }

  fn check_alive(&self) -> Result<()> {
    let mut handle = ptr::null_mut();
    // SAFETY: This is a pinned process, at PASSIVE_LEVEL; the handle stays kernel-only.
    check(unsafe {
      w::ObOpenObjectByPointer(
        self.0.cast(),
        w::OBJ_KERNEL_HANDLE,
        ptr::null_mut(),
        w::SYNCHRONIZE,
        *w::PsProcessType,
        w::AK_KERNEL_MODE as _,
        &mut handle,
      )
    })?;
    // A process can exit with STATUS_PENDING; check its dispatcher signal as well.
    // SAFETY: The synchronization handle is owned here; zero timeout never blocks.
    let (wait, exit) = unsafe {
      let mut zero = mem::zeroed::<w::LARGE_INTEGER>();
      let wait = w::ZwWaitForSingleObject(handle, 0, &mut zero);
      let _ = w::ZwClose(handle);
      (wait, w::PsGetProcessExitStatus(self.0))
    };
    if wait == w::AK_TIMEOUT && exit == w::AK_PENDING {
      Ok(())
    } else {
      Err(w::AK_TERMINATING)
    }
  }
}

impl Drop for Process {
  fn drop(&mut self) {
    // SAFETY: This owns one object reference; deferred delete is valid up to DISPATCH_LEVEL.
    unsafe { w::ObDereferenceObjectDeferDelete(self.0.cast()) };
  }
}

struct Exposure {
  next: *mut Exposure,
  id: Identity,
}

// One node per live lineage, independent of the current controller. An open
// remains evidence until the lineage exits: closing a file handle says nothing
// about outstanding mappings, sections or duplicate handles in its descendants.
struct Active {
  next: *mut Active,
  members: usize,
  generation: u64,
  projection: Projection,
  exposures: [*mut Exposure; BUCKETS],
}

impl Active {
  fn exposure_slot(id: Identity) -> usize {
    id.hash() % BUCKETS
  }

  fn exposed(&self, id: Identity) -> bool {
    let mut cursor = self.exposures[Self::exposure_slot(id)];
    // SAFETY: The table lock pins all linked exposure records.
    while let Some(entry) = unsafe { cursor.as_ref() } {
      if entry.id == id {
        return true;
      }
      cursor = entry.next;
    }
    false
  }

  fn record(&mut self, reserve: Reserved<Exposure>, id: Identity) {
    let head = &mut self.exposures[Self::exposure_slot(id)];
    *head = reserve.commit(Exposure { next: *head, id });
  }
}

impl Drop for Active {
  fn drop(&mut self) {
    for head in self.exposures {
      let mut cursor = head;
      // SAFETY: Once the last member has left, this detached lineage owns all its exposure lists.
      while let Some(entry) = unsafe { cursor.as_ref() } {
        let next = entry.next;
        // SAFETY: The allocation is no longer accessible through the table.
        unsafe { destroy(cursor) };
        cursor = next;
      }
    }
  }
}

struct Entry {
  next: *mut Entry,
  process: Process,
  pid: w::HANDLE,
  active: *mut Active,
}

impl Entry {
  fn lineage(&self) -> &Active {
    // SAFETY: Each linked process holds a membership, and the table lock is held.
    unsafe { &*self.active }
  }
}

struct Reserved<T>(*mut T);

impl<T> Reserved<T> {
  fn allocate() -> Result<Self> {
    const {
      assert!(mem::size_of::<T>() != 0 && mem::align_of::<T>() <= 16);
    }
    // SAFETY: WDK pool allocations are at least 16-byte aligned on x64.
    let raw = unsafe { w::ExAllocatePool2(w::AK_NONPAGED as _, mem::size_of::<T>() as _, POOL_TAG) };
    if raw.is_null() {
      Err(w::AK_NO_MEMORY)
    } else {
      Ok(Self(raw.cast()))
    }
  }

  fn commit(self, entry: T) -> *mut T {
    let raw = self.0;
    mem::forget(self);
    // SAFETY: The reservation provides aligned uninitialized memory for exactly one entry.
    unsafe { raw.write(entry) };
    raw
  }
}

impl<T> Drop for Reserved<T> {
  fn drop(&mut self) {
    // SAFETY: The uncommitted reservation is uniquely owned here.
    unsafe { w::ExFreePoolWithTag(self.0.cast(), POOL_TAG) };
  }
}

/// # Safety
/// `entry` must be a detached initialized allocation from `Reserved<T>`.
unsafe fn destroy<T>(entry: *mut T) {
  // SAFETY: Drop any contents before freeing the exclusively owned allocation.
  unsafe {
    ptr::drop_in_place(entry);
    w::ExFreePoolWithTag(entry.cast(), POOL_TAG);
  }
}

struct Owner {
  file: w::PFILE_OBJECT,
  process: Process,
  ports: Ports,
  // The trusted controller serializes each stage/register/discard transaction.
  // Published projections belong to memberships, not to this pending transaction.
  staged: Option<Projection>,
}

impl Owner {
  fn take_staged(&mut self, tag: NonZeroU64) -> Option<Projection> {
    self.staged.take_if(|policy| policy.tag() == tag)
  }
}

#[derive(Clone, Copy)]
pub(super) struct AuthorizedRoute {
  pub(super) pid: u64,
  pub(super) tag: NonZeroU64,
  pub(super) destination: Endpoint,
}

struct RouteEntry {
  next: *mut RouteEntry,
  id: u64,
  route: AuthorizedRoute,
}

struct Pending {
  root: w::PEPROCESS,
  projection: Projection,
  exited: bool,
}

struct State {
  owner: Option<Owner>,
  generation: u64,
  pending: Option<Pending>,
  active: *mut Active,
  buckets: [*mut Entry; BUCKETS],
  routes: [*mut RouteEntry; BUCKETS],
}

impl State {
  const fn new() -> Self {
    Self {
      owner: None,
      generation: 0,
      pending: None,
      active: ptr::null_mut(),
      buckets: [ptr::null_mut(); BUCKETS],
      routes: [ptr::null_mut(); BUCKETS],
    }
  }

  fn bucket(pid: w::HANDLE) -> usize {
    (pid.addr() >> 2) % BUCKETS
  }

  fn get(&self, pid: w::HANDLE) -> Option<&Entry> {
    let mut cursor = *self.buckets.get(Self::bucket(pid))?;
    // SAFETY: Every linked entry is initialized and the caller holds the table lock.
    while let Some(entry) = unsafe { cursor.as_ref() } {
      if entry.pid == pid {
        return Some(entry);
      }
      cursor = entry.next;
    }
    None
  }

  fn projects(&self) -> impl Iterator<Item = &Active> {
    // SAFETY: Linked projects stay live and immutable for this borrow under the table lock.
    core::iter::successors(unsafe { self.active.as_ref() }, |active| {
      // SAFETY: The next link is pinned by the same table lock.
      unsafe { active.next.as_ref() }
    })
  }

  fn has_tag(&self, tag: NonZeroU64) -> bool {
    self.projects().any(|active| active.projection.tag() == tag)
  }

  fn protects(&self, id: Identity) -> bool {
    self.pending.as_ref().is_some_and(|pending| pending.projection.protects(id))
      || self.projects().any(|active| active.projection.protects(id))
  }

  fn covers(&self, volume: w::PFLT_VOLUME) -> bool {
    self.pending.as_ref().is_some_and(|pending| pending.projection.covers(volume))
      || self.projects().any(|active| active.projection.covers(volume))
  }

  fn active_for(&self, policy: &Projection) -> Option<*mut Active> {
    let mut cursor = self.active;
    // SAFETY: The table lock pins every node and its successor link.
    while let Some(active) = unsafe { cursor.as_ref() } {
      if active.projection.same(policy) {
        return Some(cursor);
      }
      cursor = active.next;
    }
    None
  }

  fn admit_policy(&self, policy: &Projection) -> Result<()> {
    for id in policy.originals() {
      if self.projects().any(|active| active.exposed(id)) {
        return Err(w::AK_BUSY);
      }
      if self.projects().any(|active| active.projection.decoys().any(|decoy| decoy == id)) {
        return Err(w::AK_DUPLICATE);
      }
    }
    if policy.decoys().any(|decoy| self.protects(decoy)) {
      return Err(w::AK_DUPLICATE);
    }
    Ok(())
  }

  fn open_lineage(&mut self, policy: &Projection, id: Identity) -> Result<&mut Active> {
    if self.protects(id) {
      return Err(w::AK_DENIED);
    }
    let raw = self.active_for(policy).ok_or(w::AK_DENIED)?;
    // SAFETY: The table lock grants exclusive access to the linked lineage.
    let active = unsafe { &mut *raw };
    if !active.projection.valid() {
      return Err(w::AK_DENIED);
    }
    Ok(active)
  }

  fn insert(&mut self, pool: Reserved<Entry>, process: Process, pid: w::HANDLE, active: *mut Active) {
    let head = &mut self.buckets[Self::bucket(pid)];
    *head = pool.commit(Entry {
      next: *head,
      process,
      pid,
      active,
    });
  }

  fn publish(&mut self, pool: Reserved<Active>, projection: Projection) -> *mut Active {
    let active = pool.commit(Active {
      next: self.active,
      members: 1,
      generation: self.generation,
      projection,
      exposures: [ptr::null_mut(); BUCKETS],
    });
    self.active = active;
    active
  }

  fn leave(&mut self, raw: *mut Active) -> Option<*mut Active> {
    let mut link = &mut self.active;
    // SAFETY: The table lock protects these live project links and membership counts.
    while let Some(active) = unsafe { (*link).as_mut() } {
      if *link == raw {
        active.members = active.members.saturating_sub(1);
        return (active.members == 0).then(|| mem::replace(link, active.next));
      }
      link = &mut active.next;
    }
    None
  }

  fn remove(&mut self, process: w::PEPROCESS, pid: w::HANDLE) -> Option<*mut Entry> {
    let mut link = self.buckets.get_mut(Self::bucket(pid))?;
    // SAFETY: The table lock serializes linked-list mutation; no entry is freed until detached.
    while let Some(entry) = unsafe { (*link).as_mut() } {
      if entry.pid == pid && entry.process.0 == process {
        return Some(mem::replace(link, entry.next));
      }
      link = &mut entry.next;
    }
    None
  }

  fn route_link(&mut self, id: u64) -> &mut *mut RouteEntry {
    let mut link = &mut self.routes[(id as usize) % BUCKETS];
    // SAFETY: The table lock protects links and every linked allocation is initialized.
    while let Some(entry) = unsafe { (*link).as_mut() } {
      if entry.id == id {
        break;
      }
      link = &mut entry.next;
    }
    link
  }
}

struct Table {
  spin: UnsafeCell<w::KSPIN_LOCK>,
  registration: UnsafeCell<w::ULONG_PTR>,
  state: UnsafeCell<State>,
}

// SAFETY: The spin lock serializes all access to State. The push lock serializes
// registration across passive-level liveness checks, never held by callbacks.
unsafe impl Sync for Table {}

static TABLE: Table = Table {
  spin: UnsafeCell::new(0),
  registration: UnsafeCell::new(0),
  state: UnsafeCell::new(State::new()),
};

/// # Safety
/// Call once before publishing any callback or control device that uses the table.
pub(super) unsafe fn initialize() {
  // SAFETY: DriverEntry is the sole initializer of the resident table.
  unsafe { w::KeInitializeSpinLock(TABLE.spin.get()) };
}

struct SpinGuard(w::KIRQL);
impl Drop for SpinGuard {
  fn drop(&mut self) {
    // SAFETY: This guard owns the acquired lock and saved IRQL on this thread.
    unsafe { w::KeReleaseSpinLock(TABLE.spin.get(), self.0) };
  }
}

fn locked<T>(f: impl FnOnce(&mut State) -> T) -> T {
  // SAFETY: DriverEntry initialized the resident lock before publishing any caller; callers run at <= DISPATCH_LEVEL.
  let _guard = SpinGuard(unsafe { w::KeAcquireSpinLockRaiseToDpc(TABLE.spin.get()) });
  // SAFETY: The guard exclusively owns access to the state for this closure.
  f(unsafe { &mut *TABLE.state.get() })
}

pub(super) fn authorized_route(id: u64) -> Option<AuthorizedRoute> {
  locked(|state| {
    let link = state.route_link(id);
    // SAFETY: A nonnull matching link points to an initialized route under the table lock.
    unsafe { (*link).as_ref() }.map(|entry| entry.route)
  })
}

pub(super) fn authorize_route(id: u64, route: AuthorizedRoute) -> Result<()> {
  let existing = locked(|state| {
    let link = state.route_link(id);
    // SAFETY: A nonnull matching link points to a route protected by the table lock.
    if let Some(entry) = unsafe { (*link).as_mut() } {
      entry.route = route;
      true
    } else {
      false
    }
  });
  if existing {
    return Ok(());
  }

  let reserve = Reserved::allocate()?;
  locked(|state| {
    let link = state.route_link(id);
    // SAFETY: Linked entries are valid and exclusively mutable under the table lock.
    if let Some(entry) = unsafe { (*link).as_mut() } {
      entry.route = route;
    } else {
      *link = reserve.commit(RouteEntry {
        next: ptr::null_mut(),
        id,
        route,
      });
    }
  });
  Ok(())
}

pub(super) fn close_endpoint(id: u64) {
  let entry = locked(|state| {
    let link = state.route_link(id);
    // SAFETY: A nonnull link points to an initialized route under the table lock.
    let entry = unsafe { (*link).as_ref() }?;
    Some(mem::replace(link, entry.next))
  });
  if let Some(entry) = entry {
    // SAFETY: Removal transferred exclusive ownership of the initialized endpoint entry.
    unsafe { destroy(entry) };
  }
}

struct RegistrationGuard;
impl RegistrationGuard {
  /// # Safety
  /// Caller must run at PASSIVE_LEVEL, outside the table spin lock.
  unsafe fn acquire() -> Self {
    // SAFETY: Disable normal kernel APCs for the lifetime of the WDK push lock.
    unsafe {
      w::KeEnterCriticalRegion();
      w::ExAcquirePushLockExclusiveEx(TABLE.registration.get(), 0);
    }
    Self
  }
}
impl Drop for RegistrationGuard {
  fn drop(&mut self) {
    // SAFETY: These resources were acquired on this thread.
    unsafe {
      w::ExReleasePushLockExclusiveEx(TABLE.registration.get(), 0);
      w::KeLeaveCriticalRegion();
    }
  }
}

pub(super) enum Scope {
  Untracked,
  Offline,
  Online(Target),
}

pub(super) struct Target {
  controller: Process,
  pub(super) ports: Ports,
  pub(super) tag: NonZeroU64,
}

impl Target {
  pub(super) fn pid(&self) -> u32 {
    self.controller.id().addr() as u32
  }
}

pub(super) fn target(pid: u64) -> Scope {
  locked(|state| {
    let Some(entry) = state.get(ptr::without_provenance_mut(pid as usize)) else {
      return Scope::Untracked;
    };
    let Some(owner) = &state.owner else {
      return Scope::Offline;
    };
    let active = entry.lineage();
    if active.generation != state.generation || !crate::filter::ready() || !active.projection.valid() {
      return Scope::Offline;
    }
    Scope::Online(Target {
      // SAFETY: Owner holds a live object reference under the table lock.
      controller: unsafe { Process::reference(owner.process.0) },
      ports: owner.ports,
      tag: active.projection.tag(),
    })
  })
}

/// # Safety
/// A nonnull requestor process must be live and pinned by the caller.
pub(super) unsafe fn projection(process: w::PEPROCESS) -> Option<Projection> {
  if process.is_null() {
    return None;
  }
  let pid = process_id(process);
  locked(|state| {
    let entry = state.get(pid)?;
    (entry.process.0 == process).then(|| entry.lineage().projection.share())
  })
}

pub(super) fn covers(volume: w::PFLT_VOLUME) -> bool {
  locked(|state| state.covers(volume))
}

pub(super) fn protects(id: Identity) -> bool {
  locked(|state| state.protects(id))
}

pub(super) fn admit_open(policy: &Projection, id: Identity) -> Result<()> {
  if locked(|state| state.open_lineage(policy, id).map(|active| active.exposed(id)))? {
    return Ok(());
  }
  // The common repeated open allocates nothing. Recheck both protection and
  // deduplication under the same lock as REGISTER once a node is available.
  let reserve = Reserved::allocate()?;
  locked(|state| {
    let active = state.open_lineage(policy, id)?;
    if !active.exposed(id) {
      active.record(reserve, id);
    }
    Ok(())
  })
}

pub(super) fn invalidate_coverage(coverage: &Coverage) {
  // Serialize exact-instance invalidation with suspended root publication.
  locked(|_| coverage.invalidate());
}

/// # Safety
/// `file` must be the referenced I/O file object for this request.
pub(super) unsafe fn open(file: w::PFILE_OBJECT, key: u64) {
  locked(|_| {
    // SAFETY: This file's contexts are owned by this driver and protected by the table lock.
    unsafe {
      (*file).FsContext = ptr::without_provenance_mut(key as usize);
      (*file).FsContext2 = file.cast();
    }
  });
}

/// # Safety
/// `file` must be the referenced I/O file object for this cleanup.
pub(super) unsafe fn cleanup(file: w::PFILE_OBJECT) {
  let owner = locked(|state| {
    // SAFETY: This file's contexts are protected by the table lock.
    unsafe { (*file).FsContext2 = ptr::null_mut() };
    if state.owner.as_ref().is_some_and(|owner| owner.file == file) {
      state.owner.take()
    } else {
      None
    }
  });
  // Keep all old membership entries, including future descendants, blocked until exit.
  drop(owner);
}

/// # Safety
/// The current request pins `file` and `controller`; dispatch is at PASSIVE_LEVEL.
pub(super) unsafe fn ioctl(file: w::PFILE_OBJECT, controller: w::PEPROCESS, request: Request<'_>) -> Result<()> {
  // SAFETY: I/O dispatch supplies the live requestor process at PASSIVE_LEVEL.
  let control = Control {
    file,
    process: controller,
    key: unsafe { w::PsGetProcessStartKey(controller) },
  };

  match request {
    Request::Configure(ports) => {
      crate::minifilter::filter()?;
      // SAFETY: IOCTL dispatch established PASSIVE_LEVEL.
      if !unsafe { crate::filter::control_ready() } {
        return Err(w::AK_NOT_READY);
      }
      locked(|state| {
        control.check_file()?;
        if !crate::filter::ready() || !crate::minifilter::attached() {
          return Err(w::AK_NOT_READY);
        }
        if state.owner.is_some() {
          return Err(w::AK_BUSY);
        }
        if state.get(process_id(controller)).is_some() {
          return Err(w::AK_DENIED);
        }
        state.generation = state.generation.checked_add(1).ok_or(w::AK_BUSY)?;
        // SAFETY: The current request keeps controller valid during reference acquisition.
        let process = unsafe { Process::reference(controller) };
        state.owner = Some(Owner {
          file,
          process,
          ports,
          staged: None,
        });
        Ok(())
      })
    }
    Request::Project(install) => {
      // SAFETY: The live controller holds the IRP synchronously at PASSIVE_LEVEL.
      let _guard = unsafe { RegistrationGuard::acquire() };
      locked(|state| {
        if let Some(policy) = &control.owner(state)?.staged {
          return Err(if policy.tag() == install.tag { w::AK_DUPLICATE } else { w::AK_BUSY });
        }
        if state.has_tag(install.tag) {
          return Err(w::AK_DUPLICATE);
        }
        Ok(())
      })?;
      // SAFETY: The service handles are looked up in the validated caller address space.
      let policy = unsafe { install.prepare() }?;
      locked(|state| {
        let owner = control.owner(state)?;
        if !policy.valid() || !crate::filter::ready() {
          return Err(w::AK_NOT_READY);
        }
        // The registration guard excludes other staging requests since the vacant-slot check.
        owner.staged = Some(policy);
        Ok(())
      })
    }
    Request::Discard(tag) => {
      // SAFETY: The dispatcher runs in the controller at PASSIVE_LEVEL.
      let _guard = unsafe { RegistrationGuard::acquire() };
      let discarded = locked(|state| control.owner(state)?.take_staged(tag).ok_or(w::AK_NOT_FOUND))?;
      drop(discarded);
      Ok(())
    }
    Request::Register(registration) => {
      // SAFETY: Dispatcher checked user mode, address-space ownership and PASSIVE_LEVEL.
      let _guard = unsafe { RegistrationGuard::acquire() };
      // Consume the owner's staged policy even if process or enforcement validation fails below.
      let policy = locked(|state| control.owner(state)?.take_staged(registration.tag).ok_or(w::AK_NOT_READY))?;
      // SAFETY: There is no spin lock held and the IOCTL executes at PASSIVE_LEVEL.
      if !unsafe { crate::filter::control_ready() } {
        return Err(w::AK_NOT_READY);
      }
      policy.check_coverage()?;
      // SAFETY: This executes synchronously in the requestor's handle table at PASSIVE_LEVEL.
      let root = unsafe { Process::from_user_handle(registration.handle) }?;
      if root.0 == controller {
        return Err(w::AK_INVALID);
      }
      let pid = root.id();
      let pool = Reserved::allocate()?;
      let active = Reserved::allocate()?;
      locked(|state| {
        control.owner(state)?;
        if !policy.valid() || !crate::filter::ready() {
          return Err(w::AK_NOT_READY);
        }
        if state.get(pid).is_some() || state.has_tag(registration.tag) {
          return Err(w::AK_DUPLICATE);
        }
        // All previously admitted opens appear in the live lineages' histories.
        // Block subsequent opens while querying memory manager state outside the spin lock.
        state.admit_policy(&policy)?;
        state.pending = Some(Pending {
          root: root.0,
          projection: policy.share(),
          exited: false,
        });
        Ok(())
      })?;

      let admissible = policy.check_sections().and_then(|()| root.check_alive());
      locked(|state| {
        let pending = state.pending.take().ok_or(w::AK_NOT_READY)?;
        admissible?;
        if pending.exited {
          return Err(w::AK_TERMINATING);
        }
        control.owner(state)?;
        if !policy.valid() || !crate::filter::ready() {
          return Err(w::AK_NOT_READY);
        }
        // Promote pending protection to active membership without an unprotected interval.
        let active = state.publish(active, policy);
        state.insert(pool, root, pid, active);
        Ok(())
      })
    }
  }
}

struct Control {
  file: w::PFILE_OBJECT,
  process: w::PEPROCESS,
  key: u64,
}

impl Control {
  fn check_file(&self) -> Result<()> {
    // SAFETY: Used only while holding the table lock in the live control IRP.
    let (opener, active) = unsafe { ((*self.file).FsContext, (*self.file).FsContext2) };
    if active.is_null() {
      Err(w::AK_CLOSED)
    } else if opener.addr() as u64 != self.key {
      Err(w::AK_DENIED)
    } else {
      Ok(())
    }
  }

  fn owner<'a>(&self, state: &'a mut State) -> Result<&'a mut Owner> {
    self.check_file()?;
    match &mut state.owner {
      Some(owner) if owner.file == self.file && owner.process.0 == self.process => Ok(owner),
      _ => Err(w::AK_DENIED),
    }
  }
}

fn process_id(process: w::PEPROCESS) -> w::HANDLE {
  // SAFETY: Internal callers supply a process pinned by the current IRP.
  unsafe { w::PsGetProcessId(process) }
}

pub(super) enum Request<'a> {
  Configure(Ports),
  Project(Install<'a>),
  Discard(NonZeroU64),
  Register(Registration),
}

/// # Safety
/// Registered with the process manager; it supplies the live process and optional create record.
unsafe extern "C" fn notify(process: w::PEPROCESS, pid: w::HANDLE, create: *mut w::PS_CREATE_NOTIFY_INFO) {
  // SAFETY: A nonnull callback record is valid and writable for this invocation.
  let Some(create) = (unsafe { create.as_mut() }) else {
    let (owner, entry, active) = locked(|state| {
      if let Some(pending) = &mut state.pending
        && pending.root == process
      {
        pending.exited = true;
      }
      let owner = if state.owner.as_ref().is_some_and(|owner| owner.process.0 == process) {
        state.owner.take()
      } else {
        None
      };
      let entry = state.remove(process, pid);
      let active = entry.and_then(|entry| {
        // SAFETY: The detached process entry still holds its membership until leave.
        state.leave(unsafe { (*entry).active })
      });
      (owner, entry, active)
    });
    drop(owner);
    if let Some(entry) = entry {
      // SAFETY: Removal transferred exclusive ownership of the initialized node.
      unsafe { destroy(entry) };
    }
    if let Some(active) = active {
      // SAFETY: The last member detached the lineage from the table.
      unsafe { destroy(active) };
    }
    return;
  };
  if create.CreationStatus < 0 {
    return;
  }

  // Use the kernel-recorded creating thread, irrespective of address-space
  // attachment or the parent process the caller selected. Also retain scope
  // when a different creator explicitly inherits a registered parent.
  let policy = locked(|state| {
    let creator = state.get(create.CreatingThreadId.UniqueProcess);
    let parent = state.get(create.ParentProcessId);
    if let (Some(creator), Some(parent)) = (creator, parent)
      && creator.active != parent.active
    {
      return Err(w::AK_DENIED);
    }
    Ok(creator.or(parent).map(|entry| entry.lineage().projection.share()))
  });
  let policy = match policy {
    Ok(policy) => policy,
    Err(status) => {
      create.CreationStatus = status;
      return;
    }
  };
  let Some(policy) = policy else {
    return;
  };
  let pool = match Reserved::allocate() {
    Ok(pool) => pool,
    Err(status) => {
      create.CreationStatus = status;
      return;
    }
  };
  // SAFETY: The notification pins process until this callback returns.
  let process = unsafe { Process::reference(process) };
  let status = locked(|state| {
    if state.get(pid).is_some() {
      return Err(w::AK_DUPLICATE);
    }
    let raw = state.active_for(&policy).ok_or(w::AK_TERMINATING)?;
    // SAFETY: This linked lineage is exclusively mutable under the table lock.
    let active = unsafe { &mut *raw };
    active.members = active.members.checked_add(1).ok_or(w::AK_BUSY)?;
    state.insert(pool, process, pid, raw);
    Ok(())
  });
  if let Err(status) = status {
    create.CreationStatus = status;
  }
}

/// # Safety
/// Call once during DriverEntry at PASSIVE_LEVEL; successful registration is resident.
pub(super) unsafe fn register_notification() -> Result<()> {
  // SAFETY: The callback uses the documented Ex2 ABI and the image cannot unload.
  check(unsafe { w::PsSetCreateProcessNotifyRoutineEx2(w::AK_SUBSYSTEMS as _, notify as *const () as *mut c_void, 0) })
}

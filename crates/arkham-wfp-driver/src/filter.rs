//! WFP registration, redirect context ownership, and outbound authorization.

use core::{
  ffi::c_void,
  mem, ptr,
  sync::atomic::{AtomicPtr, AtomicU8, Ordering},
};

use crate::{
  Result, check,
  policy::{Address, Endpoint, QUIC_PORT},
  scope::{self, AuthorizedRoute, POOL_TAG, Scope},
  sys as w, wide,
};

pub(super) const fn guid(a: u32, b: u16, c: u16, d: u64) -> w::GUID {
  w::GUID {
    Data1: a,
    Data2: b,
    Data3: c,
    Data4: d.to_be_bytes(),
  }
}

const PROVIDER: w::GUID = guid(0x452cc578, 0xcd74, 0x4a5c, 0xbf0c5295110e8402);
const SUBLAYER: w::GUID = guid(0x0f144c86, 0xd7a9, 0x4bdd, 0xa4aad83187b1cea1);
// WDK fwpmk.h policy identifiers (DEFINE_GUID declarations).
const PROTOCOL_KEY: w::GUID = guid(0x3971ef2b, 0x623e, 0x4f9a, 0x8cb16e79b806b9a7);
const PORT_KEY: w::GUID = guid(0xc35a604d, 0xd22b, 0x4e1a, 0x91b468f674ee674b);
const TCP: u8 = 6;
const UDP: u8 = 17;
const STARTING: u8 = 0;
const RUNNING: u8 = 1;
const LOST: u8 = 2;
static HEALTH: AtomicU8 = AtomicU8::new(STARTING);
static REDIRECT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

pub(super) fn ready() -> bool {
  HEALTH.load(Ordering::Acquire) == RUNNING
}

/// # Safety
/// The caller must be at PASSIVE_LEVEL.
pub(super) unsafe fn control_ready() -> bool {
  if !ready() {
    return false;
  }
  // SAFETY: Only synchronous WDM control dispatch at PASSIVE_LEVEL checks BFE directly.
  if unsafe { w::FwpmBfeStateGet0() } != w::FWPM_SERVICE_RUNNING {
    HEALTH.store(LOST, Ordering::Release);
    return false;
  }
  true
}

#[derive(Clone, Copy)]
struct Layer {
  key: w::GUID,
  layer_key: w::GUID,
  id: w::FWPS_BUILTIN_LAYERS,
  address: u32,
  port: u32,
  protocol: u32,
  redirect: bool,
}

const LAYERS: [Layer; 4] = [
  Layer {
    key: guid(0xc7af5ec0, 0x6c5c, 0x43cc, 0x8ee340253c781988),
    layer_key: guid(0xc6e63c8c, 0xb784, 0x4562, 0xaa7d0a67cfcaf9a3),
    id: w::FWPS_LAYER_ALE_CONNECT_REDIRECT_V4,
    address: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS as _,
    port: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT as _,
    protocol: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL as _,
    redirect: true,
  },
  Layer {
    key: guid(0xaf735386, 0x459e, 0x4973, 0x94960fa7276edbaa),
    layer_key: guid(0x587e54a7, 0x8046, 0x42ba, 0xa0aab716250fc7fd),
    id: w::FWPS_LAYER_ALE_CONNECT_REDIRECT_V6,
    address: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS as _,
    port: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT as _,
    protocol: w::FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL as _,
    redirect: true,
  },
  Layer {
    key: guid(0xee6e5d28, 0x105e, 0x4536, 0xa6a67733d42751ad),
    layer_key: guid(0xc38d57d1, 0x05a7, 0x4c33, 0x904f7fbceee60e82),
    id: w::FWPS_LAYER_ALE_AUTH_CONNECT_V4,
    address: w::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS as _,
    port: w::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT as _,
    protocol: w::FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL as _,
    redirect: false,
  },
  Layer {
    key: guid(0xab00adad, 0xdac7, 0x4ead, 0xa8bc67f418190e01),
    layer_key: guid(0x4a72393b, 0x319f, 0x44bc, 0x84c3ba54dcb3b6b4),
    id: w::FWPS_LAYER_ALE_AUTH_CONNECT_V6,
    address: w::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS as _,
    port: w::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT as _,
    protocol: w::FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL as _,
    redirect: false,
  },
];

const CLOSURES: [(w::GUID, w::GUID, w::FWPS_BUILTIN_LAYERS); 2] = [
  (
    guid(0x0e704621, 0xa61c, 0x42f8, 0x8e48ee42f7f2e362),
    guid(0xb4766427, 0xe2a2, 0x467a, 0xbd7edbcd1bd85a09),
    w::FWPS_LAYER_ALE_ENDPOINT_CLOSURE_V4,
  ),
  (
    guid(0x832dcf85, 0x61ab, 0x4aa9, 0x8f2b7a816177349a),
    guid(0xbb536ccd, 0x4755, 0x4ba9, 0x9ff7f9edf8699c7b),
    w::FWPS_LAYER_ALE_ENDPOINT_CLOSURE_V6,
  ),
];

struct Incoming<'a>(&'a [w::FWPS_INCOMING_VALUE0]);

impl Incoming<'_> {
  fn value(&self, index: u32, tag: w::FWP_DATA_TYPE) -> Option<w::FWP_VALUE0___bindgen_ty_1> {
    let value = self.0.get(index as usize)?.value;
    (value.type_ == tag).then_some(value.__bindgen_anon_1)
  }

  fn endpoint(&self, layer: &Layer) -> Option<Endpoint> {
    // SAFETY: WFP's field tag selects the matching union member, valid in this callback.
    unsafe {
      let port = self.value(layer.port, w::FWP_UINT16)?.uint16;
      let address = if let Some(value) = self.value(layer.address, w::FWP_UINT32) {
        Address::V4(value.uint32.to_be_bytes())
      } else {
        Address::V6(
          self
            .value(layer.address, w::FWP_BYTE_ARRAY16_TYPE)?
            .byteArray16
            .as_ref()?
            .byteArray16,
        )
      };
      Some(Endpoint { address, port })
    }
  }
}

/// # Safety
/// `addr` is null or a WFP-owned socket address, sized and aligned per its address family.
unsafe fn sockaddr(addr: *const w::SOCKADDR) -> Option<Endpoint> {
  // SAFETY: The address family determines the larger structure's initialized fields.
  unsafe {
    match u32::from(addr.as_ref()?.sa_family) {
      w::AF_INET => {
        let addr = &*addr.cast::<w::SOCKADDR_IN>();
        Some(Endpoint {
          address: Address::V4(addr.sin_addr.S_un.S_addr.to_ne_bytes()),
          port: u16::from_be(addr.sin_port),
        })
      }
      w::AF_INET6 => {
        let addr = &*addr.cast::<w::SOCKADDR_IN6>();
        Some(Endpoint {
          address: Address::V6(addr.sin6_addr.u.Byte),
          port: u16::from_be(addr.sin6_port),
        })
      }
      _ => None,
    }
  }
}

fn redirect_state(meta: &w::FWPS_INCOMING_METADATA_VALUES0, handle: w::HANDLE) -> (w::FWPS_CONNECTION_REDIRECT_STATE, *mut c_void) {
  let mut context = ptr::null_mut();
  if meta.currentMetadataValues & w::FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE == 0 || meta.redirectRecords.is_null() {
    return (w::FWPS_CONNECTION_NOT_REDIRECTED, context);
  }
  // SAFETY: WFP marks the record valid for the callback; the redirect handle outlives all callouts.
  let state = unsafe { w::FwpsQueryConnectionRedirectState0(meta.redirectRecords, handle, &mut context) };
  (state, context)
}

fn endpoint_id(meta: &w::FWPS_INCOMING_METADATA_VALUES0) -> Option<u64> {
  (meta.currentMetadataValues & w::FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE != 0).then_some(meta.transportEndpointHandle)
}

fn auth_tcp(
  meta: &w::FWPS_INCOMING_METADATA_VALUES0,
  route: Endpoint,
  scope: &Scope,
  authorized: Option<AuthorizedRoute>,
  handle: w::HANDLE,
) -> bool {
  // A public destination is never an acceptable actual route for a captured socket.
  if route.capture_tcp() {
    return false;
  }
  let (state, context) = redirect_state(meta, handle);
  if let Some(authorized) = authorized {
    // The redirect layer records the expected route before apply. AUTH_CONNECT
    // can now reject a later route change, even without optional redirect records.
    let Scope::Online(target) = scope else {
      return false;
    };
    if (meta.currentMetadataValues & w::FWPS_METADATA_FIELD_PROCESS_ID != 0 && authorized.pid != meta.processId)
      || authorized.tag != target.tag
      || !route.matches(authorized.destination)
      || state == w::FWPS_CONNECTION_REDIRECTED_BY_OTHER
      || state == w::FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF
    {
      return false;
    }
    if state == w::FWPS_CONNECTION_NOT_REDIRECTED {
      return true;
    }
  }
  if state == w::FWPS_CONNECTION_REDIRECTED_BY_SELF {
    let Scope::Online(target) = scope else {
      return false;
    };
    if context.is_null() || route != target.ports.loopback(route.address) {
      return false;
    }
    // SAFETY: This handle is exclusively ours; all of its contexts are 32-byte allocations.
    let [_, _, _, _, _, _, _, _, a, b, c, d, e, f, g, h, ..] = unsafe { context.cast::<[u8; 32]>().read() };
    return u64::from_le_bytes([a, b, c, d, e, f, g, h]) == target.tag.get()
      && (meta.currentMetadataValues & w::FWPS_METADATA_FIELD_LOCAL_REDIRECT_TARGET_PID == 0
        || meta.localRedirectTargetPID == target.pid());
  }
  if state == w::FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF {
    return false;
  }
  if meta.currentMetadataValues & w::FWPS_METADATA_FIELD_ORIGINAL_DESTINATION != 0 {
    // SAFETY: WFP exposes this address only with the corresponding metadata flag set.
    return unsafe { sockaddr(meta.originalDestination) }.is_some_and(|original| !original.capture_tcp());
  }
  state == w::FWPS_CONNECTION_NOT_REDIRECTED
}

struct ClassifyHandle(u64);
impl Drop for ClassifyHandle {
  fn drop(&mut self) {
    // SAFETY: This guard owns an acquired classify handle.
    unsafe { w::FwpsReleaseClassifyHandle0(self.0) };
  }
}

/// Holds the non-null buffer returned by a successful WFP CONNECT_REDIRECT acquisition.
struct WritableConnectRequest<'a> {
  classify: &'a mut ClassifyHandle,
  request: ptr::NonNull<w::FWPS_CONNECT_REQUEST0>,
}

impl WritableConnectRequest<'_> {
  fn request_mut(&mut self) -> Option<&mut w::FWPS_CONNECT_REQUEST0> {
    if !self.request.as_ptr().is_aligned() {
      return None;
    }
    // SAFETY: WFP supplies a live, initialized, exclusively writable connect request
    // until apply. The pointer is non-null and aligned, and the borrow cannot outlive this guard.
    Some(unsafe { self.request.as_mut() })
  }
}

impl Drop for WritableConnectRequest<'_> {
  fn drop(&mut self) {
    // SAFETY: Pass the exact buffer returned by WFP, even if unchanged, before releasing
    // the classify handle. No Rust reference to the request remains.
    unsafe { w::FwpsApplyModifiedLayerData0(self.classify.0, self.request.as_ptr().cast(), 0) };
  }
}

fn block(out: &mut w::FWPS_CLASSIFY_OUT0) {
  out.actionType = w::FWP_ACTION_BLOCK;
  out.rights &= !w::FWPS_RIGHT_ACTION_WRITE;
}

/// # Safety
/// The context, filter and output must belong to the active WFP CONNECT_REDIRECT callback.
unsafe fn rewrite(
  meta: &w::FWPS_INCOMING_METADATA_VALUES0,
  context: *const c_void,
  filter: &w::FWPS_FILTER1,
  out: &mut w::FWPS_CLASSIFY_OUT0,
  route: Endpoint,
  scope: Scope,
  handle: w::HANDLE,
) {
  let (state, _) = redirect_state(meta, handle);
  if state == w::FWPS_CONNECTION_REDIRECTED_BY_SELF && !route.capture_tcp() {
    return;
  }
  if context.is_null() {
    if route.capture_tcp() {
      block(out);
    }
    return;
  }
  let mut classify = 0;
  // SAFETY: The supplied context remains valid throughout this redirect callback.
  if unsafe { w::FwpsAcquireClassifyHandle0(context.cast_mut(), 0, &mut classify) } < 0 {
    if route.capture_tcp() {
      block(out);
    }
    return;
  }
  let mut classify = ClassifyHandle(classify);
  let original = *out;
  let mut writable = mem::MaybeUninit::<*mut c_void>::uninit();
  // SAFETY: This is the active filter, acquired handle and caller-owned classify output.
  // The writable layer data parameter is an out-only pointer slot.
  let status = unsafe { w::FwpsAcquireWritableLayerDataPointer0(classify.0, filter.filterId, 0, writable.as_mut_ptr(), out) };
  *out = original;
  if status != w::AK_SUCCESS {
    if route.capture_tcp() {
      block(out);
    }
    return;
  }
  // SAFETY: STATUS_SUCCESS guarantees WFP initialized the pointer slot.
  let writable = unsafe { writable.assume_init() }.cast::<w::FWPS_CONNECT_REQUEST0>();
  let Some(request) = ptr::NonNull::new(writable) else {
    // No buffer to apply or to inspect for earlier redirects. Deny the connection.
    block(out);
    return;
  };
  let action = {
    let mut writable = WritableConnectRequest {
      classify: &mut classify,
      request,
    };
    match writable.request_mut() {
      // SAFETY: The prior versions, if any, form a WFP-owned chain valid until apply.
      Some(request) => unsafe { rewrite_request(request, &scope, handle, state, meta) },
      None => Rewrite::Block,
    }
  };
  match action {
    Rewrite::Pass => (),
    Rewrite::Block => block(out),
    Rewrite::Redirected => out.actionType = w::FWP_ACTION_PERMIT,
  }
}

enum Rewrite {
  Pass,
  Block,
  Redirected,
}

/// # Safety
/// Called only for a valid writable WFP connect request and its live previous versions.
unsafe fn rewrite_request(
  request: &mut w::FWPS_CONNECT_REQUEST0,
  scope: &Scope,
  handle: w::HANDLE,
  state: w::FWPS_CONNECTION_REDIRECT_STATE,
  meta: &w::FWPS_INCOMING_METADATA_VALUES0,
) -> Rewrite {
  // SAFETY: The remote storage is a socket address initialized by the redirect layer.
  let Some(current) = (unsafe { sockaddr(ptr::from_ref(&request.remoteAddressAndPort).cast()) }) else {
    return Rewrite::Block;
  };
  let mut prior = &*request;
  let mut eligible = current.capture_tcp();
  let mut redirected = state != w::FWPS_CONNECTION_NOT_REDIRECTED;
  loop {
    redirected |= prior.localRedirectTargetPID != 0 || !prior.localRedirectHandle.is_null();
    // SAFETY: Previous request versions belong to WFP and stay valid until apply.
    let Some(previous) = (unsafe { prior.previousVersion.as_ref() }) else {
      break;
    };
    // SAFETY: This is WFP-initialized address storage in a live previous request.
    eligible |= unsafe { sockaddr(ptr::from_ref(&previous.remoteAddressAndPort).cast()) }.is_some_and(Endpoint::capture_tcp);
    prior = previous;
  }
  if !eligible {
    return Rewrite::Pass;
  }
  if redirected || !current.capture_tcp() {
    return Rewrite::Block;
  }
  let Scope::Online(target) = scope else {
    return Rewrite::Block;
  };
  let Some(id) = endpoint_id(meta) else {
    return Rewrite::Block;
  };

  let bytes = current.context(target.tag);
  // SAFETY: WFP accepts and eventually frees nonpaged pool context supplied on apply.
  let context = unsafe { w::ExAllocatePool2(w::AK_NONPAGED as _, bytes.len() as _, POOL_TAG) };
  if context.is_null() {
    return Rewrite::Block;
  }
  let destination = target.ports.loopback(current.address);
  if scope::authorize_route(
    id,
    AuthorizedRoute {
      pid: meta.processId,
      tag: target.tag,
      destination,
    },
  )
  .is_err()
  {
    // SAFETY: The unmodified WFP request does not yet own this allocation.
    unsafe { w::ExFreePoolWithTag(context, POOL_TAG) };
    return Rewrite::Block;
  }
  let addr = ptr::from_mut(&mut request.remoteAddressAndPort);
  // SAFETY: The destination retains the original address family and therefore valid storage
  // alignment/size. The allocation is exclusively ours before apply and holds all context bytes.
  unsafe {
    context.cast::<[u8; 32]>().write(bytes);
    match destination.address {
      Address::V4(ip) => {
        let v4 = &mut *addr.cast::<w::SOCKADDR_IN>();
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip);
        v4.sin_port = destination.port.to_be();
      }
      Address::V6(ip) => {
        let v6 = &mut *addr.cast::<w::SOCKADDR_IN6>();
        v6.sin6_addr.u.Byte = ip;
        v6.sin6_port = destination.port.to_be();
        v6.sin6_flowinfo = 0;
        v6.__bindgen_anon_1.sin6_scope_id = 0;
      }
    }
  }
  request.localRedirectTargetPID = target.pid();
  request.localRedirectHandle = handle;
  request.localRedirectContext = context;
  request.localRedirectContextSize = bytes.len() as _;
  Rewrite::Redirected
}

/// # Safety
/// Callback registered with WFP; its input records live through the invocation.
unsafe extern "C" fn classify(
  values: *const w::FWPS_INCOMING_VALUES0,
  meta: *const w::FWPS_INCOMING_METADATA_VALUES0,
  _data: *mut c_void,
  context: *const c_void,
  filter: *const w::FWPS_FILTER1,
  _flow: u64,
  out: *mut w::FWPS_CLASSIFY_OUT0,
) {
  // SAFETY: These are the live nonnull parameters required by the WFP classify callback ABI.
  let (values, meta, filter, out) = unsafe { (&*values, &*meta, &*filter, &mut *out) };
  let writable = out.rights & w::FWPS_RIGHT_ACTION_WRITE != 0;
  if writable {
    out.actionType = w::FWP_ACTION_CONTINUE;
  }
  if CLOSURES.iter().any(|&(_, _, layer)| i32::from(values.layerId) == layer) {
    if let Some(id) = endpoint_id(meta) {
      scope::close_endpoint(id);
    }
    return;
  }
  let Some(layer) = LAYERS.get(filter.context as usize) else {
    return;
  };
  if i32::from(values.layerId) != layer.id || (!writable && (layer.redirect || out.actionType != w::FWP_ACTION_PERMIT)) {
    return;
  }
  let known_pid = meta.currentMetadataValues & w::FWPS_METADATA_FIELD_PROCESS_ID != 0;
  let mut authorized = None;
  let pid = if known_pid {
    meta.processId
  } else if !layer.redirect {
    authorized = endpoint_id(meta).and_then(scope::authorized_route);
    let Some(authorized) = authorized else {
      return;
    };
    authorized.pid
  } else {
    return;
  };
  let scope = scope::target(pid);
  if matches!(scope, Scope::Untracked) {
    return;
  }
  if values.incomingValue.is_null() {
    block(out);
    return;
  }
  // SAFETY: WFP provides valueCount initialized entries, valid for the callback.
  let incoming = Incoming(unsafe { core::slice::from_raw_parts(values.incomingValue, values.valueCount as usize) });
  let Some(route) = incoming.endpoint(layer) else {
    block(out);
    return;
  };
  // SAFETY: value checks the union tag before reading the selected field.
  let Some(protocol) = incoming.value(layer.protocol, w::FWP_UINT8).map(|value| unsafe { value.uint8 }) else {
    block(out);
    return;
  };
  let handle = REDIRECT.load(Ordering::Acquire);
  if layer.redirect {
    // SAFETY: This is the live WFP redirect callback and output record.
    unsafe { rewrite(meta, context, filter, out, route, scope, handle) };
  } else if protocol == TCP {
    let authorized = if known_pid {
      endpoint_id(meta).and_then(scope::authorized_route)
    } else {
      authorized
    };
    if !auth_tcp(meta, route, &scope, authorized, handle) {
      block(out);
    }
  } else if protocol == UDP && route.port == QUIC_PORT && route.address.is_public() {
    block(out);
  }
}

extern "C" fn notify_filter(_: w::FWPS_CALLOUT_NOTIFY_TYPE, _: *const w::GUID, _: *mut w::FWPS_FILTER1) -> w::NTSTATUS {
  w::AK_SUCCESS
}

extern "C" fn notify_bfe(_: *mut c_void, state: w::FWPM_SERVICE_STATE) {
  if state != w::FWPM_SERVICE_RUNNING {
    HEALTH.store(LOST, Ordering::Release);
  }
}

pub(super) struct Filters {
  engine: w::HANDLE,
  subscription: w::HANDLE,
  redirect: w::HANDLE,
  runtime_ids: [Option<u32>; LAYERS.len() + CLOSURES.len()],
}

impl Filters {
  pub(super) const fn new() -> Self {
    Self {
      engine: ptr::null_mut(),
      subscription: ptr::null_mut(),
      redirect: ptr::null_mut(),
      runtime_ids: [None; LAYERS.len() + CLOSURES.len()],
    }
  }

  /// # Safety
  /// Called once at PASSIVE_LEVEL with the driver's live device object.
  pub(super) unsafe fn start(&mut self, device: w::PDEVICE_OBJECT) -> Result<()> {
    // SAFETY: WFP owns the callbacks until the subscription and callout registrations are removed.
    unsafe {
      check(w::FwpmBfeStateSubscribeChanges0(
        device.cast(),
        Some(notify_bfe),
        ptr::null_mut(),
        &mut self.subscription,
      ))?;
      if w::FwpmBfeStateGet0() != w::FWPM_SERVICE_RUNNING {
        return Err(w::AK_NOT_READY);
      }
      check(w::FwpsRedirectHandleCreate0(&PROVIDER, 0, &mut self.redirect))?;
      REDIRECT.store(self.redirect, Ordering::Release);
      let keys = LAYERS.iter().map(|layer| layer.key).chain(CLOSURES.iter().map(|closure| closure.0));
      for (key, slot) in keys.zip(self.runtime_ids.iter_mut()) {
        let mut id = 0;
        let callout = w::FWPS_CALLOUT1 {
          calloutKey: key,
          flags: 0,
          classifyFn: Some(classify),
          notifyFn: Some(notify_filter),
          flowDeleteFn: None,
        };
        check(w::FwpsCalloutRegister1(device.cast(), &callout, &mut id))?;
        *slot = Some(id);
      }
      let mut session: w::FWPM_SESSION0 = mem::zeroed();
      let mut name = wide(b"Arkham WFP\0");
      session.displayData.name = name.as_mut_ptr();
      session.flags = w::FWPM_SESSION_FLAG_DYNAMIC;
      check(w::FwpmEngineOpen0(
        ptr::null(),
        w::RPC_C_AUTHN_WINNT,
        ptr::null_mut(),
        &session,
        &mut self.engine,
      ))?;
      check(w::FwpmTransactionBegin0(self.engine, 0))?;
    }
    let commit = self.add_policy().and_then(|()| {
      // SAFETY: This thread owns an open transaction on the live engine.
      check(unsafe { w::FwpmTransactionCommit0(self.engine) })
    });
    if let Err(status) = commit {
      // SAFETY: Close on rollback also removes any objects belonging to this dynamic session.
      unsafe { w::FwpmTransactionAbort0(self.engine) };
      return Err(status);
    }
    HEALTH
      .compare_exchange(STARTING, RUNNING, Ordering::AcqRel, Ordering::Acquire)
      .map(|_| ())
      .map_err(|_| w::AK_NOT_READY)
  }

  fn add_policy(&self) -> Result<()> {
    let mut name = wide(b"Arkham workload capture\0");
    let mut provider_key = PROVIDER;
    // SAFETY: Zeroed WFP management structs default optional fields to null/empty. WFP
    // copies each object before returning and the open transaction owns their lifetimes.
    unsafe {
      let mut provider: w::FWPM_PROVIDER0 = mem::zeroed();
      provider.providerKey = provider_key;
      provider.displayData.name = name.as_mut_ptr();
      check(w::FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()))?;
      let mut sublayer: w::FWPM_SUBLAYER0 = mem::zeroed();
      sublayer.subLayerKey = SUBLAYER;
      sublayer.displayData.name = name.as_mut_ptr();
      sublayer.providerKey = &mut provider_key;
      sublayer.weight = u16::MAX;
      check(w::FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()))?;
      for (index, layer) in LAYERS.iter().enumerate() {
        self.add_callout(layer.key, layer.layer_key)?;
        self.add_filter(index, layer.key, layer.layer_key, Some(TCP))?;
        if !layer.redirect {
          self.add_filter(index, layer.key, layer.layer_key, Some(UDP))?;
        }
      }
      for (key, layer, _) in CLOSURES {
        self.add_callout(key, layer)?;
        self.add_filter(0, key, layer, None)?;
      }
    }
    Ok(())
  }

  fn add_callout(&self, key: w::GUID, layer: w::GUID) -> Result<()> {
    let mut name = wide(b"Arkham connect policy\0");
    let mut provider = PROVIDER;
    // SAFETY: The open transaction receives copies of these WFP records.
    unsafe {
      let mut callout: w::FWPM_CALLOUT0 = mem::zeroed();
      callout.calloutKey = key;
      callout.applicableLayer = layer;
      callout.providerKey = &mut provider;
      callout.displayData.name = name.as_mut_ptr();
      check(w::FwpmCalloutAdd0(self.engine, &callout, ptr::null_mut(), ptr::null_mut()))
    }
  }

  fn add_filter(&self, index: usize, key: w::GUID, layer: w::GUID, protocol: Option<u8>) -> Result<()> {
    let mut conditions = [
      w::FWPM_FILTER_CONDITION0 {
        fieldKey: PROTOCOL_KEY,
        matchType: w::FWP_MATCH_EQUAL,
        conditionValue: w::FWP_CONDITION_VALUE0 {
          type_: w::FWP_UINT8,
          __bindgen_anon_1: w::FWP_CONDITION_VALUE0___bindgen_ty_1 {
            uint8: protocol.unwrap_or_default(),
          },
        },
      },
      w::FWPM_FILTER_CONDITION0 {
        fieldKey: PORT_KEY,
        matchType: w::FWP_MATCH_EQUAL,
        conditionValue: w::FWP_CONDITION_VALUE0 {
          type_: w::FWP_UINT16,
          __bindgen_anon_1: w::FWP_CONDITION_VALUE0___bindgen_ty_1 { uint16: QUIC_PORT },
        },
      },
    ];
    let mut name = wide(b"Arkham connect policy\0");
    let mut provider = PROVIDER;
    // SAFETY: The open transaction owns copies of the supplied WFP records/conditions.
    unsafe {
      let mut filter: w::FWPM_FILTER0 = mem::zeroed();
      filter.displayData.name = name.as_mut_ptr();
      filter.providerKey = &mut provider;
      filter.layerKey = layer;
      filter.subLayerKey = SUBLAYER;
      filter.weight.type_ = w::FWP_EMPTY;
      filter.filterCondition = if protocol.is_some() {
        conditions.as_mut_ptr()
      } else {
        ptr::null_mut()
      };
      filter.numFilterConditions = match protocol {
        Some(UDP) => 2,
        Some(_) => 1,
        None => 0,
      };
      filter.action.type_ = if protocol.is_some() {
        w::FWP_ACTION_CALLOUT_UNKNOWN
      } else {
        w::FWP_ACTION_CALLOUT_INSPECTION
      };
      filter.action.__bindgen_anon_1.calloutKey = key;
      filter.__bindgen_anon_1.rawContext = index as u64;
      check(w::FwpmFilterAdd0(self.engine, &filter, ptr::null_mut(), ptr::null_mut()))
    }
  }
}

impl Filters {
  /// # Safety
  /// Run only during failed startup at PASSIVE_LEVEL, before accepting any requests.
  /// The driver image and device must stay resident if a callback cannot be removed.
  pub(super) unsafe fn rollback(&mut self) -> Result<()> {
    HEALTH.store(LOST, Ordering::Release);
    // SAFETY: Each nonnull handle is an owned registration made during driver startup.
    unsafe {
      if !self.subscription.is_null() {
        check(w::FwpmBfeStateUnsubscribeChanges0(self.subscription))?;
        self.subscription = ptr::null_mut();
      }
      if !self.engine.is_null() {
        let status = w::FwpmEngineClose0(self.engine);
        if status != w::AK_SESSION_ABORTED {
          check(status)?;
        }
        self.engine = ptr::null_mut();
      }
      for slot in self.runtime_ids.iter_mut().rev() {
        if let Some(id) = *slot {
          let status = w::FwpsCalloutUnregisterById0(id);
          // No flow contexts are attached and this is the sole registration owner.
          // NOT_FOUND means the registration is already absent.
          if status != w::AK_CALLOUT_NOT_FOUND {
            check(status)?;
          }
          *slot = None;
        }
      }
      if !self.redirect.is_null() {
        REDIRECT.store(ptr::null_mut(), Ordering::Release);
        w::FwpsRedirectHandleDestroy0(self.redirect);
        self.redirect = ptr::null_mut();
      }
    }
    Ok(())
  }
}

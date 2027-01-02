use std::{env, path::PathBuf};

fn main() {
  assert_eq!(env::var("TARGET").as_deref(), Ok("x86_64-pc-windows-msvc"));
  for name in ["WDKContentRoot", "WindowsSDKVersion", "LIBCLANG_PATH"] {
    println!("cargo:rerun-if-env-changed={name}");
  }
  let kits = PathBuf::from(env::var_os("WDKContentRoot").expect("set WDKContentRoot to the Windows Kits root"));
  let version = env::var("WindowsSDKVersion").expect("set WindowsSDKVersion to the installed WDK version");
  let version = version.trim_end_matches(['\\', '/']);
  let include = kits.join("Include").join(version);
  assert!(include.join("km/fwpsk.h").is_file(), "missing WDK headers at {}", include.display());

  let mut builder = bindgen::Builder::default()
        .header("wdk.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .use_core()
        .wrap_unsafe_ops(true)
        .prepend_enum_name(false)
        .layout_tests(false)
        .generate_comments(false)
        .clang_args(["--target=x86_64-pc-windows-msvc", "-fms-extensions", "-w", "-D_AMD64_", "-DAMD64", "-D_KERNEL_MODE", "-DNDIS_SUPPORT_NDIS6=1", "-DNTDDI_VERSION=0x0A00000B", "-D_WIN32_WINNT=0x0A00"])
        .allowlist_type("(FWP[MS]?_.*|SOCKADDR(_IN6?)?|IO_STACK_LOCATION|PS_CREATE_NOTIFY_INFO|LARGE_INTEGER)")
        .allowlist_var("(AK_.*|FWP[MS]?_.*|PsProcessType|DO_DEVICE_INITIALIZING|FILE_DEVICE_SECURE_OPEN|IRP_MJ_.*|AF_INET6?|POOL_FLAG_NON_PAGED|OBJ_KERNEL_HANDLE|SYNCHRONIZE|PASSIVE_LEVEL|RPC_C_AUTHN_WINNT)")
        .allowlist_function("(Fwpm(Engine(Open|Close)|Transaction(Begin|Commit|Abort)|ProviderAdd|SubLayerAdd|CalloutAdd|FilterAdd|BfeState(Get|SubscribeChanges|UnsubscribeChanges))0|Fwps(CalloutRegister1|CalloutUnregisterById0|RedirectHandle(Create|Destroy)0|QueryConnectionRedirectState0|AcquireClassifyHandle0|ReleaseClassifyHandle0|AcquireWritableLayerDataPointer0|ApplyModifiedLayerData0)|WdmlibIoCreateDeviceSecure|Io(CreateSymbolicLink|DeleteSymbolicLink|DeleteDevice|GetRequestorProcess|GetCurrentProcess)|IofCompleteRequest|Ke(AcquireSpinLockRaiseToDpc|ReleaseSpinLock|GetCurrentIrql|EnterCriticalRegion|LeaveCriticalRegion|BugCheckEx)|Ps(SetCreateProcessNotifyRoutineEx2|GetCurrentProcessId|GetProcessId|GetProcessStartKey|GetProcessExitStatus)|Ob(ReferenceObjectByHandle|OpenObjectByPointer|DereferenceObjectDeferDelete|fReferenceObject)|Ex(AllocatePool2|FreePoolWithTag|AcquirePushLockExclusiveEx|ReleasePushLockExclusiveEx)|Zw(WaitForSingleObject|Close))");
  for dir in ["km", "shared"] {
    builder = builder.clang_arg(format!("-I{}", include.join(dir).display()));
  }
  let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
  builder
    .allowlist_function("KeInitializeSpinLock")
    .allowlist_type("(FLT_(REGISTRATION|OPERATION_REGISTRATION)|FILE_(ID_INFORMATION|ATTRIBUTE_TAG_INFORMATION)|WORK_QUEUE_ITEM)")
    .allowlist_var("(FLT_(REGISTRATION_VERSION|FILE_NAME_(NORMALIZED|QUERY_FILESYSTEM_ONLY))|FLTFL_.*|FO_(VOLUME_OPEN|HANDLE_CREATED)|SL_OPEN_TARGET_DIRECTORY|FILE_(READ_DATA|READ_ATTRIBUTES|SHARE_READ|OPEN|NON_DIRECTORY_FILE|DIRECTORY_FILE|SYNCHRONOUS_IO_NONALERT|DELETE_ON_CLOSE|OPEN_BY_FILE_ID|OPEN_REPARSE_POINT|ATTRIBUTE_REPARSE_POINT|DEVICE_(DISK|NETWORK)_FILE_SYSTEM|EXECUTE|RENAME_REPLACE_IF_EXISTS|LINK_REPLACE_IF_EXISTS)|READ_CONTROL|GENERIC_READ|GENERIC_EXECUTE|IoFileObjectType)")
    .allowlist_function("(Flt(RegisterFilter|StartFiltering|UnregisterFilter|ObjectDereference|GetVolumeFromFileObject|GetVolumeInstanceFromName|GetFileSystemType|AllocateContext|SetInstanceContext|GetInstanceContext|ReleaseContext|GetFileNameInformation|GetFileNameInformationUnsafe|GetTunneledName|ReleaseFileNameInformation|ParseFileNameInformation|GetRequestorProcess|QueryInformationFile|CancelFileOpen|GetEcpListFromCallbackData|SetEcpListIntoCallbackData|AllocateExtraCreateParameter(List)?|FindExtraCreateParameter|InsertExtraCreateParameter|FreeExtraCreateParameter(List)?|IsEcpFromUserMode)|Io(GetTopLevelIrp|ReplaceFileObjectName|ThreadToProcess)|MmCanFileBeTruncated|RtlEqualUnicodeString|ZwCreateFile|ExQueueWorkItem|KeAreAllApcsDisabled)")
    .generate()
    .expect("generate WDK bindings with libclang")
    .write_to_file(out.join("wdk.rs"))
    .expect("write WDK bindings");
}

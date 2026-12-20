use std::{env, path::PathBuf};

fn main() {
  assert_eq!(env::var("TARGET").as_deref(), Ok("x86_64-pc-windows-msvc"));
  println!("cargo:rerun-if-env-changed=WDKContentRoot");
  println!("cargo:rerun-if-env-changed=WindowsSDKVersion");
  let kits = PathBuf::from(env::var_os("WDKContentRoot").expect("set WDKContentRoot to the Windows Kits root"));
  let version = env::var("WindowsSDKVersion").expect("set WindowsSDKVersion to the installed WDK version");
  let libs = kits.join("Lib").join(version.trim_end_matches(['\\', '/'])).join("km/x64");
  println!("cargo:rustc-link-search=native={}", libs.display());
  for lib in ["ntoskrnl", "fwpkclnt", "fltmgr", "wdmsec", "bufferoverflowfastfailk"] {
    println!("cargo:rustc-link-lib=static={lib}");
  }
  // wdmsec is built with /GS; the standard WDK guard entry initializes its cookie.
  for arg in [
    "/DRIVER",
    "/SUBSYSTEM:NATIVE",
    "/ENTRY:GsDriverEntry",
    "/NODEFAULTLIB",
    "/INTEGRITYCHECK",
    "/MANIFEST:NO",
  ] {
    println!("cargo:rustc-cdylib-link-arg={arg}");
  }
}

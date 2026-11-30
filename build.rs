use std::io::Write;

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Embed a Windows application manifest requesting asInvoker execution level.
    let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
      version="0.1.0.0"
      processorArchitecture="*"
      name="AntigravityUnlockerPro"
      type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 / 11 -->
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>"#;

    let out_dir = std::env::var("OUT_DIR").unwrap();
    let manifest_path = std::path::Path::new(&out_dir).join("app.manifest");
    let mut f = std::fs::File::create(&manifest_path).unwrap();
    f.write_all(manifest.as_bytes()).unwrap();

    // Write a resource script that embeds the manifest
    let rc_path = std::path::Path::new(&out_dir).join("app.rc");
    let mut rc = std::fs::File::create(&rc_path).unwrap();
    // Resource ID 1, RT_MANIFEST = 24
    writeln!(
        rc,
        "1 24 \"{}\"",
        manifest_path.display().to_string().replace('\\', "\\\\")
    )
    .unwrap();

    // Compile the .rc file using the Windows SDK resource compiler
    embed_resource_manifest(&rc_path, &out_dir);
}

fn embed_resource_manifest(rc_path: &std::path::Path, out_dir: &str) {
    // Try to use the `embed-resource`-style approach via the `windres` or `rc` tool.
    // For simplicity and zero extra build deps, we use the `rc.exe` from the Windows SDK
    // or fall back to the `windres` if available. If neither works, we simply skip
    // manifest embedding (the binary still works, just without the manifest).

    let res_path = std::path::Path::new(out_dir).join("app.res");

    // Try rc.exe (MSVC)
    let status = std::process::Command::new("rc.exe")
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(rc_path)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins=/link");
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
            return;
        }
        _ => {}
    }

    // Fallback: try windres (MinGW)
    let obj_path = std::path::Path::new(out_dir).join("app.res.o");
    let status = std::process::Command::new("windres")
        .arg(rc_path)
        .arg("-o")
        .arg(&obj_path)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        }
        _ => {
            // Neither worked — skip manifest embedding silently.
            // The binary will still function correctly without the embedded manifest.
        }
    }
}

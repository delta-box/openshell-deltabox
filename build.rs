// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/");
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "proto/compute_driver.proto",
                "proto/isolation_backend.proto",
                "proto/sandbox_protocol.proto",
                "proto/extension.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use std::env;
use std::path::PathBuf;

use atho_core::block::BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_native_dir = manifest_dir.join("../atho-node/native/gpu");
    let helper_src = workspace_native_dir.join("gpu_miner.cpp");
    let kernel_path = workspace_native_dir.join("sha3_384.cl");
    let cuda_kernel_path = workspace_native_dir.join("sha3_384.cu");

    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_GPU_NATIVE");
    println!("cargo:rerun-if-env-changed=CXX");
    for name in ["ATHO_OPENCL_SDK", "OPENCL_INCLUDE_DIR", "OPENCL_LIB_DIR"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    println!("cargo:rerun-if-changed={}", helper_src.display());
    println!("cargo:rerun-if-changed={}", kernel_path.display());
    println!("cargo:rerun-if-changed={}", cuda_kernel_path.display());

    if env::var_os("CARGO_FEATURE_GPU_NATIVE").is_none() {
        return;
    }

    if !helper_src.exists() {
        panic!(
            "GPU miner helper source not found at {}; gpu-native feature is enabled but the native helper is missing",
            helper_src.display()
        );
    }

    let mut build = cc::Build::new();
    build.cpp(true);
    build.file(&helper_src);
    build.define("ATHO_GPU_BUILD_LIBRARY", None);
    let header_bytes = BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE.to_string();
    build.define(
        "ATHO_BLOCK_HEADER_BYTES_WITHOUT_NONCE",
        Some(header_bytes.as_str()),
    );
    build.warnings(false);
    build.opt_level(3);
    build.flag_if_supported("-std=c++17");
    build.flag_if_supported("/std:c++17");
    let sdk = env::var_os("ATHO_OPENCL_SDK").map(PathBuf::from);
    let include = env::var_os("OPENCL_INCLUDE_DIR")
        .map(PathBuf::from)
        .or_else(|| sdk.as_ref().map(|root| root.join("include")));
    if let Some(include) = include {
        assert!(
            include.join("CL/cl.h").is_file(),
            "OpenCL include directory must contain CL/cl.h: {}",
            include.display()
        );
        build.include(include);
    }
    let lib = env::var_os("OPENCL_LIB_DIR")
        .map(PathBuf::from)
        .or_else(|| sdk.as_ref().map(|root| root.join("lib")));
    if let Some(lib) = lib {
        assert!(
            lib.is_dir(),
            "OpenCL library directory does not exist: {}",
            lib.display()
        );
        println!("cargo:rustc-link-search=native={}", lib.display());
    }

    if let Err(err) = build.try_compile("atho_gpu_native") {
        panic!("failed to compile atho_gpu_native: {err}");
    }

    if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-lib=framework=OpenCL");
    } else {
        println!("cargo:rustc-link-lib=dylib=OpenCL");
    }
}

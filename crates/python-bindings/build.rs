fn main() {
    #[cfg(target_os = "macos")]
    {
        // Python extension modules resolve CPython symbols from their host interpreter.
        println!("cargo:rustc-cdylib-link-arg=-undefined");
        println!("cargo:rustc-cdylib-link-arg=dynamic_lookup");
    }
}

fn main() {
    use sha2::{Digest, Sha256};
    for (file, hash) in [
        (
            "yamabiko.exe",
            "94740a667ac04a3bde958191ebd6a147db132a3c62dd0541416e5438bc76971a",
        ),
        (
            "wintun.dll",
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        ),
    ] {
        let path = format!("../engine/{file}");
        println!("cargo:rerun-if-changed={path}");
        assert_eq!(
            format!("{:x}", Sha256::digest(std::fs::read(&path).unwrap())),
            hash,
            "unexpected {file}"
        );
    }
    tauri_build::build()
}

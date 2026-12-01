# twx_backup_dec

Scan and decrypt version 4.0 backup files using keys supplied by the user.

## Key and encryption overview

In the observed 4.0 implementation, keys are account-bound, service-managed and
identified by key IDs. Different backups may require different keys after rotation.
The tool does not retrieve keys; provide them in a key file.

Each supported container consists of a 128-byte header, ciphertext and a
128-byte tail. The header contains the key ID, algorithm and 12-byte IV; the
tail contains a 16-byte authentication tag. AES-128-GCM or AES-256-GCM is used
without AAD. Decryption selects the key by ID and verifies the tag before
publishing the output.

## Build (Windows x64)

Install vcpkg, CMake 4.2 or newer, and Visual Studio 2026 with C++ desktop
development support. Use the `x64-windows-static` vcpkg triplet.

### CMake GUI

1. Select the project directory as the source and a new directory as the build directory.
2. Before configuring, add `CMAKE_TOOLCHAIN_FILE` (FILEPATH) pointing to
   `<vcpkg>/scripts/buildsystems/vcpkg.cmake` and `VCPKG_TARGET_TRIPLET`
   (STRING) set to `x64-windows-static`.
3. Click **Configure**, select `Visual Studio 18 2026` and `x64`, then click
   **Generate**. Open the generated solution and build the Release configuration.

### Command line

From the project directory in Windows Command Prompt, set `VCPKG_ROOT` to your
vcpkg directory and run:

```cmd
cmake -S . -B build/vs-static -G "Visual Studio 18 2026" -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE="%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake" ^
  -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build/vs-static --config Release
```

The executable is `build/vs-static/Release/twx_backup_dec.exe`.

## Usage

```text
twx_backup_dec scan <backup_dir>
twx_backup_dec decrypt <backup_dir> <key_file> <output_dir>
```

The key file contains one `<key_id> <hex_key>` per line. IDs are decimal or
`0x`-prefixed hexadecimal; keys contain 32 or 64 hexadecimal characters.
Lines may contain `#` comments.

A file whose key id is absent is a warning and is skipped. A wrong key length,
a GCM failure, or an existing output file still stops the command. Previously
decrypted files remain, and existing output files are not overwritten.
Output-path checks do not prevent concurrent filesystem changes or every
possible alias. The summary line is `Decrypted files: N, skipped missing keys: M`.

## Modules

- `main`: command-line arguments and top-level error reporting.
- `commands`: scan and decrypt workflows, including scan summaries.
- `backup`: directory traversal, output paths, and overlap checks.
- `container`: RMFH header and tail parsing.
- `keys`: key-file parsing and validation.
- `crypto`: supported AES-GCM algorithms, streamed decryption, tag verification,
  and temporary output cleanup.
- `common`: shared error and path formatting helpers.

Add another AES-GCM variant to the algorithm table in `crypto.cpp`, and update
the command-line help and tests. A different container format or cipher mode also
requires changes to the parser or decryptor; the registry does not imply support
for other modes.

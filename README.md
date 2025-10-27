# AES Encryption Tool (AES_TOOLS)

**Author:** Huỳnh Minh Quí  
**Student ID:** 23521298

A robust, cross-platform command-line tool for AES encryption and decryption, built in C++17 and powered by the Crypto++ library. This tool supports various AES modes of operation, authenticated encryption (AEAD), and includes a Known Answer Test (KAT) runner for verification.

## Features

* **Encryption & Decryption:** Perform AES encryption (`enc`) and decryption (`dec`) on files or text input.
* **Multiple Modes:** Supports standard modes like **CBC**, **CFB**, **OFB**, **CTR**, **XTS**, and **ECB**.
* **AEAD Support:** Supports authenticated modes like **GCM** and **CCM**.
* **Flexible Key/IV Input:** Provide keys, IVs, and nonces via hex strings or from files.
* **KAT Runner:** Includes a `kat` command to run Known Answer Tests from a specified folder to verify cryptographic correctness.
* **Cross-Platform:** Compiles and runs on Windows (MSVC), Linux (GCC), and macOS (Clang) thanks to CMake.
* **Self-Contained:** The Crypto++ library (headers and pre-compiled binaries) is included in the `include/` and `lib/` directories.

## Prerequisites

* [CMake](https://cmake.org/download/) (Version 3.15 or higher)
* A C++17 compatible compiler:
    * **Windows:** Visual Studio 2019 (or later) with the "Desktop development with C++" workload.
    * **Linux:** GCC or Clang.
    * **macOS:** Apple Clang (via Xcode Command Line Tools).

## How to Build

The Crypto++ library is already included in this repository. You do not need to install it separately.

1.  **Clone the repository:**
    ```bash
    git clone [https://your-repo-url.com/AES_TOOLS.git](https://your-repo-url.com/AES_TOOLS.git)
    cd AES_TOOLS
    ```

2.  **Create a build directory:**
    ```bash
    mkdir build
    cd build
    ```

3.  **Run CMake to configure the project:**

    * **On Linux / macOS:**
        ```bash
        cmake ..
        ```
    * **On Windows (using Visual Studio 2019/2022):**
        ```bash
        # Use -A x64 for a 64-bit build (required by the project)
        cmake .. -G "Visual Studio 17 2022" -A x64
        ```

4.  **Build the executable:**

    * **On Linux / macOS:**
        ```bash
        cmake --build .
        # or just run: make
        ```
    * **On Windows:**
        ```bash
        cmake --build . --config Release
        ```

5.  **Run the tool:**
    The executable `AES_TOOLS` (or `AES_TOOLS.exe` on Windows) will be created in the `build/` directory (or `build/Release/`).

    ```bash
    # On Linux / macOS
    ./AES_TOOLS --help

    # On Windows
    .\Release\AES_TOOLS.exe --help
    ```

## Command-Line Usage

The executable name is `AES_TOOLS`.

### General Syntax

### Commands

* `enc`: Encrypt data.
* `dec`: Decrypt data.
* `kat`: Run Known Answer Tests.

### Options

Based on the code structure (`aes_common.h`), the available flags are:

| Option | Description |
| :--- | :--- |
| **Input/Output** | |
| `--in INFILE` | Path to the input file. |
| `--text "..."` | Use the provided string as text input (cannot be used with `--in`). |
| `--out OUTFILE` | Path to the output file. |
| **Cryptographic Parameters** | |
| `--key KEYFILE` | Path to a file containing the key. |
| `--key-hex HEX` | Key as a hexadecimal string. |
| `--iv IV-HEX` | IV (Initialization Vector) as a hexadecimal string. |
| `--nonce NONCE-HEX`| Nonce as a hexadecimal string (used by modes like GCM/CCM). |
| `--mode MODE` | AES mode (e.g., `CBC`, `GCM`, `CTR`, `XTS`). Defaults to `CBC`. |
| **AEAD Parameters** | |
| `--aad-file AADFILE` | Path to a file containing Additional Authenticated Data (AAD). |
| `--aad-hex AAD-HEX` | AAD as a hexadecimal string. |
| **Testing** | |
| `--kat KAT-FOLDER`| Path to the folder containing KAT vector files. |
| **Other** | |
| `--no-padding` | Disable padding (only use if you know the input is block-aligned). |
| `--verbose` | Enable verbose output for debugging. |
| `--help` | Show the help message. |

---

## Examples

*(Note: Replace `key-hex`, `iv-hex`, etc., with your actual cryptographic values. Keys for AES must be 16, 24, or 32 bytes long).*

### 1. Encrypt a file using CBC mode

This command encrypts `plaintext.txt` into `secret.dat` using a 256-bit key and a 128-bit IV, both provided as hex.

```bash
./AES_TOOLS enc \
    --in plaintext.txt \
    --out secret.dat \
    --mode CBC \
    --key-hex "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" \
    --iv-hex "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"

./AES_TOOLS dec \
    --in secret.dat \
    --out recovered.txt \
    --mode CBC \
    --key-hex "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" \
    --iv-hex "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"

./AES_TOOLS enc \
    --in message.txt \
    --out encrypted.gcm \
    --mode GCM \
    --key-hex "..." \
    --nonce "..." \
    --aad-hex "CAFEDEADF00DBEEF"

./AES_TOOLS dec \
    --in encrypted.gcm \
    --out original_message.txt \
    --mode GCM \
    --key-hex "..." \
    --nonce "..." \
    --aad-hex "CAFEDEADF00DBEEF"

./AES_TOOLS --kat path/to/my_test_vectors/ --verbose
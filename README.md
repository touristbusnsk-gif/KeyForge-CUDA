# KeyForge-CUDA

Bitcoin (`secp256k1`) GPU key-space scanner in C++17 and CUDA.

## Changes
- Bitcoin-only core (removed Ethereum/Keccak code paths and kernels).
- Thread-local RFC 8439 ChaCha20 CSPRNG seeded via Linux `getrandom()` with unbiased rejection sampling.
- Strict range boundary protection across multiple GPUs.
- Thread-safe atomics, proper mutex/thread cleanup, async-signal-safe `SIGINT`/`SIGTERM`, and `fflush` + `fsync` on found keys.
- Clean `-Wall -Wextra` build with 0 register spills on `sm_75` and `sm_86`.

## Modes
- `ADDRESS` / `ADDRESSES` — single or multiple Bitcoin P2PKH targets.
- `XPOINT` / `XPOINTS` — single or multiple Bitcoin pubkey X-coordinates.

## Build
    make gpu=1 -j$(nproc)
    make gpu=1 CCAP=7.5 -j$(nproc)

## Example
    ./KeyForge -g --gpui 0,1 --gpux 88,256,88,256 -m ADDRESS -r 2500 --range 400000000000000000:7fffffffffffffffff -o Found.txt 1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU

## License
GPLv3. Derived from VanitySearch by Jean-Luc PONS and KeyHunt-Cuda.

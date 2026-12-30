<!-- Copyright 2026 Alex Garcia
     SPDX-License-Identifier: Apache-2.0 -->
# Credits

No code of others is here. Apple publishes no headers for some of the interfaces that PitayaSecrets uses. These facts were read in Apple's programs and published sources, and written down as declarations of our own:

| File | Fact | From |
|---|---|---|
| `PitayaSecrets/IOAESAccelerator.hpp` | the names of the methods, their order, the size of an object, the fields of a key | `IOCryptoAcceleratorFamily` in Apple's Kernel Debug Kits for macOS 26.5 and 26.7.5 |
| `PitayaSecrets/PitayaSecrets.cpp` | the functions of `AppleNVMeEAN` and the order of their arguments | `AppleVirtualPlatform` and `AppleVirtIOStorage` in the same kits |
| `PitayaSecrets/Store.hpp` | the size of the largest record | `AppleVirtualPlatform` in the same kits |
| `PitayaSecrets/PitayaSecrets.cpp` | that the two buffers of `performAES` are clear text and cipher text | `AppleVPKeyStore` and `AppleS8000AES` in the same kits |
| `PitayaSecrets/KernelCrypto.h` | the names of the functions, their arguments, the size of a context | the headers of [XNU](https://github.com/apple-oss-distributions/xnu) |

The values for AES in `Tests/PitayaSecretsTests.cpp` are from NIST's *Recommendation for Block Cipher Modes of Operation*, SP 800-38A, F.2.

## Trademarks

Raspberry Pi is a trademark of Raspberry Pi Ltd. macOS and Mac are trademarks of Apple Inc. This project is not affiliated with or endorsed by either.

# Firmware Key Material

Extracted RSA public-key modulus/exponent dumps for detection and research:

- `rsa_pub_0000.txt` … `rsa_pub_0003.txt` — extracted RSA public-key dumps (`N`, `E`)

Use `scripts/uefi_key_tool.py --input <cert>` to wrap your own DER/PEM certificates into a minimal `EFI_SIGNATURE_LIST`.

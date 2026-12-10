# Firmware key material

Certificates and extracted RSA public keys for detection and research.

- `*_fw_key.crt`, `*_fw_content.crt`, `trusted_key.crt` — firmware signing certs
- `rsa_pub_0000.txt` … `rsa_pub_0003.txt` — extracted RSA public key dumps

Scan a firmware image for these markers, or feed the certs to `uefi_key_tool.py --input`.

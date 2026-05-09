# Keys directory

For the **software fallback** signing backend only. NOT for production.

Generate a 4096-bit RSA keypair:

```powershell
openssl genrsa -out private.pem 4096
openssl rsa -in private.pem -pubout -out public.pem
```

Then copy `public.pem` next to `UpdateClient.exe` as `trusted-pubkey.pem`.

For production, use the **YubiKey backend** — the private key never exists
outside the hardware token. See README §5.

`private.pem` is in `.gitignore`.

# Contributing

1. **No binaries or ROMs:** ROM images, firmware dumps, APKs, and OEM binaries are never accepted. Only minimal JSON metadata and short byte-patch patterns are allowed.
2. **One-line reason:** Every patch pack and every patch entry must include a concise one-line reason in `description`.
3. **DCO sign-off:** Every commit must include a Developer Certificate of Origin sign-off (`git commit -s`):
   `Signed-off-by: Your Name <you@example.com>`
4. **Update the registry:** Whenever a pack is added or modified, update its entry (including `sha256` and `targets`) in `registry.json`.
5. **Validate locally:** Run `python3 tools/validate.py` before opening a pull request.
6. **Licensing:** Pack data submissions are dedicated under CC0-1.0. Tool contributions are licensed under MIT.

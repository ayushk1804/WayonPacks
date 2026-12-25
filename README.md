# WayonPacks

Data-only repository of ROM compatibility patch packs and device profiles for anYemu.

## Layout

- `packs/*.wpack.json` — declarative binary patch packs (schema v1).
- `recipes/<rom>.json` — ROM family recipes mapping fingerprint match tokens to a profile and pack IDs.
- `schema/` — JSON Schemas matching anYemu's `rootless_patchpacks.cpp` and `rootless_profile.cpp` parsers.
- `registry.json` — index of all packs with `id`, `version`, `path`, `sha256`, and `targets`.
- `tools/validate.py` — standard-library-only validator.

## Validation

```sh
python3 tools/validate.py
```

## Policy

- ROM images and OEM binaries are never accepted.
- Every pack must include a one-line reason explaining why the patch is needed.
- Contributions require a DCO sign-off (`git commit -s`).

## License

- Pack data (`packs/`, `recipes/`, `schema/`, `registry.json`): [CC0-1.0](LICENSE-DATA).
- Tools (`tools/`): [MIT](LICENSE-TOOLS).
